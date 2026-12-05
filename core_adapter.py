"""The only module of the plugin that touches ZenShop internals (accounts, sessions, cookies).

Everything else depends on the small interfaces implemented here, so a change in the core only
has to be followed in this file (and is caught by its tests).
"""

import hashlib
import html
import logging
import secrets
from typing import Any, Optional

from fastapi import Depends, Response
from sqlalchemy.orm import Session

from app.core.collaborators import get_event_bus, get_password_hasher, get_token_service
from app.controllers.user import UserController
from app.core.config import settings
from app.core.i18n import DEFAULT_LOCALE, N_, get_translator
from app.core.exceptions import DomainException
from app.core.roles import CUSTOMER_ROLE, is_customer
from app.core.security.crypto import encrypt_field
from app.core.session_cookies import CUSTOMER_TOKEN_COOKIE
from app.core.utils import display_name_of, generate_avatar_base64, normalize_email
from app.db.models import UserORM
from app.repositories.user import UserRepository
from app.routes.auth import get_auth_controller
from app.schemas.auth import LoginRequest, TokenResponse, TwoFactorVerifyLoginRequest
from app.services.audit import DatabaseAuditSink
from app.services.email.factory import get_email_service
from app.services.email.models import EmailMessage
from app.services.auth.accounts import role_name_of
from app.services.auth.email_verification import EmailVerificationTokens, mark_pending, mark_verified
from app.services.auth.tokens import SessionTokenIssuer
from app.plugins.meta_login.account_linker import FacebookProfile
from app.plugins.meta_login.profile import ProfileData

STOREFRONT_PORTAL = "storefront"
USER_REGISTERED_EVENT = "user.registered"
LINKED_SUBJECT = N_("A Facebook account was linked to your account")
LINKED_BODY = N_(
    "A Facebook account was just linked to your store account and can now sign in to it. "
    "If it was not you, unlink it from your account page and change your password."
)
logger = logging.getLogger(__name__)


class CoreAccountDirectory:
    """Reads and creates customer accounts (implements ``IAccountDirectory``)."""

    def __init__(self, session: Session, hasher: Any = None, events: Any = None):
        self._users = UserRepository(session)
        self._session = session
        self._hasher = hasher or get_password_hasher()
        self._events = events or get_event_bus()

    def get(self, user_id: int) -> Any:
        return self._users.get(user_id)

    def find_by_email(self, email: str) -> Any:
        return self._users.find_by_email(email)

    def is_active_customer(self, user: Any) -> bool:
        return bool(getattr(user, "is_active", False)) and self.is_customer(user)

    def is_customer(self, user: Any) -> bool:
        return is_customer(role_name_of(user))

    def credential_stamp(self, user: Any) -> str:
        """Changes whenever the password or the email address does."""
        return hashlib.sha256(f"{user.password}\n{normalize_email(user.email)}".encode("utf-8")).hexdigest()

    def create_customer(self, profile: FacebookProfile) -> Any:
        """New customer from a Facebook profile: email reported by Facebook (see ``require_email_confirmation``), unusable random password
        (the customer can choose one while completing the profile, or with "forgot password").
        Disabled until ``activate``."""
        role = self._users.get_role_by_name(CUSTOMER_ROLE)
        first_name = (profile.first_name or "")[:100] or None
        last_name = (profile.last_name or "")[:100] or None
        user = UserORM(
            email=profile.normalized_email,
            password=self._hasher.hash(secrets.token_urlsafe(48)),
            first_name=first_name,
            last_name=last_name,
            role_id=role.id if role else None,
            propic=generate_avatar_base64(f"{first_name or ''} {last_name or ''}".strip() or profile.normalized_email),
            is_active=False,
        )
        mark_verified(user)
        self._session.add(user)
        self._session.flush()
        return user

    def activate(self, user: Any) -> None:
        user.is_active = True

    def require_email_confirmation(self, user: Any) -> str:
        mark_pending(user)
        return EmailVerificationTokens().issue(user)

    def apply_profile(self, user: Any, data: ProfileData) -> None:
        """Store already validated data (see ``ProfileRules.check``), encrypted like the core registration does."""
        user.first_name = data.first_name
        user.last_name = data.last_name
        user.phone = data.phone
        user.tax_id = encrypt_field(data.tax_id)
        user.tax_country = data.tax_country
        user.propic = generate_avatar_base64(f"{data.first_name} {data.last_name}")
        if data.password:
            user.password = self._hasher.hash(data.password)
        self._session.flush()

    def announce_registration(self, user: Any, verify_token: Optional[str] = None) -> None:
        """Welcome email and other ``user.registered`` subscribers (call after the commit)."""
        self._events.publish(
            USER_REGISTERED_EVENT, user_id=user.id, name=display_name_of(user), email=user.email, verify_token=verify_token,
        )


class CoreAccountRemover:
    """Deletes an account through the core use case (orders and plugin guards are honoured)."""

    def __init__(self, session: Session):
        self._session = session

    def remove(self, user_id: int) -> bool:
        try:
            UserController(db=self._session).delete(user_id)
        except DomainException:
            self._session.rollback()
            return False
        return True


class CoreLinkEvents:
    """Trace of the changes to a customer's Facebook link."""

    def __init__(self, session: Session):
        self._session = session
        self._audit = DatabaseAuditSink(session)

    def announce_linked(self, user: Any) -> None:
        """Warn the owner by email: a mail failure never undoes a link the customer just confirmed."""
        translate = get_translator(user.language or DEFAULT_LOCALE)
        text = translate(LINKED_BODY)
        message = EmailMessage(
            to=user.email, subject=translate(LINKED_SUBJECT), body_text=text, body_html=f"<p>{html.escape(text)}</p>",
        )
        try:
            result = get_email_service(db=self._session).send(message)
            if not result.success:
                logger.warning("Facebook link notice not sent to user %s: %s", user.id, result.error_message)
        except Exception:
            logger.exception("Facebook link notice not sent to user %s", user.id)

    def record(self, user_id: int, action: str) -> None:
        self._audit.record(user_id, STOREFRONT_PORTAL, action, "success", str(user_id), {})


class CoreSessionStarter:
    """Starts a storefront session for an account, honouring 2FA and forced password changes."""

    def __init__(self, issuer: Optional[SessionTokenIssuer] = None):
        self._issuer = issuer or SessionTokenIssuer(get_token_service())

    def start(self, user: Any) -> TokenResponse:
        if getattr(user, "is_2fa_enabled", False):
            return self._issuer.pre_auth(user, STOREFRONT_PORTAL, remember_me=False)
        return self._issuer.authenticated(user, remember_me=False)


def set_customer_session_cookie(response: Response, token: TokenResponse) -> None:
    """Same cookie as the storefront password login."""
    if not token.access_token:
        return
    response.set_cookie(
        key=CUSTOMER_TOKEN_COOKIE,
        value=token.access_token,
        max_age=token.expires_in or settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
        samesite="lax",
        httponly=True,
        secure=settings.is_cookie_secure,
    )


class CoreTwoFactorVerifier:
    """Checks the second factor through the core (attempt budgets and replay protection included)."""

    def __init__(self, auth_controller: Any):
        self._auth = auth_controller

    def verify(self, pre_auth_token: str, code: str) -> TokenResponse:
        return self._auth.verify_2fa_login(payload=TwoFactorVerifyLoginRequest(pre_auth_token=pre_auth_token, code=code))


def get_two_factor_verifier(auth_controller: Any = Depends(get_auth_controller)) -> "CoreTwoFactorVerifier":
    return CoreTwoFactorVerifier(auth_controller)


def get_password_confirmer(auth_controller: Any = Depends(get_auth_controller)) -> "CorePasswordConfirmer":
    """FastAPI dependency: the password check backed by the core AuthController."""
    return CorePasswordConfirmer(auth_controller)


class CorePasswordConfirmer:
    """Checks the customer's password through the core login (throttling, lock-out, 2FA all included)."""

    def __init__(self, auth_controller: Any):
        self._auth = auth_controller

    def confirm(self, email: str, password: str, client_ip: Optional[str]) -> TokenResponse:
        """TokenResponse of a successful password check; raises the core auth errors otherwise."""
        payload = LoginRequest(email=email, password=password, remember_me=False, portal=STOREFRONT_PORTAL)
        return self._auth.login(payload=payload, client_ip=client_ip)
