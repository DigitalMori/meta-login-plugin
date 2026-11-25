"""Application services of the plugin: the login round trip and Meta's privacy callbacks.

They orchestrate the collaborators through small interfaces (DIP): the Graph client, the account
resolver rules, the identity store and the core adapter are all injected.
"""

import hashlib
import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Optional, Protocol

from app.schemas.auth import TokenResponse
from app.plugins.meta_login.account_linker import (
    AccountResolver,
    FacebookProfile,
    IAccountDirectory,
    ResolutionKind,
)
from app.plugins.meta_login.graph_client import IFacebookOAuthClient
from app.plugins.meta_login.state import PendingLink, PendingLinkCodec


class OutcomeKind(str, Enum):
    SESSION = "session"
    TWO_FACTOR = "two_factor"
    PASSWORD_CHANGE = "password_change"
    LINK_REQUIRED = "link_required"
    EMAIL_REQUIRED = "email_required"
    REFUSED = "refused"


@dataclass(frozen=True)
class LoginOutcome:
    kind: OutcomeKind
    token: Optional[TokenResponse] = None
    pending_link: Optional[str] = None
    reason: str = ""


class IIdentityStore(Protocol):
    def user_id_for(self, facebook_id: str) -> Optional[int]: ...

    def link(self, facebook_id: str, user_id: int) -> None: ...

    def touch_login(self, facebook_id: str) -> None: ...

    def unlink(self, facebook_id: str) -> bool: ...


class IAccountRegistry(IAccountDirectory, Protocol):
    def create_customer(self, profile: FacebookProfile) -> Any: ...

    def announce_registration(self, user: Any) -> None: ...


class ISessionStarter(Protocol):
    def start(self, user: Any) -> TokenResponse: ...


def outcome_for_token(token: TokenResponse) -> LoginOutcome:
    """What the browser has to do next with a core TokenResponse."""
    if token.requires_password_change:
        return LoginOutcome(OutcomeKind.PASSWORD_CHANGE)
    if token.requires_2fa:
        return LoginOutcome(OutcomeKind.TWO_FACTOR, token=token)
    return LoginOutcome(OutcomeKind.SESSION, token=token)


class MetaLoginService:
    def __init__(
        self,
        oauth: IFacebookOAuthClient,
        identities: IIdentityStore,
        accounts: IAccountRegistry,
        sessions: ISessionStarter,
        links: PendingLinkCodec,
        commit: Callable[[], None],
        auto_create: bool = True,
    ):
        self._oauth = oauth
        self._identities = identities
        self._accounts = accounts
        self._sessions = sessions
        self._links = links
        self._commit = commit
        self._resolver = AccountResolver(identities, accounts, auto_create=auto_create)

    def complete(self, code: str, redirect_uri: str, next_path: str) -> LoginOutcome:
        """Finish the OAuth round trip. Raises ``FacebookOAuthError`` when Facebook does not confirm the user."""
        profile = self._oauth.fetch_profile(self._oauth.exchange_code(code, redirect_uri))
        resolution = self._resolver.resolve(profile)

        if resolution.kind is ResolutionKind.SIGN_IN:
            self._identities.touch_login(profile.id)
            self._commit()
            return outcome_for_token(self._sessions.start(resolution.user))

        if resolution.kind is ResolutionKind.CREATE:
            user = self._accounts.create_customer(profile)
            self._identities.link(profile.id, user.id)
            self._commit()
            self._accounts.announce_registration(user)
            return outcome_for_token(self._sessions.start(user))

        if resolution.kind is ResolutionKind.LINK_REQUIRED:
            pending = self._links.issue(profile.id, profile.normalized_email, next_path)
            return LoginOutcome(OutcomeKind.LINK_REQUIRED, pending_link=pending)

        if resolution.kind is ResolutionKind.EMAIL_REQUIRED:
            return LoginOutcome(OutcomeKind.EMAIL_REQUIRED, reason=resolution.reason)
        return LoginOutcome(OutcomeKind.REFUSED, reason=resolution.reason)

    def link_confirmed(self, pending: PendingLink, password_check: TokenResponse) -> LoginOutcome:
        """Link the pending identity once the core login accepted the customer's password."""
        user = self._accounts.find_by_email(pending.email)
        if user is None or not self._accounts.is_active_customer(user):
            return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
        self._identities.link(pending.facebook_id, user.id)
        self._commit()
        return outcome_for_token(password_check)


def hash_facebook_id(facebook_id: str) -> str:
    return hashlib.sha256(str(facebook_id).encode("utf-8")).hexdigest()


class IDeletionLog(Protocol):
    def record(self, confirmation_code: str, facebook_id_hash: str, status: str) -> None: ...

    def status_of(self, confirmation_code: str) -> Optional[str]: ...


class MetaPrivacyService:
    """Deauthorize and data deletion callbacks: the Facebook link is removed, accounts and orders stay."""

    def __init__(
        self,
        identities: IIdentityStore,
        deletions: IDeletionLog,
        commit: Callable[[], None],
        code_factory: Callable[[], str] = lambda: secrets.token_hex(16),
    ):
        self._identities = identities
        self._deletions = deletions
        self._commit = commit
        self._code_factory = code_factory

    def deauthorize(self, payload: Dict[str, Any]) -> None:
        self._identities.unlink(str(payload["user_id"]))
        self._commit()

    def delete_data(self, payload: Dict[str, Any]) -> str:
        """Remove the link and return the confirmation code Meta shows to the person."""
        facebook_id = str(payload["user_id"])
        self._identities.unlink(facebook_id)
        code = self._code_factory()
        self._deletions.record(code, hash_facebook_id(facebook_id), "completed")
        self._commit()
        return code

    def status(self, confirmation_code: str) -> Optional[str]:
        return self._deletions.status_of(confirmation_code)
