"""HTTP adapter of the Meta Login plugin, mounted under /api/v1/plugins/meta_login.

The callback answers with a redirect to a storefront page whose URL fragment (never sent to the
server, never logged) tells the plugin's storefront script what to show next.
"""

import logging
import re
from typing import Any, Dict, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.i18n import get_current_locale
from app.core.rate_limit import get_client_ip, login_limiter
from app.core.tax_id import DEFAULT_TAX_COUNTRY, tax_country_options
from app.db.session import get_db
from app.services.store_settings import IStoreSettingsProvider, get_store_settings_provider
from app.plugins.meta_login.config import MetaLoginConfig
from app.plugins.meta_login.core_adapter import (
    CoreAccountDirectory,
    CorePasswordConfirmer,
    CoreSessionStarter,
    get_password_confirmer,
    set_customer_session_cookie,
)
from app.plugins.meta_login.graph_client import FacebookGraphClient, FacebookOAuthError, IFacebookOAuthClient
from app.plugins.meta_login.profile import ProfileData, ProfileRules
from app.plugins.meta_login.repository import (
    MetaDeletionRequestRepository,
    MetaIdentityRepository,
    MetaPendingProfileRepository,
)
from app.plugins.meta_login.service import (
    LoginOutcome,
    MetaLoginService,
    MetaPrivacyService,
    OutcomeKind,
    ProfileCompletionService,
    SignupUnavailableError,
)
from app.plugins.meta_login.signed_request import SignedRequestError, parse_signed_request
from app.plugins.meta_login.state import (
    DEFAULT_NEXT_PATH,
    LINK_TTL_SECONDS,
    PROFILE_TTL_SECONDS,
    STATE_TTL_SECONDS,
    InvalidFlowTokenError,
    OAuthStateCodec,
    PendingLinkCodec,
    PendingProfileCodec,
    PendingSignup,
)

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1/plugins/meta_login"
STATE_COOKIE = "zenshop_meta_login_state"
LINK_COOKIE = "zenshop_meta_login_link"
PROFILE_COOKIE = "zenshop_meta_login_profile"
_SIGNUP_EXPIRED = "The Facebook sign-in expired. Please try again."
_CONFIRMATION_CODE = re.compile(r"^[0-9a-f]{32}$")

router = APIRouter(prefix="/meta_login", tags=["Plugin: Meta Login"])


# ---------- composition (DIP: every collaborator is a dependency, tests override them) ----------

def get_meta_login_config(provider: IStoreSettingsProvider = Depends(get_store_settings_provider)) -> MetaLoginConfig:
    return MetaLoginConfig.from_settings(getattr(provider.get_or_create_settings(), "extra_settings", None) or {})


def require_configured(config: MetaLoginConfig = Depends(get_meta_login_config)) -> MetaLoginConfig:
    if not config.is_configured:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Facebook login is not configured.")
    return config


def get_oauth_client(config: MetaLoginConfig = Depends(require_configured)) -> IFacebookOAuthClient:
    return FacebookGraphClient(config)


def get_state_codec() -> OAuthStateCodec:
    return OAuthStateCodec()


def get_link_codec() -> PendingLinkCodec:
    return PendingLinkCodec()


def get_profile_codec() -> PendingProfileCodec:
    return PendingProfileCodec()


def get_profile_rules() -> ProfileRules:
    return ProfileRules()


def callback_url() -> str:
    """Absolute redirect_uri registered in the Meta app (must be identical in the dialog and the code exchange)."""
    return f"{str(settings.PUBLIC_BASE_URL).rstrip('/')}{API_PREFIX}/callback"


def get_login_service(
    db: Session = Depends(get_db),
    config: MetaLoginConfig = Depends(require_configured),
    oauth: IFacebookOAuthClient = Depends(get_oauth_client),
    links: PendingLinkCodec = Depends(get_link_codec),
    signups: PendingProfileCodec = Depends(get_profile_codec),
    rules: ProfileRules = Depends(get_profile_rules),
) -> MetaLoginService:
    return MetaLoginService(
        oauth=oauth,
        identities=MetaIdentityRepository(db),
        accounts=CoreAccountDirectory(db),
        sessions=CoreSessionStarter(),
        links=links,
        commit=db.commit,
        pending=MetaPendingProfileRepository(db),
        signups=signups,
        rules=rules,
        auto_create=config.auto_create_accounts,
    )


def get_profile_service(
    db: Session = Depends(get_db),
    config: MetaLoginConfig = Depends(require_configured),
    rules: ProfileRules = Depends(get_profile_rules),
) -> ProfileCompletionService:
    return ProfileCompletionService(
        identities=MetaIdentityRepository(db),
        accounts=CoreAccountDirectory(db),
        pending=MetaPendingProfileRepository(db),
        sessions=CoreSessionStarter(),
        rules=rules,
        commit=db.commit,
    )


def get_privacy_service(db: Session = Depends(get_db)) -> MetaPrivacyService:
    return MetaPrivacyService(MetaIdentityRepository(db), MetaDeletionRequestRepository(db), commit=db.commit)


# ---------- helpers ----------

def _flow_cookie(response: Any, name: str, value: str, max_age: int) -> None:
    response.set_cookie(
        key=name, value=value, max_age=max_age, path=API_PREFIX,
        httponly=True, samesite="lax", secure=settings.is_cookie_secure,
    )


def _clear_flow_cookie(response: Any, name: str) -> None:
    response.delete_cookie(key=name, path=API_PREFIX)


def _back_to_storefront(next_path: str, outcome: str, **extra: str) -> RedirectResponse:
    fragment = "&".join([f"meta_login={quote(outcome)}"] + [f"{k}={quote(v, safe='')}" for k, v in extra.items() if v])
    return RedirectResponse(url=f"{next_path}#{fragment}", status_code=status.HTTP_303_SEE_OTHER)


def _redirect_for(outcome: LoginOutcome, next_path: str) -> RedirectResponse:
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        response = _back_to_storefront(next_path, outcome.kind.value)
        set_customer_session_cookie(response, outcome.token)
        return response
    if outcome.kind is OutcomeKind.TWO_FACTOR and outcome.token is not None:
        return _back_to_storefront(next_path, outcome.kind.value, pre_auth=outcome.token.pre_auth_token or "")
    if outcome.kind is OutcomeKind.LINK_REQUIRED and outcome.pending_link:
        response = _back_to_storefront(next_path, outcome.kind.value)
        _flow_cookie(response, LINK_COOKIE, outcome.pending_link, LINK_TTL_SECONDS)
        return response
    if outcome.kind is OutcomeKind.PROFILE_REQUIRED and outcome.pending_profile:
        response = _back_to_storefront(next_path, outcome.kind.value)
        _flow_cookie(response, PROFILE_COOKIE, outcome.pending_profile, PROFILE_TTL_SECONDS)
        return response
    return _back_to_storefront(next_path, outcome.kind.value, reason=outcome.reason)


def _signed_payload(signed_request: str, config: MetaLoginConfig) -> Dict[str, Any]:
    try:
        return parse_signed_request(signed_request, config.app_secret)
    except SignedRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid signed_request.") from exc


# ---------- storefront flow ----------

@router.get("/config")
def public_config(config: MetaLoginConfig = Depends(get_meta_login_config)) -> Dict[str, Any]:
    """What the storefront script needs: whether to show the button and where it leads. No secrets."""
    return {"enabled": config.is_configured, "start_url": f"{API_PREFIX}/start"}


@router.get("/start")
def start_login(
    next: Optional[str] = Query(None, max_length=512),
    rerequest: bool = Query(False),
    oauth: IFacebookOAuthClient = Depends(get_oauth_client),
    states: OAuthStateCodec = Depends(get_state_codec),
) -> RedirectResponse:
    """Send the browser to the Facebook login dialog."""
    issued = states.issue(next, rerequest=rerequest)
    response = RedirectResponse(
        url=oauth.authorization_url(callback_url(), issued.state, rerequest=rerequest),
        status_code=status.HTTP_303_SEE_OTHER,
    )
    _flow_cookie(response, STATE_COOKIE, issued.cookie, STATE_TTL_SECONDS)
    return response


@router.get("/callback")
def login_callback(
    request: Request,
    code: Optional[str] = Query(None, max_length=2048),
    state: Optional[str] = Query(None, max_length=256),
    error: Optional[str] = Query(None, max_length=128),
    states: OAuthStateCodec = Depends(get_state_codec),
    service: MetaLoginService = Depends(get_login_service),
) -> RedirectResponse:
    """Facebook sends the browser back here with ``code`` (or ``error`` when the person cancelled)."""
    try:
        next_path = states.verify(request.cookies.get(STATE_COOKIE), state)
    except InvalidFlowTokenError:
        response = _back_to_storefront(DEFAULT_NEXT_PATH, "error", reason="expired")
        _clear_flow_cookie(response, STATE_COOKIE)
        return response

    if error or not code:
        response = _back_to_storefront(next_path, "cancelled")
    else:
        try:
            response = _redirect_for(service.complete(code, callback_url(), next_path), next_path)
        except FacebookOAuthError as exc:
            logger.warning("Facebook login failed: %s", exc)
            response = _back_to_storefront(next_path, "error", reason="facebook")
    _clear_flow_cookie(response, STATE_COOKIE)
    return response


class LinkConfirmRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


@router.post("/link", dependencies=[Depends(login_limiter)])
def confirm_link(
    payload: LinkConfirmRequest,
    request: Request,
    links: PendingLinkCodec = Depends(get_link_codec),
    confirmer: CorePasswordConfirmer = Depends(get_password_confirmer),
    service: MetaLoginService = Depends(get_login_service),
) -> JSONResponse:
    """Link the pending Facebook identity to the existing account after checking its password.

    Wrong passwords, lock-out and disabled accounts are answered by the core login itself.
    """
    try:
        pending = links.read(request.cookies.get(LINK_COOKIE))
    except InvalidFlowTokenError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The Facebook sign-in expired. Please try again.") from exc

    outcome = service.link_confirmed(pending, confirmer.confirm(pending.email, payload.password, get_client_ip(request)))
    body: Dict[str, Any] = {"status": outcome.kind.value, "next": pending.next_path}
    if outcome.kind is OutcomeKind.TWO_FACTOR and outcome.token is not None:
        body["pre_auth_token"] = outcome.token.pre_auth_token
    response = JSONResponse(body)
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        set_customer_session_cookie(response, outcome.token)
    _clear_flow_cookie(response, LINK_COOKIE)
    return response


# ---------- sign-up completion ----------

def pending_signup(request: Request, codec: PendingProfileCodec = Depends(get_profile_codec)) -> PendingSignup:
    try:
        return codec.read(request.cookies.get(PROFILE_COOKIE))
    except InvalidFlowTokenError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=_SIGNUP_EXPIRED) from exc


@router.get("/profile")
def profile_form(
    signup: PendingSignup = Depends(pending_signup),
    service: ProfileCompletionService = Depends(get_profile_service),
) -> Dict[str, Any]:
    """What the completion form needs: the names Facebook gave and the fiscal code options."""
    try:
        user = service.account(signup)
    except SignupUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=_SIGNUP_EXPIRED) from exc
    return {
        "first_name": user.first_name or "",
        "last_name": user.last_name or "",
        "default_tax_country": DEFAULT_TAX_COUNTRY,
        "tax_countries": [{"code": code, "name": name} for code, name in tax_country_options(get_current_locale())],
    }


class ProfileRequest(BaseModel):
    first_name: str = Field("", max_length=100)
    last_name: str = Field("", max_length=100)
    tax_id: Optional[str] = Field(None, max_length=32)
    tax_country: Optional[str] = Field(None, max_length=2)
    phone: Optional[str] = Field(None, max_length=50)
    password: Optional[str] = Field(None, max_length=256)


@router.post("/profile", dependencies=[Depends(login_limiter)])
def complete_profile(
    payload: ProfileRequest,
    signup: PendingSignup = Depends(pending_signup),
    service: ProfileCompletionService = Depends(get_profile_service),
) -> JSONResponse:
    """Save the missing data, activate the account and sign it in. Invalid data is answered with 400."""
    try:
        outcome = service.complete(signup, ProfileData(**payload.model_dump()))
    except SignupUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=_SIGNUP_EXPIRED) from exc
    response = JSONResponse({"status": outcome.kind.value, "next": signup.next_path})
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        set_customer_session_cookie(response, outcome.token)
    _clear_flow_cookie(response, PROFILE_COOKIE)
    return response


# ---------- callbacks required by Meta (server to server, no session cookies) ----------

@router.post("/deauthorize")
def deauthorize(
    signed_request: str = Form(..., max_length=8192),
    config: MetaLoginConfig = Depends(require_configured),
    privacy: MetaPrivacyService = Depends(get_privacy_service),
) -> Dict[str, bool]:
    privacy.deauthorize(_signed_payload(signed_request, config))
    return {"success": True}


@router.post("/data-deletion")
def data_deletion(
    signed_request: str = Form(..., max_length=8192),
    config: MetaLoginConfig = Depends(require_configured),
    privacy: MetaPrivacyService = Depends(get_privacy_service),
) -> Dict[str, str]:
    code = privacy.delete_data(_signed_payload(signed_request, config))
    status_url = f"{str(settings.PUBLIC_BASE_URL).rstrip('/')}{API_PREFIX}/deletion-status/{code}"
    return {"url": status_url, "confirmation_code": code}


@router.get("/deletion-status/{confirmation_code}")
def deletion_status(confirmation_code: str, privacy: MetaPrivacyService = Depends(get_privacy_service)) -> Dict[str, str]:
    found = privacy.status(confirmation_code) if _CONFIRMATION_CODE.fullmatch(confirmation_code) else None
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown confirmation code.")
    return {"confirmation_code": confirmation_code, "status": found}
