"""HTTP adapter of the Meta Login plugin, mounted under /api/v1/plugins/meta_login.

The callback answers with a redirect to a storefront page whose URL fragment (never sent to the
server, never logged) tells the plugin's storefront script what to show next.
"""

import logging
import re
from typing import Any, Dict, Iterator, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.captcha import CaptchaAction
from app.core.config import settings
from app.core.i18n import get_current_locale
from app.core.rate_limit import get_client_ip, login_limiter, two_factor_limiter
from app.core.tax_id import DEFAULT_TAX_COUNTRY, tax_country_options
from app.db.session import get_db
from app.routes.captcha import get_captcha_service, require_captcha
from app.routes.web_common import templates
from app.services.captcha import CaptchaService
from app.core.permissions import get_storefront_user
from app.schemas.user import UserInternal
from app.services.store_settings import IStoreSettingsProvider, get_store_settings_provider
from app.plugins.meta_login.config import MetaLoginConfig
from app.plugins.meta_login.core_adapter import (
    CoreAccountDirectory,
    CoreLinkEvents,
    CorePasswordConfirmer,
    CoreSessionStarter,
    CoreTwoFactorVerifier,
    get_two_factor_verifier,
    get_password_confirmer,
    set_customer_session_cookie,
)
from app.plugins.meta_login.ledger import CoreSingleUseLedger, ISingleUseLedger
from app.plugins.meta_login.limits import callback_limiter, flow_limiter
from app.plugins.meta_login.graph_client import FacebookGraphClient, FacebookOAuthError, IFacebookOAuthClient
from app.plugins.meta_login.profile import ProfileData, ProfileRules
from app.plugins.meta_login.repository import (
    MetaDeletionRequestRepository,
    MetaIdentityRepository,
    MetaPendingProfileRepository,
)
from app.plugins.meta_login.service import (
    AccountLinkService,
    LoginOutcome,
    MetaLoginService,
    MetaPrivacyService,
    OutcomeKind,
    ProfileCompletionService,
    SignupActivation,
    SignupUnavailableError,
)
from app.plugins.meta_login.signed_request import SignedRequestError, parse_signed_request
from app.plugins.meta_login.state import (
    DEFAULT_NEXT_PATH,
    LINK_TTL_SECONDS,
    PROFILE_TTL_SECONDS,
    STATE_TTL_SECONDS,
    TWO_FACTOR_TTL_SECONDS,
    InvalidFlowTokenError,
    OAuthStateCodec,
    PendingLinkCodec,
    PendingProfileCodec,
    PendingSignup,
    TwoFactorCodec,
)

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1/plugins/meta_login"
STATE_COOKIE = "zenshop_meta_login_state"
LINK_COOKIE = "zenshop_meta_login_link"
PROFILE_COOKIE = "zenshop_meta_login_profile"
TWO_FACTOR_COOKIE = "zenshop_meta_login_2fa"
LINK_PAGE_PATH = f"{API_PREFIX}/link-page"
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


def get_oauth_client(config: MetaLoginConfig = Depends(require_configured)) -> Iterator[IFacebookOAuthClient]:
    client = FacebookGraphClient(config)
    try:
        yield client
    finally:
        client.close()


def get_state_codec() -> OAuthStateCodec:
    return OAuthStateCodec()


def get_link_codec() -> PendingLinkCodec:
    return PendingLinkCodec()


def get_profile_codec() -> PendingProfileCodec:
    return PendingProfileCodec()


def get_single_use_ledger() -> ISingleUseLedger:
    return CoreSingleUseLedger()


def get_two_factor_codec() -> TwoFactorCodec:
    return TwoFactorCodec()


def get_profile_rules() -> ProfileRules:
    return ProfileRules()


def callback_url() -> str:
    """Absolute redirect_uri registered in the Meta app (must be identical in the dialog and the code exchange)."""
    return f"{str(settings.PUBLIC_BASE_URL).rstrip('/')}{API_PREFIX}/callback"


def get_signup_activation(
    db: Session = Depends(get_db),
    config: MetaLoginConfig = Depends(require_configured),
) -> SignupActivation:
    return SignupActivation(CoreAccountDirectory(db), commit=db.commit, confirm_email=config.confirm_email)


def get_login_service(
    db: Session = Depends(get_db),
    config: MetaLoginConfig = Depends(require_configured),
    oauth: IFacebookOAuthClient = Depends(get_oauth_client),
    links: PendingLinkCodec = Depends(get_link_codec),
    signups: PendingProfileCodec = Depends(get_profile_codec),
    rules: ProfileRules = Depends(get_profile_rules),
    second_factors: TwoFactorCodec = Depends(get_two_factor_codec),
    activate: SignupActivation = Depends(get_signup_activation),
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
        events=CoreLinkEvents(db),
        second_factors=second_factors,
        activate=activate,
        auto_create=config.auto_create_accounts,
    )


def get_profile_service(
    db: Session = Depends(get_db),
    rules: ProfileRules = Depends(get_profile_rules),
    activate: SignupActivation = Depends(get_signup_activation),
) -> ProfileCompletionService:
    return ProfileCompletionService(
        identities=MetaIdentityRepository(db),
        accounts=CoreAccountDirectory(db),
        pending=MetaPendingProfileRepository(db),
        sessions=CoreSessionStarter(),
        rules=rules,
        activate=activate,
    )


def get_privacy_service(
    db: Session = Depends(get_db),
    config: MetaLoginConfig = Depends(require_configured),
) -> MetaPrivacyService:
    return MetaPrivacyService(
        MetaIdentityRepository(db), MetaDeletionRequestRepository(db), commit=db.commit, code_key=config.app_secret,
    )


def get_account_link_service(db: Session = Depends(get_db)) -> AccountLinkService:
    return AccountLinkService(MetaIdentityRepository(db), CoreLinkEvents(db), commit=db.commit)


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


def _redirect_for(outcome: LoginOutcome, next_path: str, link_needs_page: bool = False) -> RedirectResponse:
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        response = _back_to_storefront(next_path, outcome.kind.value)
        set_customer_session_cookie(response, outcome.token)
        return response
    if outcome.kind is OutcomeKind.TWO_FACTOR and outcome.pending_two_factor:
        response = _back_to_storefront(next_path, outcome.kind.value)
        _flow_cookie(response, TWO_FACTOR_COOKIE, outcome.pending_two_factor, TWO_FACTOR_TTL_SECONDS)
        return response
    if outcome.kind is OutcomeKind.LINK_REQUIRED and outcome.pending_link:
        # The CAPTCHA widget is server-rendered: with one active the password is asked on the plugin's page.
        response = (
            RedirectResponse(url=LINK_PAGE_PATH, status_code=status.HTTP_303_SEE_OTHER)
            if link_needs_page else _back_to_storefront(next_path, outcome.kind.value)
        )
        _flow_cookie(response, LINK_COOKIE, outcome.pending_link, LINK_TTL_SECONDS)
        return response
    if outcome.kind is OutcomeKind.PROFILE_REQUIRED and outcome.pending_profile:
        response = _back_to_storefront(next_path, outcome.kind.value)
        _flow_cookie(response, PROFILE_COOKIE, outcome.pending_profile, PROFILE_TTL_SECONDS)
        return response
    return _back_to_storefront(next_path, outcome.kind.value, reason=outcome.reason)


def _json_outcome(outcome: LoginOutcome, next_path: str) -> JSONResponse:
    """The answer to the storefront script, with the cookie the next step needs."""
    response = JSONResponse({"status": outcome.kind.value, "next": next_path})
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        set_customer_session_cookie(response, outcome.token)
    if outcome.kind is OutcomeKind.TWO_FACTOR and outcome.pending_two_factor:
        _flow_cookie(response, TWO_FACTOR_COOKIE, outcome.pending_two_factor, TWO_FACTOR_TTL_SECONDS)
    return response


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


@router.get("/start", dependencies=[Depends(flow_limiter)])
def start_login(
    next: Optional[str] = Query(None, max_length=512),
    rerequest: bool = Query(False),
    oauth: IFacebookOAuthClient = Depends(get_oauth_client),
    states: OAuthStateCodec = Depends(get_state_codec),
) -> RedirectResponse:
    """Send the browser to the Facebook login dialog."""
    issued = states.issue(next, rerequest=rerequest)
    response = RedirectResponse(
        url=oauth.authorization_url(
            callback_url(), issued.state, rerequest=rerequest, code_challenge=issued.code_challenge,
        ),
        status_code=status.HTTP_303_SEE_OTHER,
    )
    _flow_cookie(response, STATE_COOKIE, issued.cookie, STATE_TTL_SECONDS)
    return response


@router.get("/callback", dependencies=[Depends(flow_limiter)])
def login_callback(
    request: Request,
    code: Optional[str] = Query(None, max_length=2048),
    state: Optional[str] = Query(None, max_length=256),
    error: Optional[str] = Query(None, max_length=128),
    states: OAuthStateCodec = Depends(get_state_codec),
    service: MetaLoginService = Depends(get_login_service),
    ledger: ISingleUseLedger = Depends(get_single_use_ledger),
    captcha: CaptchaService = Depends(get_captcha_service),
) -> RedirectResponse:
    """Facebook sends the browser back here with ``code`` (or ``error`` when the person cancelled)."""
    try:
        cookie = request.cookies.get(STATE_COOKIE)
        verified = states.verify(cookie, state)
        if not ledger.claim(cookie, STATE_TTL_SECONDS):
            raise InvalidFlowTokenError("state already used")
        next_path = verified.next_path
    except InvalidFlowTokenError:
        response = _back_to_storefront(DEFAULT_NEXT_PATH, "error", reason="expired")
        _clear_flow_cookie(response, STATE_COOKIE)
        return response

    if error or not code:
        response = _back_to_storefront(next_path, "cancelled")
    else:
        try:
            response = _redirect_for(
                service.complete(code, callback_url(), next_path, verified.code_verifier), next_path,
                link_needs_page=captcha.widget_for(CaptchaAction.LOGIN) is not None,
            )
        except FacebookOAuthError as exc:
            logger.warning("Facebook login failed: %s", exc)
            response = _back_to_storefront(next_path, "error", reason="facebook")
    _clear_flow_cookie(response, STATE_COOKIE)
    return response


@router.get("/link-page")
def link_page(request: Request, links: PendingLinkCodec = Depends(get_link_codec)) -> Any:
    """Password confirmation of a pending link, with the store's CAPTCHA widget."""
    try:
        pending = links.read(request.cookies.get(LINK_COOKIE))
    except InvalidFlowTokenError:
        return _back_to_storefront(DEFAULT_NEXT_PATH, "error", reason="expired")
    return templates.TemplateResponse(
        request=request, name="meta_login/templates/link_page.jinja2", context={"next_path": pending.next_path},
    )


class LinkConfirmRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


@router.post("/link", dependencies=[Depends(login_limiter), Depends(require_captcha(CaptchaAction.LOGIN))])
def confirm_link(
    payload: LinkConfirmRequest,
    request: Request,
    links: PendingLinkCodec = Depends(get_link_codec),
    confirmer: CorePasswordConfirmer = Depends(get_password_confirmer),
    service: MetaLoginService = Depends(get_login_service),
    ledger: ISingleUseLedger = Depends(get_single_use_ledger),
) -> JSONResponse:
    """Link the pending Facebook identity to the existing account after checking its password.

    Wrong passwords, lock-out and disabled accounts are answered by the core login itself.
    """
    try:
        pending = links.read(request.cookies.get(LINK_COOKIE))
    except InvalidFlowTokenError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The Facebook sign-in expired. Please try again.") from exc

    checked = confirmer.confirm(pending.email, payload.password, get_client_ip(request))
    if not ledger.claim(request.cookies.get(LINK_COOKIE, ""), LINK_TTL_SECONDS):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=_SIGNUP_EXPIRED)
    outcome = service.link_confirmed(pending, checked)
    response = _json_outcome(outcome, pending.next_path)
    _clear_flow_cookie(response, LINK_COOKIE)
    return response


class TwoFactorRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)


@router.post("/two-factor", dependencies=[Depends(two_factor_limiter)])
def confirm_second_factor(
    payload: TwoFactorRequest,
    request: Request,
    codec: TwoFactorCodec = Depends(get_two_factor_codec),
    verifier: CoreTwoFactorVerifier = Depends(get_two_factor_verifier),
    service: MetaLoginService = Depends(get_login_service),
) -> JSONResponse:
    """Second step of a Facebook sign-in or link. Wrong codes are answered by the core itself."""
    try:
        pending = codec.read(request.cookies.get(TWO_FACTOR_COOKIE))
    except InvalidFlowTokenError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=_SIGNUP_EXPIRED) from exc
    outcome = service.second_factor_confirmed(pending, verifier.verify(pending.pre_auth_token, payload.code.strip()))
    response = _json_outcome(outcome, pending.next_path)
    _clear_flow_cookie(response, TWO_FACTOR_COOKIE)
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
    confirm = bool(outcome.token and outcome.token.user and not outcome.token.user.email_verified)
    response = JSONResponse({"status": outcome.kind.value, "next": signup.next_path, "confirm_email": confirm})
    if outcome.kind is OutcomeKind.SESSION and outcome.token is not None:
        set_customer_session_cookie(response, outcome.token)
    _clear_flow_cookie(response, PROFILE_COOKIE)
    return response


# ---------- the signed-in customer's link ----------

@router.get("/account")
def account_link(
    user: UserInternal = Depends(get_storefront_user),
    links: AccountLinkService = Depends(get_account_link_service),
) -> Dict[str, bool]:
    return {"linked": links.is_linked(user.id)}


@router.delete("/account")
def unlink_account(
    user: UserInternal = Depends(get_storefront_user),
    links: AccountLinkService = Depends(get_account_link_service),
) -> Dict[str, bool]:
    """Remove the customer's Facebook link (the CSRF middleware protects the session cookie)."""
    links.unlink(user.id)
    return {"linked": False}


# ---------- callbacks required by Meta (server to server, no session cookies) ----------

@router.post("/deauthorize", dependencies=[Depends(callback_limiter)])
def deauthorize(
    signed_request: str = Form(..., max_length=8192),
    config: MetaLoginConfig = Depends(require_configured),
    privacy: MetaPrivacyService = Depends(get_privacy_service),
) -> Dict[str, bool]:
    privacy.deauthorize(_signed_payload(signed_request, config))
    return {"success": True}


@router.post("/data-deletion", dependencies=[Depends(callback_limiter)])
def data_deletion(
    signed_request: str = Form(..., max_length=8192),
    config: MetaLoginConfig = Depends(require_configured),
    privacy: MetaPrivacyService = Depends(get_privacy_service),
) -> Dict[str, str]:
    code = privacy.delete_data(_signed_payload(signed_request, config))
    status_url = f"{str(settings.PUBLIC_BASE_URL).rstrip('/')}{API_PREFIX}/deletion-status/{code}"
    return {"url": status_url, "confirmation_code": code}


@router.get("/deletion-status/{confirmation_code}", dependencies=[Depends(callback_limiter)])
def deletion_status(confirmation_code: str, db: Session = Depends(get_db)) -> Dict[str, str]:
    """Readable even after the Facebook settings are removed."""
    log = MetaDeletionRequestRepository(db)
    found = log.status_of(confirmation_code) if _CONFIRMATION_CODE.fullmatch(confirmation_code) else None
    if found is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown confirmation code.")
    return {"confirmation_code": confirmation_code, "status": found}
