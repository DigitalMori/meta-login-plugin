"""Meta Login plugin: security primitives, account rules, Graph client and the HTTP flow end to end.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/meta_login, copy this file into ZenShop/tests/ and run pytest.
"""

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.testclient import TestClient

from app.core.collaborators import get_password_hasher
from app.core.rate_limit import login_limiter, two_factor_limiter
from app.core.session_cookies import CUSTOMER_TOKEN_COOKIE
from app.db.models import RoleORM, UserORM
from app.main import app
from app.plugins.meta_login.account_linker import AccountResolver, FacebookProfile, ResolutionKind
from app.plugins.meta_login.config import (
    APP_ID_KEY,
    APP_SECRET_KEY,
    AUTO_CREATE_KEY,
    CONFIRM_EMAIL_KEY,
    DEFAULT_GRAPH_VERSION,
    MetaLoginConfig,
)
from app.plugins.meta_login.graph_client import FacebookGraphClient, FacebookOAuthError
from app.plugins.meta_login.limits import callback_limiter, flow_limiter
from app.plugins.meta_login.models import MetaLoginIdentityORM, MetaLoginPendingProfileORM
from app.plugins.meta_login.plugin import MetaLoginPlugin
from app.plugins.meta_login.router import get_oauth_client
from app.plugins.meta_login.signed_request import SignedRequestError, parse_signed_request
from app.plugins.meta_login.state import (
    InvalidFlowTokenError,
    OAuthStateCodec,
    PendingLinkCodec,
    pkce_challenge,
    safe_next_path,
)
from tests.conftest import TestingSessionLocal

APP_ID = "1234567890"
APP_SECRET = "meta-test-app-secret"
API = "/api/v1/plugins/meta_login"
PASSWORD = "Correct-Horse-Battery-9"


# ---------- helpers ----------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_signed_request(payload: Dict[str, Any], secret: str = APP_SECRET) -> str:
    if isinstance(payload, dict):
        payload = {"issued_at": int(time.time()), **payload}
    encoded = _b64(json.dumps(payload).encode("utf-8"))
    signature = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{_b64(signature)}.{encoded}"


class FakeOAuthClient:
    def __init__(self, profile: FacebookProfile, fail: bool = False):
        self.profile = profile
        self.fail = fail

    def authorization_url(self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "") -> str:
        self.code_challenge = code_challenge
        return f"https://www.facebook.com/dialog/oauth?state={state}&redirect_uri={redirect_uri}"

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str = "") -> str:
        self.code_verifier = code_verifier
        if self.fail:
            raise FacebookOAuthError("refused")
        return "user-token"

    def fetch_profile(self, access_token: str) -> FacebookProfile:
        return self.profile


def _set_extra(values: Dict[str, Any]) -> None:
    from app.controllers.settings import SettingsController

    with TestingSessionLocal() as db:
        s = SettingsController(db=db).get_or_create_settings()
        extra = dict(s.extra_settings or {})
        for key, value in values.items():
            if value is None:
                extra.pop(key, None)
            else:
                extra[key] = value
        s.extra_settings = extra
        db.commit()


def _reset_limits() -> None:
    for limiter in (login_limiter, two_factor_limiter, flow_limiter, callback_limiter):
        limiter.reset()


@pytest.fixture
def configured():
    _set_extra({APP_ID_KEY: APP_ID, APP_SECRET_KEY: APP_SECRET, AUTO_CREATE_KEY: True, CONFIRM_EMAIL_KEY: True})
    _reset_limits()
    yield
    _set_extra({APP_ID_KEY: None, APP_SECRET_KEY: None, AUTO_CREATE_KEY: None, CONFIRM_EMAIL_KEY: None})
    app.dependency_overrides.pop(get_oauth_client, None)
    _reset_limits()


def _use_profile(profile: FacebookProfile, fail: bool = False) -> "FakeOAuthClient":
    client = FakeOAuthClient(profile, fail=fail)
    app.dependency_overrides[get_oauth_client] = lambda: client
    return client


def _unique_email(prefix: str = "fb") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}@example.com"


def _create_user(email: str, role: str = "customer", two_factor: bool = False) -> int:
    with TestingSessionLocal() as db:
        role_row = db.query(RoleORM).filter_by(name=role).first()
        user = UserORM(
            email=email, first_name="Ada", last_name="Lovelace",
            password=get_password_hasher().hash(PASSWORD),
            role_id=role_row.id if role_row else None, is_active=True, is_2fa_enabled=two_factor,
        )
        db.add(user)
        db.commit()
        return user.id


def _linked_user_id(facebook_id: str) -> Optional[int]:
    with TestingSessionLocal() as db:
        row = db.query(MetaLoginIdentityORM).filter_by(facebook_id=facebook_id).first()
        return row.user_id if row else None


def _login_round_trip(http: TestClient, next_path: str = "/account") -> httpx.Response:
    start = http.get(f"{API}/start", params={"next": next_path}, follow_redirects=False)
    assert start.status_code == 303
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    return http.get(f"{API}/callback", params={"code": "the-code", "state": state}, follow_redirects=False)


def _fragment(response: httpx.Response) -> Dict[str, str]:
    location = response.headers["location"]
    return {k: v[0] for k, v in parse_qs(urlsplit(location).fragment).items()}


# ---------- signed_request ----------

def test_signed_request_valid_payload_is_returned():
    payload = parse_signed_request(make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "42"}), APP_SECRET)
    assert payload["user_id"] == "42"


@pytest.mark.parametrize("raw", [
    "", "no-dot", "a.b.c", ".payload", "sig.",
    make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "42"}, secret="another-secret"),
    make_signed_request({"algorithm": "HMAC-SHA1", "user_id": "42"}),
    make_signed_request({"algorithm": "HMAC-SHA256"}),
    make_signed_request(["not", "an", "object"]),  # type: ignore[arg-type]
], ids=["empty", "no-dot", "two-dots", "no-signature", "no-payload", "wrong-secret", "algorithm", "no-user", "not-object"])
def test_signed_request_rejects_tampered_or_malformed(raw):
    with pytest.raises(SignedRequestError):
        parse_signed_request(raw, APP_SECRET)


def test_signed_request_rejects_modified_payload():
    signature, _ = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "42"}).split(".")
    forged = _b64(json.dumps({"algorithm": "HMAC-SHA256", "user_id": "43"}).encode())
    with pytest.raises(SignedRequestError):
        parse_signed_request(f"{signature}.{forged}", APP_SECRET)


def test_signed_request_requires_a_secret():
    with pytest.raises(SignedRequestError):
        parse_signed_request(make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "1"}), "")


# ---------- redirect policy and flow tokens ----------

@pytest.mark.parametrize("candidate,expected", [
    ("/account", "/account"),
    ("/products?page=2", "/products?page=2"),
    (None, "/"),
    ("", "/"),
    ("https://evil.example/", "/"),
    ("//evil.example/path", "/"),
    ("/\\evil.example", "/"),
    ("javascript:alert(1)", "/"),
    ("account", "/"),
    ("/api/v1/auth/me", "/"),
    ("/backoffice/dashboard", "/"),
    ("/login", "/"),
    ("/LOGIN?x=1", "/"),
    ("/ok\r\nSet-Cookie: x=1", "/"),
    ("/" + "a" * 600, "/"),
])
def test_safe_next_path(candidate, expected):
    assert safe_next_path(candidate) == expected


def test_state_round_trip_returns_next_path():
    codec = OAuthStateCodec()
    issued = codec.issue("/account")
    verified = codec.verify(issued.cookie, issued.state)
    assert verified.next_path == "/account" and pkce_challenge(verified.code_verifier) == issued.code_challenge


def test_state_mismatch_and_missing_cookie_are_rejected():
    codec = OAuthStateCodec()
    issued = codec.issue("/account")
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(issued.cookie, "another-state")
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(None, issued.state)
    with pytest.raises(InvalidFlowTokenError):
        codec.verify(issued.cookie, None)


def test_flow_tokens_cannot_be_swapped():
    link = PendingLinkCodec().issue("fb-1", "ada@example.com", "/")
    state = OAuthStateCodec().issue("/")
    with pytest.raises(InvalidFlowTokenError):
        OAuthStateCodec().verify(link, "anything")
    with pytest.raises(InvalidFlowTokenError):
        PendingLinkCodec().read(state.cookie)


def test_flow_tokens_expire():
    codec = PendingLinkCodec()
    token = codec.issue("fb-1", "ada@example.com", "/")
    codec.ttl_seconds = -1
    with pytest.raises(InvalidFlowTokenError):
        codec.read(token)


# ---------- account rules ----------

class _Identities:
    def __init__(self, links: Dict[str, int], stamps: Optional[Dict[str, str]] = None):
        self.links = links
        self.stamps = {facebook_id: "current" for facebook_id in links} if stamps is None else stamps

    def credential_stamp_of(self, facebook_id: str) -> Optional[str]:
        return self.stamps.get(facebook_id)

    def user_id_for(self, facebook_id: str) -> Optional[int]:
        return self.links.get(facebook_id)


class _User:
    def __init__(self, id: int, email: str, customer: bool = True, active: bool = True):
        self.id, self.email, self.customer, self.active = id, email, customer, active


class _Accounts:
    def __init__(self, *users: _User):
        self.users = {u.id: u for u in users}

    def credential_stamp(self, user: Any) -> str:
        return "current"

    def get(self, user_id: int) -> Any:
        return self.users.get(user_id)

    def find_by_email(self, email: str) -> Any:
        return next((u for u in self.users.values() if u.email == email), None)

    def is_active_customer(self, user: Any) -> bool:
        return user.customer and user.active

    def is_customer(self, user: Any) -> bool:
        return user.customer


class _Pending:
    def __init__(self, user_ids=()):
        self.user_ids = set(user_ids)

    def is_pending(self, user_id: int) -> bool:
        return user_id in self.user_ids


def _resolve(profile: FacebookProfile, links=None, users=(), auto_create=True, pending=()):
    resolver = AccountResolver(_Identities(links or {}), _Accounts(*users), _Pending(pending), auto_create=auto_create)
    return resolver.resolve(profile)


@pytest.mark.parametrize("links", [{"fb-1": 1}, {}])
def test_pending_account_goes_back_to_the_missing_data(links):
    user = _User(1, "a@example.com", active=False)
    result = _resolve(FacebookProfile("fb-1", "a@example.com"), links, [user], pending=[1])
    assert result.kind is ResolutionKind.COMPLETE_PROFILE


def test_linked_identity_signs_in():
    user = _User(1, "ada@example.com")
    result = _resolve(FacebookProfile("fb-1", "other@example.com"), links={"fb-1": 1}, users=[user])
    assert result.kind is ResolutionKind.SIGN_IN and result.user is user


def test_linked_staff_or_disabled_account_is_refused():
    for user in (_User(1, "a@example.com", customer=False), _User(1, "a@example.com", active=False)):
        assert _resolve(FacebookProfile("fb-1", "a@example.com"), {"fb-1": 1}, [user]).kind is ResolutionKind.REFUSED


def test_missing_email_requires_email():
    assert _resolve(FacebookProfile("fb-1", None)).kind is ResolutionKind.EMAIL_REQUIRED


def test_existing_email_is_never_linked_automatically():
    user = _User(1, "ada@example.com")
    result = _resolve(FacebookProfile("fb-1", " Ada@Example.com "), users=[user])
    assert result.kind is ResolutionKind.LINK_REQUIRED and result.user is user


def test_existing_staff_email_is_refused():
    staff = _User(1, "admin@example.com", customer=False)
    assert _resolve(FacebookProfile("fb-1", "admin@example.com"), users=[staff]).kind is ResolutionKind.REFUSED


def test_unknown_email_creates_or_is_refused_by_setting():
    assert _resolve(FacebookProfile("fb-1", "new@example.com")).kind is ResolutionKind.CREATE
    refused = _resolve(FacebookProfile("fb-1", "new@example.com"), auto_create=False)
    assert refused.kind is ResolutionKind.REFUSED and refused.reason == "signup_disabled"


# ---------- Graph client ----------

def _graph_client(handler) -> FacebookGraphClient:
    config = MetaLoginConfig(app_id=APP_ID, app_secret=APP_SECRET)
    return FacebookGraphClient(config, http=httpx.Client(transport=httpx.MockTransport(handler)))


def test_graph_client_exchanges_code_and_checks_the_app():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        if request.url.path.endswith("/oauth/access_token"):
            return httpx.Response(200, json={"access_token": "tok"})
        if request.url.path.endswith("/debug_token"):
            return httpx.Response(200, json={"data": {"is_valid": True, "app_id": APP_ID}})
        raise AssertionError(request.url)

    assert _graph_client(handler).exchange_code("code", "https://shop/cb") == "tok"
    assert all(f"/{DEFAULT_GRAPH_VERSION}/" in str(url) for url in seen)


def test_graph_client_rejects_tokens_of_another_app():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/oauth/access_token"):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(200, json={"data": {"is_valid": True, "app_id": "999"}})

    with pytest.raises(FacebookOAuthError):
        _graph_client(handler).exchange_code("code", "https://shop/cb")


def test_graph_client_maps_errors_without_leaking_secrets():
    client = _graph_client(lambda r: httpx.Response(400, json={"error": {"code": 100, "message": "bad"}}))
    with pytest.raises(FacebookOAuthError) as info:
        client.exchange_code("code", "https://shop/cb")
    assert APP_SECRET not in str(info.value)


def test_graph_client_fetches_profile_with_appsecret_proof():
    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        expected = hmac.new(APP_SECRET.encode(), b"tok", hashlib.sha256).hexdigest()
        assert params["appsecret_proof"] == expected
        return httpx.Response(200, json={"id": "fb-7", "email": "ada@example.com", "first_name": "Ada"})

    profile = _graph_client(handler).fetch_profile("tok")
    assert (profile.id, profile.email, profile.first_name, profile.last_name) == ("fb-7", "ada@example.com", "Ada", None)


def test_authorization_url_asks_again_for_email_on_rerequest():
    client = _graph_client(lambda r: httpx.Response(500))
    url = client.authorization_url("https://shop/cb", "st", rerequest=True)
    query = parse_qs(urlsplit(url).query)
    assert query["client_id"] == [APP_ID] and query["state"] == ["st"] and query["auth_type"] == ["rerequest"]
    assert "email" in query["scope"][0]


# ---------- plugin declaration ----------

def test_plugin_declares_its_capabilities():
    plugin = MetaLoginPlugin()
    assert plugin.id == "meta_login"
    assert MetaLoginIdentityORM in plugin.get_models()
    assert plugin.get_api_router() is not None
    assert "meta_login/templates/storefront.jinja2" in plugin.get_storefront_hooks()["storefront_scripts"]
    keys = {field["key"] for field in plugin.get_extra_settings_schema()}
    assert {APP_ID_KEY, APP_SECRET_KEY, AUTO_CREATE_KEY} <= keys


def test_plugin_adds_its_button_to_the_login_page_hook():
    from app.core.plugin_contracts import STOREFRONT_LOGIN_HOOK
    hooks = MetaLoginPlugin().get_storefront_hooks()
    assert hooks[STOREFRONT_LOGIN_HOOK] == ["meta_login/templates/login_hook.jinja2"]
    # The real plugin manager (plugin enabled by default) renders it on /login.
    page = TestClient(app).get("/login")
    assert page.status_code == 200
    assert 'id="metaLoginHook" class="hidden"' in page.text
    assert "/api/v1/plugins/meta_login/config" in page.text


def test_app_secret_setting_is_encrypted_and_masked_by_the_core():
    from app.core.security.sensitive import is_sensitive_key
    assert is_sensitive_key(APP_SECRET_KEY)


# ---------- HTTP flow ----------

def test_unconfigured_plugin_hides_the_button_and_refuses_to_start():
    http = TestClient(app)
    assert http.get(f"{API}/config").json()["enabled"] is False
    assert http.get(f"{API}/start", follow_redirects=False).status_code == 404


def test_config_never_exposes_the_secret(configured):
    body = TestClient(app).get(f"{API}/config").json()
    assert body["enabled"] is True
    assert APP_SECRET not in json.dumps(body)


def test_completed_signup_signs_in_without_duplicates_when_facebook_email_is_trusted(configured):
    _set_extra({CONFIRM_EMAIL_KEY: False})
    email = _unique_email()
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, email, "Ada", "Lovelace"))
    http = TestClient(app)

    response = _login_round_trip(http)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/account#")
    assert _fragment(response)["meta_login"] == "profile_required"
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 200

    user_id = _linked_user_id(facebook_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        assert user.email == email and user.role.name == "customer"
        assert user.email_verified_at is not None

    # Second time: the same account, no duplicate.
    again = _login_round_trip(TestClient(app))
    assert _fragment(again)["meta_login"] == "session"
    assert _linked_user_id(facebook_id) == user_id
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 1


def test_callback_with_a_forged_state_is_rejected(configured):
    email = _unique_email()
    _use_profile(FacebookProfile("fb-forged", email))
    http = TestClient(app)
    http.get(f"{API}/start", follow_redirects=False)
    response = http.get(f"{API}/callback", params={"code": "c", "state": "forged"}, follow_redirects=False)
    assert _fragment(response) == {"meta_login": "error", "reason": "expired"}
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 0


def test_start_ignores_an_external_next(configured):
    _use_profile(FacebookProfile("fb-x", _unique_email()))
    response = _login_round_trip(TestClient(app), next_path="https://evil.example/")
    assert response.headers["location"].startswith("/#")


def test_cancelled_and_failed_facebook_logins(configured):
    _use_profile(FacebookProfile("fb-c", _unique_email()), fail=True)
    http = TestClient(app)
    start = http.get(f"{API}/start", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cancelled = http.get(f"{API}/callback", params={"error": "access_denied", "state": state}, follow_redirects=False)
    assert _fragment(cancelled)["meta_login"] == "cancelled"

    failed = _login_round_trip(TestClient(app))
    assert _fragment(failed) == {"meta_login": "error", "reason": "facebook"}


def test_existing_account_is_linked_only_with_its_password(configured):
    email = _unique_email("existing")
    user_id = _create_user(email)
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, email))
    http = TestClient(app)

    response = _login_round_trip(http)
    assert _fragment(response)["meta_login"] == "link_required"
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    assert _linked_user_id(facebook_id) is None

    wrong = http.post(f"{API}/link", json={"password": "wrong-password"})
    assert wrong.status_code == 401
    assert _linked_user_id(facebook_id) is None

    ok = http.post(f"{API}/link", json={"password": PASSWORD})
    assert ok.status_code == 200, ok.text
    assert ok.json() == {"status": "session", "next": "/account"}
    assert CUSTOMER_TOKEN_COOKIE in ok.cookies
    assert _linked_user_id(facebook_id) == user_id


def test_link_without_a_pending_identity_is_rejected(configured):
    response = TestClient(app).post(f"{API}/link", json={"password": PASSWORD})
    assert response.status_code == 400


def test_staff_accounts_can_never_use_facebook(configured):
    email = _unique_email("staff")
    _create_user(email, role="admin")
    _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", email))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response) == {"meta_login": "refused", "reason": "account_not_allowed"}
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies


def test_two_factor_accounts_still_need_their_code(configured):
    email = _unique_email("twofa")
    user_id = _create_user(email, two_factor=True)
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    with TestingSessionLocal() as db:
        db.add(MetaLoginIdentityORM(facebook_id=facebook_id, user_id=user_id))  # unstamped, same email
        db.commit()
    _use_profile(FacebookProfile(facebook_id, email))

    response = _login_round_trip(TestClient(app))
    fragment = _fragment(response)
    assert fragment == {"meta_login": "two_factor"}  # the pre-auth token stays in an HttpOnly cookie
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies


def test_auto_create_can_be_switched_off(configured):
    _set_extra({AUTO_CREATE_KEY: False})
    email = _unique_email()
    _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", email))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response) == {"meta_login": "refused", "reason": "signup_disabled"}
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=email).count() == 0


def test_missing_email_asks_for_it(configured):
    _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", None))
    response = _login_round_trip(TestClient(app))
    assert _fragment(response)["meta_login"] == "email_required"


def test_data_deletion_unlinks_and_reports_status(configured):
    email = _unique_email()
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, email))
    _login_round_trip(TestClient(app))
    assert _linked_user_id(facebook_id) is not None

    http = TestClient(app)
    signed = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": facebook_id})
    response = http.post(f"{API}/data-deletion", data={"signed_request": signed})
    assert response.status_code == 200
    body = response.json()
    assert body["url"].endswith(f"/deletion-status/{body['confirmation_code']}")
    assert _linked_user_id(facebook_id) is None

    status_response = http.get(f"{API}/deletion-status/{body['confirmation_code']}")
    assert status_response.json()["status"] == "completed"
    assert http.get(f"{API}/deletion-status/{'0' * 32}").status_code == 404
    assert http.get(f"{API}/deletion-status/not-a-code").status_code == 404


def test_privacy_callbacks_reject_bad_signatures(configured):
    http = TestClient(app)
    forged = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "1"}, secret="wrong")
    assert http.post(f"{API}/data-deletion", data={"signed_request": forged}).status_code == 400
    assert http.post(f"{API}/deauthorize", data={"signed_request": forged}).status_code == 400


def test_deauthorize_unlinks(configured):
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, _unique_email()))
    _login_round_trip(TestClient(app))
    signed = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": facebook_id})
    assert TestClient(app).post(f"{API}/deauthorize", data={"signed_request": signed}).json() == {"success": True}
    assert _linked_user_id(facebook_id) is None


VALID_PROFILE = {"first_name": "Ada", "last_name": "Lovelace", "tax_country": "IT", "tax_id": "RSSMRA80A01H501U"}


def _account(facebook_id: str):
    user_id = _linked_user_id(facebook_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        pending = db.query(MetaLoginPendingProfileORM).filter_by(user_id=user_id).count()
        return user.is_active, user.tax_id, pending


def test_signup_stays_disabled_until_the_missing_data_is_provided(configured):
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, _unique_email(), "Ada", None))

    for _ in range(2):  # every login asks again
        http = TestClient(app)
        response = _login_round_trip(http)
        assert _fragment(response) == {"meta_login": "profile_required"}
        assert CUSTOMER_TOKEN_COOKIE not in response.cookies
        assert _account(facebook_id) == (False, None, 1)

    form = http.get(f"{API}/profile").json()
    assert form["first_name"] == "Ada" and form["tax_countries"]
    for invalid in ({"tax_id": ""}, {"tax_id": "WRONG"}, {"last_name": " "}, {"password": "weak"}):
        assert http.post(f"{API}/profile", json={**VALID_PROFILE, **invalid}).status_code == 400
    assert _account(facebook_id) == (False, None, 1)

    done = http.post(f"{API}/profile", json={**VALID_PROFILE, "password": PASSWORD})
    assert done.status_code == 200, done.text
    assert done.json() == {"status": "session", "next": "/account", "confirm_email": True}
    assert CUSTOMER_TOKEN_COOKIE in done.cookies
    active, tax_id, pending = _account(facebook_id)
    assert active and tax_id and tax_id != VALID_PROFILE["tax_id"] and pending == 0
    assert _fragment(_login_round_trip(TestClient(app)))["meta_login"] == "session"


def test_profile_without_a_pending_signup_is_rejected(configured):
    http = TestClient(app)
    assert http.get(f"{API}/profile").status_code == 410
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 410


def test_pending_signup_survives_a_deauthorization(configured):
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, _unique_email()))
    http = TestClient(app)
    _login_round_trip(http)
    signed = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": facebook_id})
    http.post(f"{API}/deauthorize", data={"signed_request": signed})
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 410
    assert _fragment(_login_round_trip(TestClient(app)))["meta_login"] == "profile_required"


def test_stale_signups_are_deleted_after_the_retention_period(configured):
    from datetime import timedelta
    from app.core.utils import utc_now
    from app.plugins.meta_login.jobs import purge_stale_signups

    stale, recent, activated = (f"fb-{uuid.uuid4().hex[:8]}" for _ in range(3))
    emails = {}
    for facebook_id in (stale, recent, activated):
        emails[facebook_id] = _unique_email()
        _use_profile(FacebookProfile(facebook_id, emails[facebook_id]))
        _login_round_trip(TestClient(app))
    ids = {f: _linked_user_id(f) for f in emails}
    with TestingSessionLocal() as db:
        old = db.query(MetaLoginPendingProfileORM).filter(
            MetaLoginPendingProfileORM.user_id.in_([ids[stale], ids[activated]]))
        old.update({"created_at": utc_now() - timedelta(days=31)}, synchronize_session=False)
        db.get(UserORM, ids[activated]).is_active = True
        db.commit()

    assert purge_stale_signups() == [ids[stale]]
    with TestingSessionLocal() as db:
        assert db.query(UserORM).filter_by(email=emails[stale]).count() == 0
        assert db.get(UserORM, ids[recent]) is not None and db.get(UserORM, ids[activated]) is not None
    assert _linked_user_id(stale) is None


def test_plugin_declares_the_purge_job():
    assert [job.name for job in MetaLoginPlugin().get_background_jobs()] == ["meta-login-stale-signups-purge"]


def _completed_account(facebook_id: str, email: Optional[str] = None) -> int:
    _use_profile(FacebookProfile(facebook_id, email or _unique_email(), "Ada", "Lovelace"))
    http = TestClient(app)
    _login_round_trip(http)
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 200
    return _linked_user_id(facebook_id)


@pytest.fixture
def sqlite_without_foreign_keys():
    from sqlalchemy import event
    from tests.conftest import test_engine

    def off(connection, *_):
        connection.execute("PRAGMA foreign_keys = OFF")

    event.listen(test_engine, "checkout", off)
    yield
    event.remove(test_engine, "checkout", off)


def test_deleting_an_account_removes_its_facebook_link(configured, sqlite_without_foreign_keys):
    from app.controllers.user import UserController

    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(facebook_id)
    with TestingSessionLocal() as db:
        UserController(db=db).delete(user_id)
    assert _linked_user_id(facebook_id) is None


@pytest.mark.parametrize("stamps,email,expected", [
    ({"fb-1": "old"}, "ada@example.com", ResolutionKind.LINK_REQUIRED),
    ({}, "ada@example.com", ResolutionKind.SIGN_IN),
    ({}, "someone@else.com", ResolutionKind.LINK_REQUIRED),
])
def test_voided_or_unstamped_links(stamps, email, expected):
    resolver = AccountResolver(_Identities({"fb-1": 1}, stamps), _Accounts(_User(1, "ada@example.com")), _Pending())
    assert resolver.resolve(FacebookProfile("fb-1", email)).kind is expected


@pytest.mark.parametrize("field", ["password", "email"])
def test_changing_password_or_email_voids_the_link_until_confirmed(configured, field):
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(facebook_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        if field == "password":
            user.password = get_password_hasher().hash(PASSWORD)
        else:
            user.password, user.email = get_password_hasher().hash(PASSWORD), _unique_email("moved")
        db.commit()
    http = TestClient(app)
    response = _login_round_trip(http)
    assert _fragment(response)["meta_login"] == "link_required"
    assert CUSTOMER_TOKEN_COOKIE not in response.cookies
    assert http.post(f"{API}/link", json={"password": PASSWORD}).json()["status"] == "session"
    assert _fragment(_login_round_trip(TestClient(app)))["meta_login"] == "session"


def test_customer_can_unlink_facebook(configured):
    from tests.conftest import make_auth_headers

    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(facebook_id)
    assert TestClient(app).get(f"{API}/account").status_code == 401
    http = TestClient(app, headers=make_auth_headers("customer", user_id=user_id))
    assert http.get(f"{API}/account").json() == {"linked": True}
    assert http.delete(f"{API}/account").json() == {"linked": False}
    assert _linked_user_id(facebook_id) is None


def test_account_page_offers_to_unlink():
    from app.core.plugin_contracts import STOREFRONT_PROFILE_HOOK

    assert MetaLoginPlugin().get_storefront_hooks()[STOREFRONT_PROFILE_HOOK] == ["meta_login/templates/profile_hook.jinja2"]


def _totp_account(email: str) -> str:
    """Give the account a real TOTP secret; returns it."""
    from app.core.security.crypto import encrypt_field
    from app.core.totp import generate_totp_secret

    secret = generate_totp_secret()
    with TestingSessionLocal() as db:
        user = db.query(UserORM).filter_by(email=email).one()
        user.totp_secret = encrypt_field(secret)
        db.commit()
    return secret


@pytest.fixture
def sent_emails(monkeypatch):
    from app.services.email.models import EmailResult

    sent = []

    class _Service:
        def send(self, message):
            sent.append(message)
            return EmailResult(success=True)

    monkeypatch.setattr("app.plugins.meta_login.core_adapter.get_email_service", lambda db=None: _Service())
    return sent


def test_link_waits_for_the_second_factor_and_warns_the_owner(configured, sent_emails):
    from app.core.totp import get_totp_code
    from app.db.models import AuditLogORM

    email = _unique_email("tfa-link")
    user_id = _create_user(email, two_factor=True)
    secret = _totp_account(email)
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, email))
    http = TestClient(app)
    _login_round_trip(http)

    step = http.post(f"{API}/link", json={"password": PASSWORD})
    assert step.json() == {"status": "two_factor", "next": "/account"}
    assert _linked_user_id(facebook_id) is None and not sent_emails

    assert http.post(f"{API}/two-factor", json={"code": "000000x"}).status_code == 400
    assert _linked_user_id(facebook_id) is None
    done = http.post(f"{API}/two-factor", json={"code": get_totp_code(secret)})
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "session" and CUSTOMER_TOKEN_COOKIE in done.cookies
    assert _linked_user_id(facebook_id) == user_id
    assert [m.to for m in sent_emails] == [email]
    with TestingSessionLocal() as db:
        assert db.query(AuditLogORM).filter_by(user_id=user_id, action="meta_login.link").count() == 1


def test_second_factor_without_a_pending_sign_in_is_rejected(configured):
    assert TestClient(app).post(f"{API}/two-factor", json={"code": "123456"}).status_code == 410


def test_new_signups_must_confirm_their_email_before_ordering(configured):
    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    user_id = _completed_account(facebook_id)
    with TestingSessionLocal() as db:
        user = db.get(UserORM, user_id)
        assert user.is_active and user.email_verified_at is None
        assert user.email_verification_token and user.email_verification_pending_since
    assert _fragment(_login_round_trip(TestClient(app)))["meta_login"] == "session"


def test_staff_can_block_a_pending_signup(configured):
    from app.controllers.user import UserController
    from app.schemas.user import UserUpdate

    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    _use_profile(FacebookProfile(facebook_id, _unique_email()))
    http = TestClient(app)
    _login_round_trip(http)
    with TestingSessionLocal() as db:
        UserController(db=db).update(_linked_user_id(facebook_id), UserUpdate(is_active=False), require_current_password=False)
    assert http.post(f"{API}/profile", json=VALID_PROFILE).status_code == 410
    assert _fragment(_login_round_trip(TestClient(app))) == {"meta_login": "refused", "reason": "account_not_allowed"}


def test_login_round_trips_are_rate_limited(configured):
    _use_profile(FacebookProfile("fb-rate", _unique_email()), fail=True)
    http = TestClient(app)
    codes = [http.get(f"{API}/start", follow_redirects=False).status_code for _ in range(flow_limiter.current_limit + 1)]
    assert codes[0] == 303 and codes[-1] == 429


def test_graph_client_closes_only_its_own_connections():
    config = MetaLoginConfig(app_id=APP_ID, app_secret=APP_SECRET)
    own, shared = FacebookGraphClient(config), httpx.Client()
    own.close()
    FacebookGraphClient(config, http=shared).close()
    assert own._http.is_closed and not shared.is_closed


@pytest.mark.parametrize("age", [None, "text", 7200, -3600])
def test_signed_request_rejects_stale_or_undated_payloads(age):
    issued_at = int(time.time()) - age if isinstance(age, int) else age
    raw = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": "42", "issued_at": issued_at})
    with pytest.raises(SignedRequestError):
        parse_signed_request(raw, APP_SECRET)


def test_replayed_privacy_requests_change_nothing(configured):
    from app.plugins.meta_login.models import MetaDeletionRequestORM

    facebook_id = f"fb-{uuid.uuid4().hex[:8]}"
    signed = make_signed_request({"algorithm": "HMAC-SHA256", "user_id": facebook_id, "issued_at": int(time.time()) - 60})
    http = TestClient(app)
    codes = {http.post(f"{API}/data-deletion", data={"signed_request": signed}).json()["confirmation_code"] for _ in range(3)}
    assert len(codes) == 1
    with TestingSessionLocal() as db:
        assert db.query(MetaDeletionRequestORM).filter_by(confirmation_code=codes.pop()).count() == 1

    _completed_account(facebook_id)  # linked again after the request was issued
    assert http.post(f"{API}/deauthorize", data={"signed_request": signed}).status_code == 200
    assert _linked_user_id(facebook_id) is not None


def test_the_code_is_exchanged_with_its_pkce_verifier_and_the_callback_works_once(configured):
    client = _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", _unique_email()))
    http = TestClient(app)
    start = http.get(f"{API}/start", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    cookie = http.cookies.get("zenshop_meta_login_state")
    params = {"code": "c", "state": state}
    assert _fragment(http.get(f"{API}/callback", params=params, follow_redirects=False))["meta_login"] == "profile_required"
    assert pkce_challenge(client.code_verifier) == client.code_challenge
    replay = TestClient(app, cookies={"zenshop_meta_login_state": cookie})
    assert _fragment(replay.get(f"{API}/callback", params=params, follow_redirects=False))["reason"] == "expired"


def test_a_pending_link_is_used_once(configured):
    email = _unique_email("once")
    _create_user(email)
    _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", email))
    http = TestClient(app)
    _login_round_trip(http)
    cookie = http.cookies.get("zenshop_meta_login_link")
    assert http.post(f"{API}/link", json={"password": PASSWORD}).status_code == 200
    replay = TestClient(app, cookies={"zenshop_meta_login_link": cookie})
    assert replay.post(f"{API}/link", json={"password": PASSWORD}).status_code == 400


def test_link_asks_for_the_captcha_on_the_plugin_page(configured):
    from types import SimpleNamespace
    from app.core.exceptions import DomainValidationError
    from app.routes.captcha import get_captcha_service

    class _Captcha:
        def widget_for(self, action):
            return SimpleNamespace()

        def verify(self, action, token, remote_ip=None):
            if token != "solved":
                raise DomainValidationError("captcha")

    app.dependency_overrides[get_captcha_service] = lambda: _Captcha()
    try:
        email = _unique_email("captcha")
        _create_user(email)
        _use_profile(FacebookProfile(f"fb-{uuid.uuid4().hex[:8]}", email))
        http = TestClient(app)
        assert _login_round_trip(http).headers["location"] == f"{API}/link-page"
        page = http.get(f"{API}/link-page")
        assert page.status_code == 200 and 'id="metaLinkForm"' in page.text
        assert http.post(f"{API}/link", json={"password": PASSWORD}).status_code == 400
        solved = http.post(f"{API}/link", json={"password": PASSWORD}, headers={"X-Captcha-Token": "solved"})
        assert solved.status_code == 200, solved.text
    finally:
        app.dependency_overrides.pop(get_captcha_service, None)


def test_graph_secrets_never_reach_the_request_log(caplog):
    import logging

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/oauth/access_token"):
            return httpx.Response(200, json={"access_token": "USERTOKEN123"})
        return httpx.Response(200, json={"data": {"is_valid": True, "app_id": APP_ID}})

    with caplog.at_level(logging.INFO, logger="httpx"):
        _graph_client(handler).exchange_code("SECRETCODE123", "https://shop/cb", "VERIFIER123")
    text = "\n".join(caplog.messages)
    assert "graph.facebook.com" in text
    for secret in (APP_SECRET, "SECRETCODE123", "USERTOKEN123", "VERIFIER123"):
        assert secret not in text
