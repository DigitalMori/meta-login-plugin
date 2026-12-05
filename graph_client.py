"""Facebook Login over the Graph API (server-side authorization code flow)."""

import hashlib
import hmac
from typing import Any, Dict, Optional, Protocol
from urllib.parse import urlencode

import httpx

from app.plugins.meta_login.account_linker import FacebookProfile
from app.plugins.meta_login.config import MetaLoginConfig
from app.plugins.meta_login.log_redaction import redact_requests_to

DIALOG_BASE_URL = "https://www.facebook.com"
GRAPH_BASE_URL = "https://graph.facebook.com"
SCOPES = "public_profile,email"
TIMEOUT_SECONDS = 10.0

redact_requests_to("graph.facebook.com")


class FacebookOAuthError(Exception):
    """Facebook refused the code/token or answered something unusable (never shown verbatim to customers)."""


class IFacebookOAuthClient(Protocol):
    def authorization_url(self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "") -> str: ...

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str = "") -> str: ...

    def fetch_profile(self, access_token: str) -> FacebookProfile: ...


class FacebookGraphClient:
    def __init__(self, config: MetaLoginConfig, http: Optional[httpx.Client] = None):
        self._config = config
        self._owns_http = http is None
        self._http = http or httpx.Client(timeout=TIMEOUT_SECONDS)

    def close(self) -> None:
        """Release the connections of the client created here (an injected one belongs to its owner)."""
        if self._owns_http:
            self._http.close()

    def _graph_url(self, path: str) -> str:
        return f"{GRAPH_BASE_URL}/{self._config.graph_version}/{path.lstrip('/')}"

    def authorization_url(self, redirect_uri: str, state: str, rerequest: bool = False, code_challenge: str = "") -> str:
        params = {
            "client_id": self._config.app_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "response_type": "code",
            "scope": SCOPES,
        }
        if rerequest:
            params["auth_type"] = "rerequest"
        if code_challenge:
            params.update(code_challenge=code_challenge, code_challenge_method="S256")
        return f"{DIALOG_BASE_URL}/{self._config.graph_version}/dialog/oauth?{urlencode(params)}"

    def _get(self, path: str, params: Dict[str, Any]) -> Dict[str, Any]:
        try:
            response = self._http.get(self._graph_url(path), params=params)
        except httpx.HTTPError as exc:
            raise FacebookOAuthError(f"Graph API unreachable: {exc.__class__.__name__}") from exc
        try:
            body = response.json()
        except ValueError as exc:
            raise FacebookOAuthError(f"Graph API answered non-JSON (HTTP {response.status_code})") from exc
        if response.status_code >= 400 or not isinstance(body, dict) or "error" in body:
            error = body.get("error", {}) if isinstance(body, dict) else {}
            code = error.get("code") if isinstance(error, dict) else None
            raise FacebookOAuthError(f"Graph API error (HTTP {response.status_code}, code {code})")
        return body

    def exchange_code(self, code: str, redirect_uri: str, code_verifier: str = "") -> str:
        """Access token for ``code``, after checking it was issued to this app (no token substitution)."""
        if not code:
            raise FacebookOAuthError("missing authorization code")
        params = {
            "client_id": self._config.app_id,
            "client_secret": self._config.app_secret,
            "redirect_uri": redirect_uri,
            "code": code,
        }
        if code_verifier:
            params["code_verifier"] = code_verifier
        body = self._get("oauth/access_token", params)
        token = str(body.get("access_token") or "")
        if not token:
            raise FacebookOAuthError("no access token in the code exchange")
        info = self._get("debug_token", {
            "input_token": token,
            "access_token": f"{self._config.app_id}|{self._config.app_secret}",
        }).get("data") or {}
        if not info.get("is_valid") or str(info.get("app_id")) != self._config.app_id:
            raise FacebookOAuthError("access token not valid for this app")
        return token

    def _appsecret_proof(self, access_token: str) -> str:
        return hmac.new(self._config.app_secret.encode("utf-8"), access_token.encode("utf-8"), hashlib.sha256).hexdigest()

    def fetch_profile(self, access_token: str) -> FacebookProfile:
        body = self._get("me", {
            "fields": "id,first_name,last_name,email",
            "access_token": access_token,
            "appsecret_proof": self._appsecret_proof(access_token),
        })
        facebook_id = str(body.get("id") or "").strip()
        if not facebook_id:
            raise FacebookOAuthError("profile without id")
        return FacebookProfile(
            id=facebook_id,
            email=(str(body["email"]).strip() or None) if body.get("email") else None,
            first_name=(str(body.get("first_name") or "").strip() or None),
            last_name=(str(body.get("last_name") or "").strip() or None),
        )
