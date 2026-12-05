"""Short-lived sealed tokens of the login flow and the post-login redirect policy.

- ``OAuthStateCodec``: CSRF protection of the OAuth round trip (random ``state`` echoed by Facebook,
  bound to a sealed cookie that also carries where to go afterwards).
- ``PendingLinkCodec``: the Facebook identity waiting for the customer's password before being linked.
- ``PendingProfileCodec``: the Facebook sign-up waiting for the missing account data.
- ``TwoFactorCodec``: the sign-in waiting for the second factor (the core pre-auth token never reaches
  scripts or URLs) and the link to create once it is given.
All are sealed (encrypted + authenticated) with a distinct purpose, so one can never be replayed as the other.
"""

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlsplit

from app.core.security.crypto import seal_payload, unseal_payload

STATE_PURPOSE = "meta_login.state"
LINK_PURPOSE = "meta_login.link"
PROFILE_PURPOSE = "meta_login.profile"
TWO_FACTOR_PURPOSE = "meta_login.two_factor"
STATE_TTL_SECONDS = 600
LINK_TTL_SECONDS = 600
PROFILE_TTL_SECONDS = 1800
TWO_FACTOR_TTL_SECONDS = 300  # the lifetime of the core pre-auth token
DEFAULT_NEXT_PATH = "/"
MAX_NEXT_LENGTH = 512
# Customer-facing pages only: never send a freshly signed-in customer to the API, the backoffice or /login
# (the /login page does not run plugin scripts, so the outcome could not be shown there).
_FORBIDDEN_PREFIXES = ("/api", "/backoffice", "/login", "/static")

Sealer = Callable[..., str]
Unsealer = Callable[..., Dict[str, Any]]


class InvalidFlowTokenError(ValueError):
    """The token is missing, tampered with, expired or meant for another step."""


def safe_next_path(candidate: Optional[str]) -> str:
    """A same-site storefront path to return to; anything else (absolute URLs, ``//host``, ...) becomes ``/``."""
    if not candidate or not isinstance(candidate, str) or len(candidate) > MAX_NEXT_LENGTH:
        return DEFAULT_NEXT_PATH
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate) or "\\" in candidate:
        return DEFAULT_NEXT_PATH
    if not candidate.startswith("/") or candidate.startswith("//"):
        return DEFAULT_NEXT_PATH
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return DEFAULT_NEXT_PATH
    path = parts.path or DEFAULT_NEXT_PATH
    lowered = path.lower()
    if any(lowered == p or lowered.startswith(p + "/") for p in _FORBIDDEN_PREFIXES):
        return DEFAULT_NEXT_PATH
    return path + (f"?{parts.query}" if parts.query else "")


class _SealedCodec:
    purpose: str
    ttl_seconds: int

    def __init__(self, seal: Sealer = seal_payload, unseal: Unsealer = unseal_payload):
        self._seal = seal
        self._unseal = unseal

    def _encode(self, data: Dict[str, Any]) -> str:
        return self._seal(data, purpose=self.purpose)

    def _decode(self, token: Optional[str]) -> Dict[str, Any]:
        if not token:
            raise InvalidFlowTokenError("missing token")
        try:
            return self._unseal(token, self.ttl_seconds, expected_purpose=self.purpose)
        except ValueError as exc:
            raise InvalidFlowTokenError(str(exc)) from exc


@dataclass(frozen=True)
class IssuedState:
    state: str  # sent to Facebook in the authorization URL
    cookie: str  # kept by the browser, checked on the callback
    code_challenge: str = ""  # PKCE: the code is useless without the verifier sealed in the cookie


@dataclass(frozen=True)
class VerifiedState:
    next_path: str
    code_verifier: str


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


class OAuthStateCodec(_SealedCodec):
    purpose = STATE_PURPOSE
    ttl_seconds = STATE_TTL_SECONDS

    def issue(self, next_path: Optional[str], rerequest: bool = False) -> IssuedState:
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        cookie = self._encode(
            {"state": state, "next": safe_next_path(next_path), "rerequest": bool(rerequest), "verifier": verifier}
        )
        return IssuedState(state=state, cookie=cookie, code_challenge=pkce_challenge(verifier))

    def verify(self, cookie: Optional[str], returned_state: Optional[str]) -> VerifiedState:
        """What ``cookie`` carried, when ``returned_state`` is the one bound to it."""
        data = self._decode(cookie)
        expected = str(data.get("state") or "")
        if not expected or not returned_state or not hmac.compare_digest(expected, str(returned_state)):
            raise InvalidFlowTokenError("state mismatch")
        return VerifiedState(safe_next_path(data.get("next")), str(data.get("verifier") or ""))


@dataclass(frozen=True)
class PendingLink:
    facebook_id: str
    email: str
    next_path: str


class PendingLinkCodec(_SealedCodec):
    purpose = LINK_PURPOSE
    ttl_seconds = LINK_TTL_SECONDS

    def issue(self, facebook_id: str, email: str, next_path: str) -> str:
        return self._encode({"fb": str(facebook_id), "email": email, "next": safe_next_path(next_path)})

    def read(self, token: Optional[str]) -> PendingLink:
        data = self._decode(token)
        facebook_id, email = str(data.get("fb") or ""), str(data.get("email") or "")
        if not facebook_id or not email:
            raise InvalidFlowTokenError("incomplete link token")
        return PendingLink(facebook_id=facebook_id, email=email, next_path=safe_next_path(data.get("next")))


@dataclass(frozen=True)
class PendingSignup:
    facebook_id: str
    user_id: int
    next_path: str


class PendingProfileCodec(_SealedCodec):
    purpose = PROFILE_PURPOSE
    ttl_seconds = PROFILE_TTL_SECONDS

    def issue(self, facebook_id: str, user_id: int, next_path: str) -> str:
        return self._encode({"fb": str(facebook_id), "uid": int(user_id), "next": safe_next_path(next_path)})

    def read(self, token: Optional[str]) -> PendingSignup:
        data = self._decode(token)
        facebook_id, user_id = str(data.get("fb") or ""), data.get("uid")
        if not facebook_id or not isinstance(user_id, int):
            raise InvalidFlowTokenError("incomplete profile token")
        return PendingSignup(facebook_id=facebook_id, user_id=user_id, next_path=safe_next_path(data.get("next")))


@dataclass(frozen=True)
class PendingSecondFactor:
    pre_auth_token: str
    next_path: str
    facebook_id: str = ""  # set when the link is created only after the second factor
    user_id: int = 0


class TwoFactorCodec(_SealedCodec):
    purpose = TWO_FACTOR_PURPOSE
    ttl_seconds = TWO_FACTOR_TTL_SECONDS

    def issue(self, pre_auth_token: str, next_path: str, facebook_id: str = "", user_id: int = 0) -> str:
        return self._encode({"pre": pre_auth_token, "next": safe_next_path(next_path), "fb": facebook_id, "uid": user_id})

    def read(self, token: Optional[str]) -> PendingSecondFactor:
        data = self._decode(token)
        if not data.get("pre"):
            raise InvalidFlowTokenError("incomplete two factor token")
        return PendingSecondFactor(
            pre_auth_token=str(data["pre"]), next_path=safe_next_path(data.get("next")),
            facebook_id=str(data.get("fb") or ""), user_id=int(data.get("uid") or 0),
        )
