"""Verification of the ``signed_request`` Meta posts to the deauthorize and data deletion callbacks."""

import base64
import binascii
import hashlib
import hmac
import json
import time
from typing import Any, Callable, Dict

MAX_SIGNED_REQUEST_LENGTH = 8192
MAX_AGE_SECONDS = 3600  # an intercepted request stops working after this
MAX_CLOCK_SKEW_SECONDS = 300


class SignedRequestError(ValueError):
    """The signed_request is malformed, uses another algorithm or was not signed with the app secret."""


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise SignedRequestError("signed_request is not valid base64url") from exc


def parse_signed_request(raw: str, app_secret: str, clock: Callable[[], float] = time.time) -> Dict[str, Any]:
    """Return the payload of ``raw`` (``<signature>.<payload>``) after checking its HMAC-SHA256 signature and age."""
    if not app_secret:
        raise SignedRequestError("app secret not configured")
    if not raw or not isinstance(raw, str) or len(raw) > MAX_SIGNED_REQUEST_LENGTH or raw.count(".") != 1:
        raise SignedRequestError("malformed signed_request")
    encoded_sig, encoded_payload = raw.split(".", 1)
    if not encoded_sig or not encoded_payload:
        raise SignedRequestError("malformed signed_request")

    signature = _b64url_decode(encoded_sig)
    expected = hmac.new(app_secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise SignedRequestError("signed_request signature mismatch")

    try:
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SignedRequestError("signed_request payload is not JSON") from exc
    if not isinstance(payload, dict):
        raise SignedRequestError("signed_request payload is not an object")
    if str(payload.get("algorithm", "")).upper() != "HMAC-SHA256":
        raise SignedRequestError("unsupported signed_request algorithm")
    if not str(payload.get("user_id") or "").strip():
        raise SignedRequestError("signed_request without user_id")
    issued_at = payload.get("issued_at")
    if not isinstance(issued_at, int) or not -MAX_CLOCK_SKEW_SECONDS <= clock() - issued_at <= MAX_AGE_SECONDS:
        raise SignedRequestError("signed_request is stale or without issued_at")
    return payload
