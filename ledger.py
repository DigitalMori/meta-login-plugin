"""Makes a sealed flow token usable once, across workers (core revocation store)."""

import hashlib
from typing import Protocol

from app.core.security.revocation import DatabaseRevocationBackend


class ISingleUseLedger(Protocol):
    def claim(self, token: str, ttl_seconds: int) -> bool:
        """True the first time ``token`` is claimed."""
        ...


class CoreSingleUseLedger:
    def __init__(self, backend: DatabaseRevocationBackend = None):
        self._backend = backend or DatabaseRevocationBackend()

    def claim(self, token: str, ttl_seconds: int) -> bool:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return self._backend.claim(f"meta_login:{digest}", ttl_seconds)
