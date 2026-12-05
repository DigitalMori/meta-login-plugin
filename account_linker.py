"""Which ZenShop account a Facebook identity signs in to (pure domain rules, no I/O).

1. Identity already linked -> sign in to that account (storefront customers only).
2. Facebook gave no email -> ask the customer to grant it.
   A password or email change voids the link: the password of that account confirms it again.
3. Email of an existing account -> never link automatically: the customer confirms with the password.
4. Unknown email -> create a customer account, when the store allows it.
An account created through Facebook and still waiting for its missing data goes back to that step.
Staff accounts (any non-customer role) and disabled accounts are never reachable through Facebook.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Protocol

from app.core.utils import normalize_email


class ResolutionKind(str, Enum):
    SIGN_IN = "sign_in"
    CREATE = "create"
    COMPLETE_PROFILE = "complete_profile"
    LINK_REQUIRED = "link_required"
    EMAIL_REQUIRED = "email_required"
    REFUSED = "refused"


@dataclass(frozen=True)
class FacebookProfile:
    id: str
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None

    @property
    def normalized_email(self) -> str:
        return normalize_email(self.email)


@dataclass(frozen=True)
class Resolution:
    kind: ResolutionKind
    user: Any = None
    reason: str = ""


class IIdentityLookup(Protocol):
    def user_id_for(self, facebook_id: str) -> Optional[int]: ...

    def credential_stamp_of(self, facebook_id: str) -> Optional[str]: ...


class IPendingProfileLookup(Protocol):
    def is_pending(self, user_id: int) -> bool: ...


class IAccountDirectory(Protocol):
    def get(self, user_id: int) -> Any: ...

    def find_by_email(self, email: str) -> Any: ...

    def is_active_customer(self, user: Any) -> bool: ...

    def is_customer(self, user: Any) -> bool: ...

    def credential_stamp(self, user: Any) -> str: ...


class AccountResolver:
    def __init__(
        self,
        identities: IIdentityLookup,
        accounts: IAccountDirectory,
        pending: IPendingProfileLookup,
        auto_create: bool = True,
    ):
        self._identities = identities
        self._accounts = accounts
        self._pending = pending
        self._auto_create = auto_create

    def resolve(self, profile: FacebookProfile) -> Resolution:
        linked_id = self._identities.user_id_for(profile.id)
        if linked_id is not None:
            user = self._accounts.get(linked_id)
            if user is not None:
                trusted = self._link_still_valid(profile, user)
                return self._existing(user, ResolutionKind.SIGN_IN if trusted else ResolutionKind.LINK_REQUIRED)

        email = profile.normalized_email
        if not email or "@" not in email:
            return Resolution(ResolutionKind.EMAIL_REQUIRED, reason="email_missing")

        existing = self._accounts.find_by_email(email)
        if existing is not None:
            return self._existing(existing, ResolutionKind.LINK_REQUIRED)

        if not self._auto_create:
            return Resolution(ResolutionKind.REFUSED, reason="signup_disabled")
        return Resolution(ResolutionKind.CREATE)

    def _link_still_valid(self, profile: FacebookProfile, user: Any) -> bool:
        stamp = self._identities.credential_stamp_of(profile.id)
        if stamp is None:  # linked before stamps existed: trusted only while the emails agree
            return bool(profile.normalized_email) and profile.normalized_email == normalize_email(user.email)
        return stamp == self._accounts.credential_stamp(user)

    def _existing(self, user: Any, when_active: ResolutionKind) -> Resolution:
        if self._accounts.is_active_customer(user):
            return Resolution(when_active, user=user)
        if self._accounts.is_customer(user) and self._pending.is_pending(user.id):
            return Resolution(ResolutionKind.COMPLETE_PROFILE, user=user)
        return Resolution(ResolutionKind.REFUSED, reason="account_not_allowed")
