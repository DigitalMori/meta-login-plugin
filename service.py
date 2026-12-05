"""Application services of the plugin: the login round trip, the sign-up completion and Meta's privacy callbacks.

They orchestrate the collaborators through small interfaces (DIP): the Graph client, the account
resolver rules, the identity store and the core adapter are all injected.
"""

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, Optional, Protocol

from app.core.utils import normalize_email
from app.schemas.auth import TokenResponse
from app.plugins.meta_login.account_linker import (
    AccountResolver,
    FacebookProfile,
    IAccountDirectory,
    ResolutionKind,
)
from app.plugins.meta_login.graph_client import IFacebookOAuthClient
from app.plugins.meta_login.profile import ProfileData, ProfileRules
from app.plugins.meta_login.state import (
    PendingLink,
    PendingLinkCodec,
    PendingProfileCodec,
    PendingSecondFactor,
    PendingSignup,
    TwoFactorCodec,
)


class OutcomeKind(str, Enum):
    SESSION = "session"
    TWO_FACTOR = "two_factor"
    PASSWORD_CHANGE = "password_change"
    LINK_REQUIRED = "link_required"
    PROFILE_REQUIRED = "profile_required"
    EMAIL_REQUIRED = "email_required"
    REFUSED = "refused"


@dataclass(frozen=True)
class LoginOutcome:
    kind: OutcomeKind
    token: Optional[TokenResponse] = None
    pending_link: Optional[str] = None
    pending_profile: Optional[str] = None
    pending_two_factor: Optional[str] = None
    reason: str = ""


class IIdentityStore(Protocol):
    def user_id_for(self, facebook_id: str) -> Optional[int]: ...

    def credential_stamp_of(self, facebook_id: str) -> Optional[str]: ...

    def link(self, facebook_id: str, user_id: int, credential_stamp: str) -> None: ...

    def touch_login(self, facebook_id: str, credential_stamp: str) -> None: ...

    def unlink(self, facebook_id: str, linked_before: Optional[datetime] = None) -> bool: ...


class IAccountRegistry(IAccountDirectory, Protocol):
    def create_customer(self, profile: FacebookProfile) -> Any:
        """A new customer account, disabled until ``activate``."""
        ...

    def activate(self, user: Any) -> None: ...

    def require_email_confirmation(self, user: Any) -> str:
        """Mark the address as unconfirmed; returns the token of the link to email."""
        ...

    def apply_profile(self, user: Any, data: ProfileData) -> None: ...

    def announce_registration(self, user: Any, verify_token: Optional[str] = None) -> None: ...


class IPendingProfiles(Protocol):
    def is_pending(self, user_id: int) -> bool: ...

    def add(self, user_id: int) -> None: ...

    def clear(self, user_id: int) -> None: ...


class ILinkEvents(Protocol):
    def record(self, user_id: int, action: str) -> None:
        """Audit entry, part of the current transaction."""
        ...

    def announce_linked(self, user: Any) -> None:
        """Tell the customer (call after the commit)."""
        ...


class ISessionStarter(Protocol):
    def start(self, user: Any) -> TokenResponse: ...


def outcome_for_token(token: TokenResponse) -> LoginOutcome:
    """What the browser has to do next with a core TokenResponse."""
    if token.requires_password_change:
        return LoginOutcome(OutcomeKind.PASSWORD_CHANGE)
    if token.requires_2fa:
        return LoginOutcome(OutcomeKind.TWO_FACTOR, token=token)
    return LoginOutcome(OutcomeKind.SESSION, token=token)


class SignupActivation:
    """The end of a sign-up, whichever step it comes from: activate, ask to confirm the email if the store
    wants it, commit and announce the new customer."""

    def __init__(self, accounts: IAccountRegistry, commit: Callable[[], None], confirm_email: bool = True):
        self._accounts = accounts
        self._commit = commit
        self._confirm_email = confirm_email

    def __call__(self, user: Any) -> None:
        self._accounts.activate(user)
        token = self._accounts.require_email_confirmation(user) if self._confirm_email else None
        self._commit()
        self._accounts.announce_registration(user, token)


class MetaLoginService:
    def __init__(
        self,
        oauth: IFacebookOAuthClient,
        identities: IIdentityStore,
        accounts: IAccountRegistry,
        sessions: ISessionStarter,
        links: PendingLinkCodec,
        commit: Callable[[], None],
        pending: IPendingProfiles,
        signups: PendingProfileCodec,
        rules: ProfileRules,
        events: "ILinkEvents",
        second_factors: TwoFactorCodec,
        activate: SignupActivation,
        auto_create: bool = True,
    ):
        self._oauth = oauth
        self._identities = identities
        self._accounts = accounts
        self._sessions = sessions
        self._links = links
        self._commit = commit
        self._pending = pending
        self._signups = signups
        self._rules = rules
        self._events = events
        self._second_factors = second_factors
        self._activate = activate
        self._resolver = AccountResolver(identities, accounts, pending, auto_create=auto_create)

    def complete(self, code: str, redirect_uri: str, next_path: str, code_verifier: str = "") -> LoginOutcome:
        """Finish the OAuth round trip. Raises ``FacebookOAuthError`` when Facebook does not confirm the user."""
        profile = self._oauth.fetch_profile(self._oauth.exchange_code(code, redirect_uri, code_verifier))
        resolution = self._resolver.resolve(profile)

        if resolution.kind is ResolutionKind.SIGN_IN:
            self._identities.touch_login(profile.id, self._accounts.credential_stamp(resolution.user))
            self._pending.clear(resolution.user.id)  # activated by the staff in the meantime
            self._commit()
            return self._outcome(self._sessions.start(resolution.user), next_path)

        if resolution.kind is ResolutionKind.CREATE:
            user = self._accounts.create_customer(profile)
            self._link(profile.id, user)
            if not self._rules.is_complete(user):
                self._pending.add(user.id)
                return self._ask_profile(profile.id, user.id, next_path)
            self._activate(user)
            return outcome_for_token(self._sessions.start(user))

        if resolution.kind is ResolutionKind.COMPLETE_PROFILE:
            self._link(profile.id, resolution.user)
            return self._ask_profile(profile.id, resolution.user.id, next_path)

        if resolution.kind is ResolutionKind.LINK_REQUIRED:
            # The account's own address: a voided link may belong to an account that changed it.
            pending = self._links.issue(profile.id, normalize_email(resolution.user.email), next_path)
            return LoginOutcome(OutcomeKind.LINK_REQUIRED, pending_link=pending)

        if resolution.kind is ResolutionKind.EMAIL_REQUIRED:
            return LoginOutcome(OutcomeKind.EMAIL_REQUIRED, reason=resolution.reason)
        return LoginOutcome(OutcomeKind.REFUSED, reason=resolution.reason)

    def _link(self, facebook_id: str, user: Any) -> None:
        self._identities.link(facebook_id, user.id, self._accounts.credential_stamp(user))

    def _ask_profile(self, facebook_id: str, user_id: int, next_path: str) -> LoginOutcome:
        self._commit()
        token = self._signups.issue(facebook_id, user_id, next_path)
        return LoginOutcome(OutcomeKind.PROFILE_REQUIRED, pending_profile=token)

    def link_confirmed(self, pending: PendingLink, password_check: TokenResponse) -> LoginOutcome:
        """The core login accepted the customer's password: link, unless a second step is still due."""
        user = self._accounts.find_by_email(pending.email)
        if user is None or not self._accounts.is_active_customer(user):
            return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
        if password_check.requires_password_change:
            return outcome_for_token(password_check)  # linked at a later sign-in, with the new password
        if password_check.requires_2fa:
            return self._outcome(password_check, pending.next_path, pending.facebook_id, user.id)
        self._link_existing(pending.facebook_id, user)
        return outcome_for_token(password_check)

    def second_factor_confirmed(self, pending: PendingSecondFactor, verified: TokenResponse) -> LoginOutcome:
        """The core accepted the code: create the link that was waiting for it, if any."""
        if pending.facebook_id and not verified.requires_password_change:
            user = self._accounts.get(pending.user_id)
            if user is None or not self._accounts.is_active_customer(user):
                return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
            self._link_existing(pending.facebook_id, user)
        return outcome_for_token(verified)

    def _link_existing(self, facebook_id: str, user: Any) -> None:
        """Link an account that existed before: traced and announced to its owner."""
        self._link(facebook_id, user)
        self._events.record(user.id, "meta_login.link")
        self._commit()
        self._events.announce_linked(user)

    def _outcome(self, token: TokenResponse, next_path: str, facebook_id: str = "", user_id: int = 0) -> LoginOutcome:
        outcome = outcome_for_token(token)
        if outcome.kind is not OutcomeKind.TWO_FACTOR:
            return outcome
        sealed = self._second_factors.issue(token.pre_auth_token or "", next_path, facebook_id, user_id)
        return LoginOutcome(OutcomeKind.TWO_FACTOR, pending_two_factor=sealed)




class SignupUnavailableError(ValueError):
    """The pending sign-up no longer exists (completed, unlinked or taken over by the staff)."""


class ProfileCompletionService:
    """Second step of a Facebook sign-up: store the missing data, then activate and sign in."""

    def __init__(
        self,
        identities: IIdentityStore,
        accounts: IAccountRegistry,
        pending: IPendingProfiles,
        sessions: ISessionStarter,
        rules: ProfileRules,
        activate: SignupActivation,
    ):
        self._identities = identities
        self._accounts = accounts
        self._pending = pending
        self._sessions = sessions
        self._rules = rules
        self._activate = activate

    def account(self, signup: PendingSignup) -> Any:
        """The account waiting for its data; raises ``SignupUnavailableError``."""
        user = None
        if self._identities.user_id_for(signup.facebook_id) == signup.user_id:
            user = self._accounts.get(signup.user_id)
        if (
            user is None
            or not self._accounts.is_customer(user)
            or user.is_active
            or not self._pending.is_pending(user.id)
        ):
            raise SignupUnavailableError("no pending sign-up")
        return user

    def complete(self, signup: PendingSignup, data: ProfileData) -> LoginOutcome:
        user = self.account(signup)
        self._accounts.apply_profile(user, self._rules.check(data))
        self._pending.clear(user.id)
        self._identities.touch_login(signup.facebook_id, self._accounts.credential_stamp(user))
        self._activate(user)
        return outcome_for_token(self._sessions.start(user))


class AccountLinkService:
    """The signed-in customer's own view of the Facebook link."""

    def __init__(self, identities: Any, events: "ILinkEvents", commit: Callable[[], None]):
        self._identities = identities
        self._events = events
        self._commit = commit

    def is_linked(self, user_id: int) -> bool:
        return self._identities.is_linked(user_id)

    def unlink(self, user_id: int) -> None:
        if not self._identities.is_linked(user_id):
            return
        self._identities.unlink_user(user_id)
        self._events.record(user_id, "meta_login.unlink")
        self._commit()


def hash_facebook_id(facebook_id: str) -> str:
    return hashlib.sha256(str(facebook_id).encode("utf-8")).hexdigest()


class IDeletionLog(Protocol):
    def record(self, confirmation_code: str, facebook_id_hash: str, status: str) -> None: ...

    def status_of(self, confirmation_code: str) -> Optional[str]: ...


class MetaPrivacyService:
    """Deauthorize and data deletion callbacks: the Facebook link is removed, accounts and orders stay.

    Repeating a request changes nothing: it only removes links older than itself, and it is logged once.
    """

    def __init__(self, identities: IIdentityStore, deletions: IDeletionLog, commit: Callable[[], None], code_key: str):
        self._identities = identities
        self._deletions = deletions
        self._commit = commit
        self._code_key = code_key.encode("utf-8")

    def deauthorize(self, payload: Dict[str, Any]) -> None:
        self._unlink(payload)
        self._commit()

    def delete_data(self, payload: Dict[str, Any]) -> str:
        """Remove the link and return the confirmation code Meta shows to the person."""
        self._unlink(payload)
        facebook_id = str(payload["user_id"])
        request_id = f"{facebook_id}:{payload['issued_at']}".encode("utf-8")
        code = hmac.new(self._code_key, request_id, hashlib.sha256).hexdigest()[:32]
        if self._deletions.status_of(code) is None:
            self._deletions.record(code, hash_facebook_id(facebook_id), "completed")
        self._commit()
        return code

    def status(self, confirmation_code: str) -> Optional[str]:
        return self._deletions.status_of(confirmation_code)

    def _unlink(self, payload: Dict[str, Any]) -> None:
        # ``issued_at`` has whole seconds: include the links created during that second.
        issued = datetime.fromtimestamp(int(payload["issued_at"]) + 1, tz=timezone.utc).replace(tzinfo=None)
        self._identities.unlink(str(payload["user_id"]), linked_before=issued)
