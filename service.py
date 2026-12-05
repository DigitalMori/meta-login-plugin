"""Application services of the plugin: the login round trip, the sign-up completion and Meta's privacy callbacks.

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
from app.plugins.meta_login.profile import ProfileData, ProfileRules
from app.plugins.meta_login.state import PendingLink, PendingLinkCodec, PendingProfileCodec, PendingSignup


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
    reason: str = ""


class IIdentityStore(Protocol):
    def user_id_for(self, facebook_id: str) -> Optional[int]: ...

    def link(self, facebook_id: str, user_id: int) -> None: ...

    def touch_login(self, facebook_id: str) -> None: ...

    def unlink(self, facebook_id: str) -> bool: ...


class IAccountRegistry(IAccountDirectory, Protocol):
    def create_customer(self, profile: FacebookProfile) -> Any:
        """A new customer account, disabled until ``activate``."""
        ...

    def activate(self, user: Any) -> None: ...

    def apply_profile(self, user: Any, data: ProfileData) -> None: ...

    def announce_registration(self, user: Any) -> None: ...


class IPendingProfiles(Protocol):
    def is_pending(self, user_id: int) -> bool: ...

    def add(self, user_id: int) -> None: ...

    def clear(self, user_id: int) -> None: ...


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
        pending: IPendingProfiles,
        signups: PendingProfileCodec,
        rules: ProfileRules,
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
        self._resolver = AccountResolver(identities, accounts, pending, auto_create=auto_create)

    def complete(self, code: str, redirect_uri: str, next_path: str) -> LoginOutcome:
        """Finish the OAuth round trip. Raises ``FacebookOAuthError`` when Facebook does not confirm the user."""
        profile = self._oauth.fetch_profile(self._oauth.exchange_code(code, redirect_uri))
        resolution = self._resolver.resolve(profile)

        if resolution.kind is ResolutionKind.SIGN_IN:
            self._identities.touch_login(profile.id)
            self._pending.clear(resolution.user.id)  # activated by the staff in the meantime
            self._commit()
            return outcome_for_token(self._sessions.start(resolution.user))

        if resolution.kind is ResolutionKind.CREATE:
            user = self._accounts.create_customer(profile)
            self._identities.link(profile.id, user.id)
            if not self._rules.is_complete(user):
                self._pending.add(user.id)
                return self._ask_profile(profile.id, user.id, next_path)
            self._accounts.activate(user)
            self._commit()
            self._accounts.announce_registration(user)
            return outcome_for_token(self._sessions.start(user))

        if resolution.kind is ResolutionKind.COMPLETE_PROFILE:
            self._identities.link(profile.id, resolution.user.id)
            return self._ask_profile(profile.id, resolution.user.id, next_path)

        if resolution.kind is ResolutionKind.LINK_REQUIRED:
            pending = self._links.issue(profile.id, profile.normalized_email, next_path)
            return LoginOutcome(OutcomeKind.LINK_REQUIRED, pending_link=pending)

        if resolution.kind is ResolutionKind.EMAIL_REQUIRED:
            return LoginOutcome(OutcomeKind.EMAIL_REQUIRED, reason=resolution.reason)
        return LoginOutcome(OutcomeKind.REFUSED, reason=resolution.reason)

    def _ask_profile(self, facebook_id: str, user_id: int, next_path: str) -> LoginOutcome:
        self._commit()
        token = self._signups.issue(facebook_id, user_id, next_path)
        return LoginOutcome(OutcomeKind.PROFILE_REQUIRED, pending_profile=token)

    def link_confirmed(self, pending: PendingLink, password_check: TokenResponse) -> LoginOutcome:
        """Link the pending identity once the core login accepted the customer's password."""
        user = self._accounts.find_by_email(pending.email)
        if user is None or not self._accounts.is_active_customer(user):
            return LoginOutcome(OutcomeKind.REFUSED, reason="account_not_allowed")
        self._identities.link(pending.facebook_id, user.id)
        self._commit()
        return outcome_for_token(password_check)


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
        commit: Callable[[], None],
    ):
        self._identities = identities
        self._accounts = accounts
        self._pending = pending
        self._sessions = sessions
        self._rules = rules
        self._commit = commit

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
        self._accounts.activate(user)
        self._pending.clear(user.id)
        self._identities.touch_login(signup.facebook_id)
        self._commit()
        self._accounts.announce_registration(user)
        return outcome_for_token(self._sessions.start(user))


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
