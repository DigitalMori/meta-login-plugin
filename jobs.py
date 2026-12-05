"""Housekeeping: delete the Facebook sign-ups never completed (same retention as unconfirmed emails)."""

import logging
from datetime import datetime, timedelta
from typing import Any, Callable, List, Protocol

import app.db.session as db_session_module
from app.core.background import PeriodicJob
from app.core.config import settings
from app.core.utils import utc_now
from app.plugins.meta_login.core_adapter import CoreAccountDirectory, CoreAccountRemover
from app.plugins.meta_login.repository import MetaIdentityRepository, MetaPendingProfileRepository

logger = logging.getLogger(__name__)


class IStaleSignups(Protocol):
    def created_before(self, cutoff: datetime) -> List[int]: ...

    def clear(self, user_id: int) -> None: ...


class StaleSignupPurge:
    def __init__(
        self,
        pending: IStaleSignups,
        identities: Any,
        accounts: Any,
        remover: Any,
        commit: Callable[[], None],
        clock: Callable[[], datetime] = utc_now,
    ):
        self._pending = pending
        self._identities = identities
        self._accounts = accounts
        self._remover = remover
        self._commit = commit
        self._clock = clock

    def run(self, retention_days: int) -> List[int]:
        """Ids of the deleted accounts. Activated accounts are kept: only their pending mark is dropped."""
        purged: List[int] = []
        for user_id in self._pending.created_before(self._clock() - timedelta(days=retention_days)):
            user = self._accounts.get(user_id)
            if user is not None and not user.is_active and self._accounts.is_customer(user):
                if not self._remover.remove(user_id):
                    continue  # the core refused (orders, plugin guards): retried at the next run
                self._identities.unlink_user(user_id)
                purged.append(user_id)
            self._pending.clear(user_id)
            self._commit()
        return purged


def purge_stale_signups() -> List[int]:
    with db_session_module.SessionLocal() as session:
        return StaleSignupPurge(
            pending=MetaPendingProfileRepository(session),
            identities=MetaIdentityRepository(session),
            accounts=CoreAccountDirectory(session),
            remover=CoreAccountRemover(session),
            commit=session.commit,
        ).run(settings.UNVERIFIED_ACCOUNT_RETENTION_DAYS)


def _scheduled_purge() -> None:
    purged = purge_stale_signups()
    if purged:
        logger.info("Deleted %d Facebook sign-up(s) never completed: %s", len(purged), purged)


STALE_SIGNUPS_PURGE_JOB = PeriodicJob(
    name="meta-login-stale-signups-purge",
    run=_scheduled_purge,
    interval_seconds=24 * 3600,
    first_delay_seconds=120,
)
