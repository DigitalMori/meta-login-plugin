"""Persistence of linked identities and deletion requests (no commits: the caller owns the transaction)."""

from typing import Optional

from sqlalchemy.orm import Session

from app.core.utils import utc_now
from app.plugins.meta_login.models import MetaDeletionRequestORM, MetaLoginIdentityORM


class MetaIdentityRepository:
    def __init__(self, session: Session):
        self._session = session

    def user_id_for(self, facebook_id: str) -> Optional[int]:
        row = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).first()
        return int(row.user_id) if row else None

    def link(self, facebook_id: str, user_id: int) -> None:
        """Link ``facebook_id`` to ``user_id``, replacing any previous link of either side."""
        self._session.query(MetaLoginIdentityORM).filter(
            (MetaLoginIdentityORM.facebook_id == str(facebook_id)) | (MetaLoginIdentityORM.user_id == user_id)
        ).delete(synchronize_session=False)
        self._session.add(MetaLoginIdentityORM(facebook_id=str(facebook_id), user_id=user_id, last_login_at=utc_now()))
        self._session.flush()

    def touch_login(self, facebook_id: str) -> None:
        row = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).first()
        if row:
            row.last_login_at = utc_now()

    def unlink(self, facebook_id: str) -> bool:
        deleted = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).delete(
            synchronize_session=False
        )
        return bool(deleted)


class MetaDeletionRequestRepository:
    def __init__(self, session: Session):
        self._session = session

    def record(self, confirmation_code: str, facebook_id_hash: str, status: str) -> None:
        self._session.add(MetaDeletionRequestORM(
            confirmation_code=confirmation_code, facebook_id_hash=facebook_id_hash, status=status,
        ))
        self._session.flush()

    def status_of(self, confirmation_code: str) -> Optional[str]:
        row = self._session.query(MetaDeletionRequestORM).filter_by(confirmation_code=confirmation_code).first()
        return str(row.status) if row else None
