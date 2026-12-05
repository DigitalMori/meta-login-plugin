"""Persistence of linked identities and deletion requests (no commits: the caller owns the transaction)."""

from datetime import datetime
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.utils import utc_now
from app.plugins.meta_login.models import MetaDeletionRequestORM, MetaLoginIdentityORM, MetaLoginPendingProfileORM


class MetaIdentityRepository:
    def __init__(self, session: Session):
        self._session = session

    def user_id_for(self, facebook_id: str) -> Optional[int]:
        row = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).first()
        return int(row.user_id) if row else None

    def link(self, facebook_id: str, user_id: int, credential_stamp: str) -> None:
        """Link ``facebook_id`` to ``user_id``, replacing any previous link of either side."""
        self._session.query(MetaLoginIdentityORM).filter(
            (MetaLoginIdentityORM.facebook_id == str(facebook_id)) | (MetaLoginIdentityORM.user_id == user_id)
        ).delete(synchronize_session=False)
        self._session.add(MetaLoginIdentityORM(
            facebook_id=str(facebook_id), user_id=user_id, last_login_at=utc_now(), credential_stamp=credential_stamp,
        ))
        self._session.flush()

    def credential_stamp_of(self, facebook_id: str) -> Optional[str]:
        row = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).first()
        return str(row.credential_stamp) if row and row.credential_stamp else None

    def is_linked(self, user_id: int) -> bool:
        return self._session.query(MetaLoginIdentityORM).filter_by(user_id=user_id).first() is not None

    def touch_login(self, facebook_id: str, credential_stamp: str) -> None:
        row = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id)).first()
        if row:
            row.last_login_at = utc_now()
            row.credential_stamp = credential_stamp

    def unlink_user(self, user_id: int) -> None:
        self._session.query(MetaLoginIdentityORM).filter_by(user_id=user_id).delete(synchronize_session=False)

    def unlink(self, facebook_id: str, linked_before: Optional[datetime] = None) -> bool:
        """Remove the link; with ``linked_before`` only a link that already existed then."""
        query = self._session.query(MetaLoginIdentityORM).filter_by(facebook_id=str(facebook_id))
        if linked_before is not None:
            query = query.filter(MetaLoginIdentityORM.created_at <= linked_before)
        return bool(query.delete(synchronize_session=False))


class MetaPendingProfileRepository:
    def __init__(self, session: Session):
        self._session = session

    def is_pending(self, user_id: int) -> bool:
        return self._session.query(MetaLoginPendingProfileORM).filter_by(user_id=user_id).first() is not None

    def created_before(self, cutoff: datetime) -> List[int]:
        rows = self._session.query(MetaLoginPendingProfileORM.user_id).filter(MetaLoginPendingProfileORM.created_at < cutoff)
        return [int(row.user_id) for row in rows]

    def add(self, user_id: int) -> None:
        self._session.add(MetaLoginPendingProfileORM(user_id=user_id))
        self._session.flush()

    def clear(self, user_id: int) -> None:
        self._session.query(MetaLoginPendingProfileORM).filter_by(user_id=user_id).delete(synchronize_session=False)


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
