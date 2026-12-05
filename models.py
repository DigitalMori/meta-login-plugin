"""Plugin tables (created by the plugin synchronizer, never part of the core models)."""

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String

from app.core.utils import utc_now
from app.db.base import Base


class MetaLoginIdentityORM(Base):
    """A Facebook (app-scoped) user id linked to one ZenShop customer account."""

    __tablename__ = "meta_login_identities"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    facebook_id = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    last_login_at = Column(DateTime, nullable=True)
    # Fingerprint of the account credentials when linked: a password or email change voids the link.
    credential_stamp = Column(String(64), nullable=True)


class MetaLoginPendingProfileORM(Base):
    """A customer created through Facebook who stays disabled until the missing data is provided.

    It tells these accounts apart from the ones disabled by the staff, which must never be re-enabled here.
    """

    __tablename__ = "meta_login_pending_profiles"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class MetaDeletionRequestORM(Base):
    """A data deletion request received from Meta. Keeps only a hash of the Facebook id."""

    __tablename__ = "meta_login_deletion_requests"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    confirmation_code = Column(String(64), unique=True, nullable=False, index=True)
    facebook_id_hash = Column(String(64), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="completed")
    created_at = Column(DateTime, nullable=False, default=utc_now)
