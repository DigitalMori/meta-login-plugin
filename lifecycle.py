"""What the plugin does when the core changes or deletes an account (core ``UserEventsHandler`` hooks)."""

from typing import Any

from sqlalchemy.orm import Session

from app.plugins.meta_login.repository import MetaIdentityRepository, MetaPendingProfileRepository


def forget_account(user_id: int, session: Session) -> None:
    """A deleted account keeps nothing: databases may reuse its id for somebody else."""
    MetaIdentityRepository(session).unlink_user(user_id)
    MetaPendingProfileRepository(session).clear(user_id)
    session.commit()


def release_to_staff(user: Any, session: Session) -> None:
    """The staff changed an account still waiting for its data (it cannot sign in, so only they can):
    from now on its state is theirs, and completing the Facebook sign-up can no longer enable it."""
    MetaPendingProfileRepository(session).clear(user.id)
    session.commit()
