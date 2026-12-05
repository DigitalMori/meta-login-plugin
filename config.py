"""Plugin configuration read from the store ``extra_settings`` (SRP: parsing only, no I/O)."""

from dataclasses import dataclass
from typing import Any, Mapping

from app.core.security import decrypt_field

APP_ID_KEY = "meta_login_app_id"
APP_SECRET_KEY = "meta_login_app_secret"  # "secret" in the key: the core stores it encrypted and masks it
GRAPH_VERSION_KEY = "meta_login_graph_version"
AUTO_CREATE_KEY = "meta_login_auto_create"
CONFIRM_EMAIL_KEY = "meta_login_confirm_email"

DEFAULT_GRAPH_VERSION = "v24.0"


def _clean_version(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) > 1 and text[0] == "v" and text[1:].replace(".", "", 1).isdigit():
        return text
    return DEFAULT_GRAPH_VERSION


def _as_bool(value: Any, default: bool) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@dataclass(frozen=True)
class MetaLoginConfig:
    app_id: str
    app_secret: str
    graph_version: str = DEFAULT_GRAPH_VERSION
    auto_create_accounts: bool = True
    confirm_email: bool = True

    @property
    def is_configured(self) -> bool:
        return bool(self.app_id and self.app_secret)

    @classmethod
    def from_settings(cls, extra: Mapping[str, Any]) -> "MetaLoginConfig":
        extra = extra or {}
        return cls(
            app_id=str(extra.get(APP_ID_KEY) or "").strip(),
            app_secret=(decrypt_field(extra.get(APP_SECRET_KEY) or "") or "").strip(),
            graph_version=_clean_version(extra.get(GRAPH_VERSION_KEY)),
            auto_create_accounts=_as_bool(extra.get(AUTO_CREATE_KEY), default=True),
            confirm_email=_as_bool(extra.get(CONFIRM_EMAIL_KEY), default=True),
        )
