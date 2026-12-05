from typing import Any, Dict, List, Optional

from fastapi import APIRouter

from app.core.i18n import N_
from app.core.plugin_contracts import STOREFRONT_LOGIN_HOOK, STOREFRONT_PROFILE_HOOK
from app.core.plugins import BasePlugin
from app.db.schema_patches import AddMissingColumns, Column, RunWhenTablesExist
from app.plugins.meta_login.jobs import STALE_SIGNUPS_PURGE_JOB
from app.plugins.meta_login.lifecycle import forget_account, release_to_staff
from app.plugins.meta_login.config import (
    APP_ID_KEY,
    APP_SECRET_KEY,
    AUTO_CREATE_KEY,
    CONFIRM_EMAIL_KEY,
    DEFAULT_GRAPH_VERSION,
    GRAPH_VERSION_KEY,
)
from app.plugins.meta_login.models import MetaDeletionRequestORM, MetaLoginIdentityORM, MetaLoginPendingProfileORM
from app.plugins.meta_login.router import router as meta_login_router

STOREFRONT_SCRIPT = "meta_login/templates/storefront.jinja2"
LOGIN_HOOK_TEMPLATE = "meta_login/templates/login_hook.jinja2"
PROFILE_HOOK_TEMPLATE = "meta_login/templates/profile_hook.jinja2"


class MetaLoginPlugin(BasePlugin):
    """"Continue with Facebook" for storefront customers (Facebook Login, authorization code flow)."""

    id = "meta_login"
    name = "Meta Login (Facebook)"
    version = "1.1.0"
    description = "Lets customers sign in or sign up with their Facebook account."
    author = "ZenShop Team"

    def get_models(self) -> List[Any]:
        return [MetaLoginIdentityORM, MetaLoginPendingProfileORM, MetaDeletionRequestORM]

    def get_api_router(self) -> Optional[APIRouter]:
        """Endpoints under /api/v1/plugins/meta_login (login flow and Meta's privacy callbacks)."""
        return meta_login_router

    def on_user_create(self, user: Any, session: Any) -> None:
        """Nothing to do: accounts created elsewhere have no Facebook link."""

    def on_user_update(self, user: Any, session: Any) -> None:
        release_to_staff(user, session)

    def on_user_delete(self, user_id: int, session: Any) -> None:
        forget_account(user_id, session)

    def get_schema_patches(self) -> List[Any]:
        """Newer columns, and removal of the links whose account is gone (left by older versions)."""
        return [AddMissingColumns("meta_login_identities", (Column("credential_stamp", "VARCHAR(64) NULL"),)), RunWhenTablesExist(
            ("meta_login_identities", "meta_login_pending_profiles", "users"),
            (
                "DELETE FROM meta_login_identities WHERE user_id NOT IN (SELECT id FROM users)",
                "DELETE FROM meta_login_pending_profiles WHERE user_id NOT IN (SELECT id FROM users)",
            ),
        )]

    def get_background_jobs(self) -> List[Any]:
        """Daily removal of the sign-ups never completed."""
        return [STALE_SIGNUPS_PURGE_JOB]

    def get_storefront_scripts(self) -> List[str]:
        return [STOREFRONT_SCRIPT]

    def get_storefront_hooks(self) -> Dict[str, List[str]]:
        return {"storefront_scripts": [STOREFRONT_SCRIPT], STOREFRONT_LOGIN_HOOK: [LOGIN_HOOK_TEMPLATE],
                STOREFRONT_PROFILE_HOOK: [PROFILE_HOOK_TEMPLATE]}

    def get_extra_settings_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "key": APP_ID_KEY,
                "label": N_("Facebook App ID"),
                "type": "text",
                "default": "",
                "description": N_("App ID of your Meta app (developers.facebook.com) with the Facebook Login product."),
            },
            {
                "key": APP_SECRET_KEY,
                "label": N_("Facebook App Secret"),
                "type": "text",
                "default": "",
                "description": N_(
                    "App Secret of the same app. Stored encrypted. In the Meta app set the Valid OAuth Redirect URI "
                    "to /api/v1/plugins/meta_login/callback, the Deauthorize callback to "
                    "/api/v1/plugins/meta_login/deauthorize and the Data Deletion callback to "
                    "/api/v1/plugins/meta_login/data-deletion (all on your public store address)."
                ),
            },
            {
                "key": GRAPH_VERSION_KEY,
                "label": N_("Graph API version"),
                "type": "text",
                "default": DEFAULT_GRAPH_VERSION,
                "description": N_("Graph API version used for login, e.g. v24.0."),
            },
            {
                "key": AUTO_CREATE_KEY,
                "label": N_("Create accounts automatically"),
                "type": "boolean",
                "default": True,
                "description": N_(
                    "Create a customer account when someone signs in with Facebook for the first time. "
                    "Existing accounts are always linked only after their password is confirmed."
                ),
            },
            {
                "key": CONFIRM_EMAIL_KEY,
                "label": N_("Confirm the email of new sign-ups"),
                "type": "boolean",
                "default": True,
                "description": N_(
                    "New customers who sign up with Facebook must also open the store's confirmation link before "
                    "ordering. Switch off to trust the address Facebook reports."
                ),
            },
        ]

    def get_custom_layout_widgets(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "plugin_widget",
                "plugin_id": "meta_login",
                "widget_id": "meta_login_button",
                "title": N_("Continue with Facebook button"),
                "description": N_("Sign-in button for Facebook Login"),
                "icon": "ti ti-brand-facebook",
                "grapesjs_block": {
                    "id": "zenshop-plugin-meta-login",
                    "label": N_("Facebook Login"),
                    "category": "ZenShop Widgets",
                    "content": """
                        <div class="w-full my-4">
                            <a data-zenshop-meta-login href="/api/v1/plugins/meta_login/start" class="w-full py-3 bg-[#1877F2] text-white font-bold text-sm hover:bg-[#166FE5] flex items-center justify-center gap-2 rounded-md transition-colors">
                                <i class="ti ti-brand-facebook text-xl"></i>
                                <span>Continue with Facebook</span>
                            </a>
                        </div>
                    """,
                    "attributes": {"class": "gjs-block-custom"},
                },
            }
        ]
