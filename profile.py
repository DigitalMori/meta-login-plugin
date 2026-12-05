"""The data a Facebook sign-up must still provide before the account is activated."""

from dataclasses import dataclass
from typing import Any, Optional

from app.core.exceptions import DomainValidationError
from app.core.security import password_validation_error
from app.core.tax_id import checked_tax_identity
from app.services.account_names import required_names
from app.services.auth.account_completeness import has_required_data

MAX_NAME_LENGTH = 100
MAX_PHONE_LENGTH = 50


@dataclass(frozen=True)
class ProfileData:
    first_name: str
    last_name: str
    tax_id: Optional[str] = None
    tax_country: Optional[str] = None
    phone: Optional[str] = None
    password: Optional[str] = None  # optional: the account is created with a random one


class ProfileRules:
    """Same rules as the storefront registration and the core purchase gate."""

    def is_complete(self, user: Any) -> bool:
        return has_required_data(user)

    def check(self, data: ProfileData) -> ProfileData:
        """The cleaned data; raises DomainValidationError when something is missing or invalid."""
        first_name, last_name = required_names(data.first_name, data.last_name)
        tax_country, tax_id = checked_tax_identity(data.tax_country, data.tax_id, required=True)
        password = data.password or None
        if password:
            error = password_validation_error(password)
            if error:
                raise DomainValidationError(error)
        return ProfileData(
            first_name=first_name[:MAX_NAME_LENGTH],
            last_name=last_name[:MAX_NAME_LENGTH],
            tax_id=tax_id,
            tax_country=tax_country,
            phone=(data.phone or "").strip()[:MAX_PHONE_LENGTH] or None,
            password=password,
        )
