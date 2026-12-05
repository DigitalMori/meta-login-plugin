# ZenShop Meta Login plugin

"Continue with Facebook" for the customers of [ZenShop](https://github.com/DigitalMori/ZenShop) (Facebook Login, authorization code flow).

## Meta app setup

Create an app on [developers.facebook.com](https://developers.facebook.com/) with the Facebook Login product, and set on your public store address:

| Meta field | Path |
|---|---|
| Valid OAuth Redirect URI | `/api/v1/plugins/meta_login/callback` |
| Deauthorize callback | `/api/v1/plugins/meta_login/deauthorize` |
| Data Deletion callback | `/api/v1/plugins/meta_login/data-deletion` |

The redirect URI is built from the core setting `PUBLIC_BASE_URL`.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| Facebook App ID | empty |  |
| Facebook App Secret | empty | Stored encrypted. |
| Graph API version | `v24.0` |  |
| Create accounts automatically | on | Create a customer account on the first Facebook sign-in. |

The button appears once the App ID and the App Secret are set.

## Account rules

- A linked Facebook identity signs in to its account.
- If the email belongs to an existing account, it is linked only after the customer enters its password.
- A new account stays disabled until the customer provides the missing data. Sign-ups never completed are deleted after `UNVERIFIED_ACCOUNT_RETENTION_DAYS`.
- Facebook must share an email address.
- Staff and disabled accounts can never be accessed through Facebook.

## Install

Copy this repository to `app/plugins/meta_login` of a ZenShop checkout, then enable the plugin from the **Plugins** page and fill in its settings.

## Tests

The tests in `tests/` use ZenShop's fixtures: copy this repository to `app/plugins/meta_login` of a ZenShop checkout (a copy, not a symlink: the core refuses plugin folders outside `app/plugins`), then run from the ZenShop folder:

```bash
ENVIRONMENT=development python -m pytest -p tests.conftest <path to this repository>/tests
```

## License

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)), the same as ZenShop.
