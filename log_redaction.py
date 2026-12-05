"""Keeps Facebook credentials out of the HTTP client's request log.

The Graph API takes the app secret, the code and the tokens in the query string, and ``httpx`` logs every
requested URL at INFO level.
"""

import logging
import re

_SECRET_PARAMS = re.compile(r"((?:client_secret|code|access_token|input_token|appsecret_proof|code_verifier)=)[^&\s\"']+")


class FacebookSecretsFilter(logging.Filter):
    def __init__(self, host: str):
        super().__init__()
        self._host = host

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if self._host in message:
            record.msg, record.args = _SECRET_PARAMS.sub(r"\1***", message), ()
        return True


def redact_requests_to(host: str, logger_name: str = "httpx") -> None:
    """Install the filter once per host."""
    logger = logging.getLogger(logger_name)
    if not any(isinstance(f, FacebookSecretsFilter) for f in logger.filters):
        logger.addFilter(FacebookSecretsFilter(host))
