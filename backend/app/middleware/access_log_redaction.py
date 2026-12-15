"""Redact credential-bearing query parameters from uvicorn's access log.

The Customer Portal's Google SSO callback arrives as
``/api/auth/sso/google/customer/callback?state=…&code=…``. Uvicorn logs the full
request target, so the OAuth authorization code and the signed state landed in the
container log and everywhere that log is shipped (backups, SIEM). Both are single-use
and short-lived, but credentials do not belong in logs: auditors flag them and the log
has many more readers than the login flow.

The filter rewrites only the values of the parameters below to ``<redacted>``; the
path, the other parameters, the method and the status stay readable so the access log
keeps its use for troubleshooting.
"""

import logging
from urllib.parse import parse_qsl
from urllib.parse import urlencode

SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "code",
        "state",
        "session_state",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "client_secret",
        "secret",
        "api_key",
        "apikey",
    },
)
REDACTED = "<redacted>"
ACCESS_LOGGER = "uvicorn.access"


def redact_target(target: str) -> str:
    """Return the request target with sensitive query values replaced; anything else unchanged."""
    if not isinstance(target, str) or "?" not in target:
        return target
    path, _, query = target.partition("?")
    fragment = ""
    if "#" in query:
        query, _, fragment = query.partition("#")
    pairs = parse_qsl(query, keep_blank_values=True)
    if not any(k.lower() in SENSITIVE_QUERY_PARAMS for k, _ in pairs):
        return target
    cleaned = [(k, REDACTED if k.lower() in SENSITIVE_QUERY_PARAMS else v) for k, v in pairs]
    out = f"{path}?{urlencode(cleaned, safe='<>/:@')}"
    return f"{out}#{fragment}" if fragment else out


class RedactSensitiveQuery(logging.Filter):
    """uvicorn.access records carry (client, method, target, http_version, status) as args."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3:
            redacted = redact_target(args[2])
            if redacted is not args[2]:
                record.args = args[:2] + (redacted,) + args[3:]
        return True


def install_access_log_redaction() -> None:
    """Attach the filter to uvicorn's access logger once (idempotent).

    Called from the app lifespan, i.e. after ``uvicorn.run`` has applied its logging
    config, so the filter is on the logger that actually writes the access lines.
    """
    log = logging.getLogger(ACCESS_LOGGER)
    if not any(isinstance(f, RedactSensitiveQuery) for f in log.filters):
        log.addFilter(RedactSensitiveQuery())
