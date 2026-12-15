import logging

import pytest

from app.middleware.access_log_redaction import REDACTED
from app.middleware.access_log_redaction import RedactSensitiveQuery
from app.middleware.access_log_redaction import install_access_log_redaction
from app.middleware.access_log_redaction import redact_target

CALLBACK = (
    "/api/auth/sso/google/customer/callback?state=FjI2LF35.1797316273.d2928712&iss=https://accounts.google.com"
    "&code=4/0Abco6Um5tYaAxc1VjqbpM&scope=email+openid&authuser=0&prompt=consent"
)


def test_callback_code_and_state_are_redacted_other_params_kept():
    out = redact_target(CALLBACK)
    assert "4/0Abco6Um5tYaAxc1VjqbpM" not in out
    assert "FjI2LF35" not in out
    assert out.startswith("/api/auth/sso/google/customer/callback?")
    assert f"state={REDACTED}" in out and f"code={REDACTED}" in out
    assert "iss=https://accounts.google.com" in out
    assert "authuser=0" in out and "prompt=consent" in out


@pytest.mark.parametrize("target", ["/api/agents", "/api/agents?customer_code=sotchn&page=2", "/api/uba?entity_key=a%5Cb"])
def test_targets_without_sensitive_params_are_untouched(target):
    assert redact_target(target) is target


@pytest.mark.parametrize("key", ["token", "ACCESS_TOKEN", "id_token", "password", "client_secret", "api_key", "Code"])
def test_other_credential_params_are_redacted_case_insensitively(key):
    out = redact_target(f"/x?{key}=s3cr3t&q=1")
    assert "s3cr3t" not in out and "q=1" in out


def test_blank_and_repeated_values():
    out = redact_target("/x?code=&code=abc&state")
    assert "abc" not in out


def test_filter_rewrites_uvicorn_access_record_args():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d', ("1.2.3.4:5", "GET", CALLBACK, "1.1", 303), None,
    )
    assert RedactSensitiveQuery().filter(record) is True
    message = record.getMessage()
    assert "4/0Abco6Um5tYaAxc1VjqbpM" not in message
    assert '"GET /api/auth/sso/google/customer/callback?' in message and message.endswith(" 303")


def test_filter_ignores_records_with_other_shapes():
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "plain message", None, None)
    assert RedactSensitiveQuery().filter(record) is True
    assert record.getMessage() == "plain message"


def test_install_is_idempotent_and_targets_uvicorn_access():
    log = logging.getLogger("uvicorn.access")
    before = list(log.filters)
    try:
        install_access_log_redaction()
        install_access_log_redaction()
        assert sum(isinstance(f, RedactSensitiveQuery) for f in log.filters) == 1
    finally:
        log.filters = before


def test_installed_filter_redacts_through_a_real_handler(caplog):
    log = logging.getLogger("uvicorn.access")
    before = list(log.filters)
    try:
        install_access_log_redaction()
        with caplog.at_level(logging.INFO, logger="uvicorn.access"):
            log.info('%s - "%s %s HTTP/%s" %d', "1.2.3.4:5", "GET", CALLBACK, "1.1", 303)
        assert "4/0Abco6Um5tYaAxc1VjqbpM" not in caplog.text
        assert "redacted" in caplog.text
    finally:
        log.filters = before
