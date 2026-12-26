import pytest
from pydantic import ValidationError

from settings.settings import CLOUDFLARE_API_URL, Settings


@pytest.fixture
def configured_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for key in ("ZONE_ID", "RULESET", "TOKEN", "EXPECTED_RULE_FINGERPRINT", "CF_API_URL"):
        monkeypatch.delenv(key, raising=False)
    fingerprint = "a" * 64
    (tmp_path / ".env").write_text(
        f"ZONE_ID=file-zone\nRULESET=file-ruleset\nTOKEN=mock-file-token\nEXPECTED_RULE_FINGERPRINT={fingerprint}\n",
        encoding="utf-8",
    )
    return fingerprint


def test_settings_loads_dotenv_and_prefers_environment(monkeypatch, configured_dotenv):
    monkeypatch.setenv("ZONE_ID", "env-zone")
    config = Settings()

    assert config.zone_id == "env-zone"
    assert config.ruleset == "file-ruleset"
    assert config.token.get_secret_value() == "mock-file-token"
    assert "mock-file-token" not in repr(config)
    assert config.expected_fingerprint == configured_dotenv
    assert config.cf_api_url == CLOUDFLARE_API_URL


@pytest.mark.parametrize(
    ("key", "value"),
    [("EXPECTED_RULE_FINGERPRINT", "invalid"), ("CF_API_URL", "https://example.test")],
)
def test_settings_rejects_invalid_guard_configuration(monkeypatch, configured_dotenv, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(ValidationError):
        Settings()
