from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

CLOUDFLARE_API_URL = "https://api.cloudflare.com/client/v4"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    zone_id: str = Field(min_length=1)
    ruleset: str = Field(min_length=1)
    token: SecretStr = Field(min_length=1)
    expected_fingerprint: str = Field(
        validation_alias="EXPECTED_RULE_FINGERPRINT", pattern=r"^[0-9a-f]{64}$"
    )
    keycloak_rate_limit_zone_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    keycloak_rate_limit_token: SecretStr | None = Field(default=None, min_length=1)
    keycloak_rate_limit_rule_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    keycloak_rate_limit_expression: str | None = Field(default=None, min_length=1)
    keycloak_rate_limit_dry_run: bool = True
    cf_api_url: str = CLOUDFLARE_API_URL

    @field_validator("cf_api_url")
    @classmethod
    def validate_cloudflare_endpoint(cls, value: str) -> str:
        if value.rstrip("/") != CLOUDFLARE_API_URL:
            raise ValueError("Unexpected Cloudflare endpoint")
        return CLOUDFLARE_API_URL
