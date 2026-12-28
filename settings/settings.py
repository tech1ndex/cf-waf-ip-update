from pydantic import BaseModel, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

CLOUDFLARE_API_URL = "https://api.cloudflare.com/client/v4"


class RateLimitRule(BaseModel):
    rule_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    expression: str = Field(min_length=1)
    requests_per_period: int = Field(gt=0)
    period: int = Field(gt=0)
    mitigation_timeout: int = Field(gt=0)


class RateLimitZone(BaseModel):
    domain: str = Field(pattern=r"^[a-z0-9.-]+$")
    zone_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    rules: list[RateLimitRule] = Field(min_length=1)

    @field_validator("rules")
    @classmethod
    def unique_rules(cls, rules: list[RateLimitRule]) -> list[RateLimitRule]:
        if len({rule.rule_id for rule in rules}) != len(rules):
            raise ValueError("Duplicate rate-limit rule ID")
        return rules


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
    rate_limit_zones: list[RateLimitZone] = Field(default_factory=list)
    rate_limit_tokens: dict[str, SecretStr] = Field(default_factory=dict)
    rate_limit_dry_run: bool = True

    @field_validator("rate_limit_zones")
    @classmethod
    def unique_zones(cls, zones: list[RateLimitZone]) -> list[RateLimitZone]:
        if len({zone.zone_id for zone in zones}) != len(zones):
            raise ValueError("Duplicate rate-limit zone ID")
        return zones

    cf_api_url: str = CLOUDFLARE_API_URL

    @field_validator("cf_api_url")
    @classmethod
    def validate_cloudflare_endpoint(cls, value: str) -> str:
        if value.rstrip("/") != CLOUDFLARE_API_URL:
            raise ValueError("Unexpected Cloudflare endpoint")
        return CLOUDFLARE_API_URL
