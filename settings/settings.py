import os
import re
from dataclasses import dataclass, field

from dotenv import dotenv_values


@dataclass(frozen=True)
class Settings:
    zone_id: str
    ruleset: str
    token: str = field(repr=False)
    expected_fingerprint: str

    @classmethod
    def from_environment(cls) -> "Settings":
        config = {**dotenv_values(".env"), **os.environ}
        base_url = config.get("CF_API_URL", "https://api.cloudflare.com/client/v4")
        if not base_url or base_url.rstrip("/") != "https://api.cloudflare.com/client/v4":
            raise ValueError("Unexpected Cloudflare endpoint")

        keys = ("ZONE_ID", "RULESET", "TOKEN", "EXPECTED_RULE_FINGERPRINT")
        for key in keys:
            if not config.get(key):
                raise ValueError(f"Missing required setting {key}")
        fingerprint = config["EXPECTED_RULE_FINGERPRINT"]
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("EXPECTED_RULE_FINGERPRINT must be a lowercase SHA-256 digest")
        return cls(config["ZONE_ID"], config["RULESET"], config["TOKEN"], fingerprint)
