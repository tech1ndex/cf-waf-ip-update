from urllib.parse import quote

import requests

from settings.settings import CLOUDFLARE_API_URL


class CloudflareClient:
    """Read and update one configured Cloudflare zone ruleset."""

    def __init__(self, session: requests.Session, zone_id: str, ruleset: str, token: str):
        self.session = session
        self.url = f"{CLOUDFLARE_API_URL}/zones/{quote(zone_id, safe='')}/rulesets/{quote(ruleset, safe='')}"
        self.headers = {"Authorization": f"Bearer {token}"}

    def _request(self, method: str, path: str = "", **kwargs) -> dict:
        response = self.session.request(
            method,
            self.url + path,
            headers=self.headers,
            timeout=15,
            allow_redirects=False,
            **kwargs,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Cloudflare {method} failed (HTTP {response.status_code})")
        envelope = response.json()
        if envelope.get("success") is not True:
            raise RuntimeError(f"Cloudflare {method} rejected the request")
        return envelope["result"]

    def get_rate_limit_ruleset(self) -> dict:
        return self._request("GET", "phases/http_ratelimit/entrypoint")

    def get_rules(self) -> list[dict]:
        return self._request("GET")["rules"]

    def update_rule(self, rule_id: str, payload: dict) -> None:
        self._request("PATCH", f"/rules/{quote(rule_id, safe='')}", json=payload)
