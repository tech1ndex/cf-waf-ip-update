import requests

from clients.cf import CloudflareClient
from rules import EDITABLE_RULE_FIELDS, RULE_METADATA
from settings.settings import RateLimitRule, RateLimitZone, Settings


def _rate_limit_payload(rule: dict, desired: RateLimitRule) -> dict:
    if rule["expression"] != desired.expression or rule["action"] != "block":
        raise ValueError("Review the existing rate-limit rule before adopting it")
    editable = EDITABLE_RULE_FIELDS | {"ratelimit"}
    if rule.keys() - editable - RULE_METADATA:
        raise ValueError("rate-limit rule contains unrecognized fields")
    limit = rule["ratelimit"]
    if sorted(limit["characteristics"]) != ["cf.colo.id", "ip.src"]:
        raise ValueError("rate limit must count by IP")
    if limit.get("counting_expression") or limit.get("score_per_period") is not None:
        raise ValueError("rate-limit rule uses custom counting")
    payload = {key: value for key, value in rule.items() if key in editable}
    payload["ratelimit"] = {**limit, **desired.model_dump(include={"requests_per_period", "period", "mitigation_timeout"})}
    return payload


def reconcile_rate_limit(
    settings: Settings, session: requests.Session, zone: RateLimitZone, desired: RateLimitRule
) -> str:
    zone_id = zone.zone_id
    rule_id = desired.rule_id
    token = settings.rate_limit_tokens.get(zone_id)
    if token is None and zone_id == settings.zone_id:
        token = settings.token
    if token is None:
        raise ValueError("A token for the configured rate-limit zone is required")
    token = token.get_secret_value()
    entrypoint = CloudflareClient(session, zone_id, "", token)
    ruleset = entrypoint.get_rate_limit_ruleset()
    matches = [rule for rule in ruleset["rules"] if rule["id"] == rule_id]
    if len(matches) != 1:
        raise ValueError("Existing rate-limit rule could not be identified")
    rule = matches[0]
    payload = _rate_limit_payload(rule, desired)
    if payload["ratelimit"] == rule["ratelimit"]:
        return "Verified rate limit. No change required."
    if settings.rate_limit_dry_run:
        return (
            f"Dry run: would set {desired.requests_per_period} requests per "
            f"{desired.period} seconds with a {desired.mitigation_timeout}-second block."
        )

    client = CloudflareClient(session, zone_id, ruleset["id"], token)
    client.update_rule(rule_id, payload)
    verified = next((item for item in client.get_rules() if item["id"] == rule_id), None)
    if (
        verified is None
        or verified["ratelimit"] != payload["ratelimit"]
        or _rate_limit_payload(verified, desired) != payload
    ):
        raise RuntimeError("Cloudflare read-back did not confirm the rate limit")
    return "Updated and verified rate limit."
