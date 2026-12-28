import requests

from clients.cf import CloudflareClient
from rules import EDITABLE_RULE_FIELDS, RULE_METADATA
from settings.settings import Settings

KEYCLOAK_HOST = 'http.host eq "keycloak.tech1ndex.dev"'
KEYCLOAK_PATH = 'http.request.uri.path eq "/realms/tech1ndex/login-actions/authenticate"'
REQUIRED_CLAUSES = {KEYCLOAK_HOST, KEYCLOAK_PATH}
POST_CLAUSE = 'http.request.method eq "POST"'
DESIRED_LIMIT = {"requests_per_period": 10, "period": 10, "mitigation_timeout": 10}


def _rate_limit_payload(rule: dict, expected_expression: str) -> dict:
    if rule["expression"] != expected_expression or rule["action"] != "block":
        raise ValueError("Review the existing Keycloak rule before adopting it")
    editable = EDITABLE_RULE_FIELDS | {"ratelimit"}
    if rule.keys() - editable - RULE_METADATA:
        raise ValueError("Keycloak rule contains unrecognized fields")
    limit = rule["ratelimit"]
    if sorted(limit["characteristics"]) != ["cf.colo.id", "ip.src"]:
        raise ValueError("Keycloak rate limit must count by IP")
    if limit.get("counting_expression") or limit.get("score_per_period") is not None:
        raise ValueError("Keycloak rule uses custom counting")
    payload = {key: value for key, value in rule.items() if key in editable}
    payload["ratelimit"] = {**limit, **DESIRED_LIMIT}
    return payload


def reconcile_keycloak_rate_limit(settings: Settings, session: requests.Session) -> str | None:
    zone_id = settings.keycloak_rate_limit_zone_id
    rule_id = settings.keycloak_rate_limit_rule_id
    expression = settings.keycloak_rate_limit_expression
    if zone_id is None and rule_id is None and expression is None and settings.keycloak_rate_limit_token is None:
        return None
    clauses = {clause.strip() for clause in (expression or "").strip().removeprefix("(").removesuffix(")").split(" and ")}
    if zone_id is None or rule_id is None or clauses not in (REQUIRED_CLAUSES, REQUIRED_CLAUSES | {POST_CLAUSE}):
        raise ValueError("Keycloak zone ID, rule ID and a supported exact expression are required")

    token = (settings.keycloak_rate_limit_token or settings.token).get_secret_value()
    entrypoint = CloudflareClient(session, zone_id, "", token)
    ruleset = entrypoint.get_rate_limit_ruleset()
    matches = [rule for rule in ruleset["rules"] if rule["id"] == rule_id]
    if len(matches) != 1:
        raise ValueError("Existing Keycloak rate-limit rule could not be identified")
    rule = matches[0]
    payload = _rate_limit_payload(rule, expression)
    if payload["ratelimit"] == rule["ratelimit"]:
        return "Verified Keycloak rate limit. No change required."
    if settings.keycloak_rate_limit_dry_run:
        return "Dry run: would set Keycloak rate limit to 10 requests per 10 seconds with a 10-second block."

    client = CloudflareClient(session, zone_id, ruleset["id"], token)
    client.update_rule(rule_id, payload)
    verified = next((item for item in client.get_rules() if item["id"] == rule_id), None)
    if (
        verified is None
        or verified["ratelimit"] != payload["ratelimit"]
        or _rate_limit_payload(verified, expression) != payload
    ):
        raise RuntimeError("Cloudflare read-back did not confirm the Keycloak rate limit")
    return "Updated and verified Keycloak rate limit."
