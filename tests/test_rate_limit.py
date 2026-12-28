from unittest.mock import Mock

import pytest

from pydantic import SecretStr

from rate_limit import reconcile_rate_limit
from settings.settings import RateLimitRule, RateLimitZone

RULE_ID = "a" * 32
EXPRESSION = (
    '(http.host eq "keycloak.tech1ndex.dev" and '
    'http.request.uri.path eq "/realms/tech1ndex/login-actions/authenticate")'
)


@pytest.fixture(params=[("tech1ndex.dev", "b"), ("example.net", "c")])
def zone(request):
    domain, id_prefix = request.param
    rule = RateLimitRule(
        rule_id=RULE_ID, expression=EXPRESSION.replace("tech1ndex.dev", domain), requests_per_period=10,
        period=10, mitigation_timeout=10,
    )
    return RateLimitZone(domain=domain, zone_id=id_prefix * 32, rules=[rule])


@pytest.mark.parametrize("threshold,dry_run,expected", [
    (10, False, ["GET"]),
    (12, True, ["GET"]),
    (12, False, ["GET", "PATCH", "GET"]),
])
def test_adopt_existing_rule(settings, zone, threshold, dry_run, expected):
    settings.rate_limit_tokens = {zone.zone_id: SecretStr("separate-zone-token")}
    settings.rate_limit_dry_run = dry_run
    limit = {
        "characteristics": ["cf.colo.id", "ip.src"],
        "period": 10,
        "mitigation_timeout": 10,
        "requests_per_period": threshold,
    }
    rule = {"id": RULE_ID, "action": "block", "expression": zone.rules[0].expression, "enabled": True, "ratelimit": limit}
    session = Mock()
    session.request.return_value.status_code = 200
    session.request.return_value.json.side_effect = [
        {"success": True, "result": {"id": "rate-ruleset", "rules": [rule]}},
        {"success": True, "result": {}},
        {"success": True, "result": {"rules": [{**rule, "ratelimit": {**limit, "requests_per_period": 10}}]}},
    ]
    reconcile_rate_limit(settings, session, zone, zone.rules[0])
    calls = session.request.call_args_list
    assert [call.args[0] for call in calls] == expected
    assert f"/zones/{zone.zone_id}/" in calls[0].args[1]
    assert calls[0].kwargs["headers"]["Authorization"] == "Bearer separate-zone-token"
    assert calls[0].args[1].endswith("/rulesets/phases/http_ratelimit/entrypoint")
    if "PATCH" in expected:
        assert calls[1].args[1].endswith(f"/rulesets/rate-ruleset/rules/{RULE_ID}")
        assert calls[1].kwargs["json"]["ratelimit"]["requests_per_period"] == 10


def test_rate_limit_requires_target_zone_token(settings, zone):
    session = Mock()
    with pytest.raises(ValueError, match="token for the configured"):
        reconcile_rate_limit(settings, session, zone, zone.rules[0])
    session.request.assert_not_called()
