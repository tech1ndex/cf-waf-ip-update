from unittest.mock import Mock

import pytest

from rate_limit import KEYCLOAK_HOST, KEYCLOAK_PATH, reconcile_keycloak_rate_limit

RULE_ID = "a" * 32
EXPRESSION = f"({KEYCLOAK_PATH} and {KEYCLOAK_HOST})"


@pytest.mark.parametrize("threshold,dry_run,expected", [
    (10, False, ["GET"]),
    (12, True, ["GET"]),
    (12, False, ["GET", "PATCH", "GET"]),
])
def test_adopt_existing_rule(settings, threshold, dry_run, expected):
    settings.keycloak_rate_limit_zone_id = "b" * 32
    settings.keycloak_rate_limit_rule_id = RULE_ID
    settings.keycloak_rate_limit_expression = EXPRESSION
    settings.keycloak_rate_limit_dry_run = dry_run
    limit = {
        "characteristics": ["cf.colo.id", "ip.src"],
        "period": 10,
        "mitigation_timeout": 10,
        "requests_per_period": threshold,
    }
    rule = {"id": RULE_ID, "action": "block", "expression": EXPRESSION, "enabled": True, "ratelimit": limit}
    session = Mock()
    session.request.return_value.status_code = 200
    session.request.return_value.json.side_effect = [
        {"success": True, "result": {"id": "rate-ruleset", "rules": [rule]}},
        {"success": True, "result": {}},
        {"success": True, "result": {"rules": [{**rule, "ratelimit": {**limit, "requests_per_period": 10}}]}},
    ]
    reconcile_keycloak_rate_limit(settings, session)
    calls = session.request.call_args_list
    assert [call.args[0] for call in calls] == expected
    assert f"/zones/{settings.keycloak_rate_limit_zone_id}/" in calls[0].args[1]
    assert calls[0].args[1].endswith("/rulesets/phases/http_ratelimit/entrypoint")
    if "PATCH" in expected:
        assert calls[1].args[1].endswith(f"/rulesets/rate-ruleset/rules/{RULE_ID}")
        assert calls[1].kwargs["json"]["ratelimit"]["requests_per_period"] == 10


def test_rate_limit_requires_explicit_zone(settings):
    settings.keycloak_rate_limit_rule_id = RULE_ID
    settings.keycloak_rate_limit_expression = EXPRESSION
    session = Mock()

    with pytest.raises(ValueError, match="zone ID"):
        reconcile_keycloak_rate_limit(settings, session)

    session.request.assert_not_called()
