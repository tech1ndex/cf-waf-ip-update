# cf-waf-ip-update

Update one verified WAN IPv4 address in a Cloudflare zone WAF rule. The updater checks the current rule against a configured fingerprint, confirms an address change with two HTTPS IP lookup services, and reads the rule back after updating it.

## Configuration

Set these environment variables or put them in a local `.env` file:

| Variable | Purpose |
| --- | --- |
| `ZONE_ID` | Cloudflare zone ID |
| `RULESET` | Ruleset ID containing the managed rule |
| `TOKEN` | Cloudflare API token with permission to edit that zone's WAF rules |
| `EXPECTED_RULE_FINGERPRINT` | SHA-256 of the rule ID, a colon, and the exact expression with just the managed address replaced by `<wan>` |
| `CF_API_URL` | Optional, defaults to the Cloudflare v4 API URL |

Review the intended rule and address slot before setting the fingerprint. Intentional rule edits require reviewing and updating the fingerprint.

## Run and test

```bash
python -m pip install --require-hashes -r requirements.txt
python main.py
```

To run tests, install pytest and use `python -m pytest`. Tests use mocked HTTP responses and block real network calls.

### Adopt existing rate limits by zone

Set `RATE_LIMIT_ZONES` to a JSON array. Each zone has its own list of rules.
For the first deployment, use this configuration with the actual Cloudflare
zone ID, rule ID and exact saved expression:

```json
[
  {
    "domain": "tech1ndex.dev",
    "zone_id": "<tech1ndex.dev zone ID>",
    "rules": [
      {
        "rule_id": "<existing Keycloak rate-limit rule ID>",
        "expression": "(http.host eq \"keycloak.tech1ndex.dev\" and http.request.uri.path eq \"/realms/tech1ndex/login-actions/authenticate\")",
        "requests_per_period": 10,
        "period": 10,
        "mitigation_timeout": 10
      }
    ]
  }
]
```

Store `RATE_LIMIT_TOKENS` in the secret manager as a JSON object keyed by zone
ID. Verify WAF Read for dry runs and WAF Edit for applying changes in each zone.
The existing `TOKEN` can be reused only when the rate-limit zone ID equals
the WAN rule's `ZONE_ID`.

The updater checks existing IP-based block rules and defaults to a dry run for
rate limits. Set `RATE_LIMIT_DRY_RUN=false` to apply threshold, period and
block duration. It preserves the match expression, enabled status and rule
position. Missing rules and expression mismatches fail the individual check.
Other configured rules still run. The existing WAN update remains independent.
