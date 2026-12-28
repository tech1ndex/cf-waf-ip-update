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

### Adopt the existing Keycloak rate limit

Set `KEYCLOAK_RATE_LIMIT_ZONE_ID` to the Cloudflare zone ID for
`tech1ndex.dev` and `KEYCLOAK_RATE_LIMIT_RULE_ID` to the rule ID from the zone's
`http_ratelimit` entry point and `KEYCLOAK_RATE_LIMIT_EXPRESSION` to the
exact saved Cloudflare expression. The expression must match only
`keycloak.tech1ndex.dev` and the exact path
`/realms/tech1ndex/login-actions/authenticate`, optionally with a POST
condition. Use `KEYCLOAK_RATE_LIMIT_TOKEN` for a dedicated zone-scoped credential.
If omitted, the updater uses the existing `TOKEN`. Verify that credential
has WAF read access for dry runs and WAF edit access before enabling writes
on `tech1ndex.dev`. `ZONE_ID` continues to select the WAN rule's zone.

The updater checks the existing rule and reports any needed change by default.
After confirming the rule and dry-run result, set
`KEYCLOAK_RATE_LIMIT_DRY_RUN=false` to reconcile it to 10 requests per
10 seconds per IP and a 10-second block. The updater preserves its enabled
status, match expression and position. A missing rule fails the check.
Leaving the rate-limit settings unset keeps the existing WAN-only behavior. The dry-run
switch applies to rate limits only.
