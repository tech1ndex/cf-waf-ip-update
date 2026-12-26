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
