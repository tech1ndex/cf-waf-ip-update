import sys

import requests

from clients.cf import CloudflareClient
from clients.public_ip import PRIMARY_URL, SECONDARY_URL, fetch_public_ipv4
from rate_limit import reconcile_rate_limit
from rules import managed_slot, update_payload
from settings.settings import Settings


def update_wan(settings: Settings, session: requests.Session) -> bool:
    cloudflare = CloudflareClient(session, settings.zone_id, settings.ruleset, settings.token.get_secret_value())
    rule, slot = managed_slot(cloudflare.get_rules(), settings.expected_fingerprint)
    address = fetch_public_ipv4(session, PRIMARY_URL)
    if slot.group() == str(address):
        return False
    if fetch_public_ipv4(session, SECONDARY_URL) != address:
        raise ValueError("Public address checks disagree")

    cloudflare.update_rule(rule["id"], update_payload(rule, slot, address))
    _, verified = managed_slot(cloudflare.get_rules(), settings.expected_fingerprint)
    if verified.group() != str(address):
        raise RuntimeError("WAF read-back did not confirm the update")
    return True


def main() -> int:
    failed = False
    try:
        settings = Settings()
        with requests.Session() as session:
            try:
                updated = update_wan(settings, session)
                print("Updated and verified WAN address." if updated else "Verified WAN address. No change required.")
            except (requests.RequestException, KeyError, TypeError, ValueError, RuntimeError) as error:
                print(f"WAN check failed ({type(error).__name__}).", file=sys.stderr)
                failed = True
            for zone in settings.rate_limit_zones:
                for rule in zone.rules:
                    try:
                        result = reconcile_rate_limit(settings, session, zone, rule)
                        print(f"{zone.domain} ({rule.rule_id}): {result}")
                    except (requests.RequestException, KeyError, TypeError, ValueError, RuntimeError) as error:
                        print(
                            f"{zone.domain} ({rule.rule_id}): rate-limit check failed ({type(error).__name__}).",
                            file=sys.stderr,
                        )
                        failed = True
    except (requests.RequestException, KeyError, TypeError, ValueError, RuntimeError) as error:
        # HTTP errors and configuration values can contain sensitive data.
        print(f"WAF check failed ({type(error).__name__}).", file=sys.stderr)
        return 1
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
