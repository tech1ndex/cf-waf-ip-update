import hashlib
import re
from ipaddress import IPv4Address

IPV4_PATTERN = re.compile(r"\d+(?:\.\d+){3}")
RULE_METADATA = {"id", "last_updated", "version"}
EDITABLE_RULE_FIELDS = {"action", "action_parameters", "description", "enabled", "expression", "logging", "ref"}


def managed_slot(rules: list[dict], expected_fingerprint: str) -> tuple[dict, re.Match[str]]:
    matches = []
    for rule in rules:
        if rule["action"] != "block" or rule["enabled"] is not True:
            continue
        expression = rule["expression"]
        for slot in IPV4_PATTERN.finditer(expression):
            masked = expression[:slot.start()] + "<wan>" + expression[slot.end():]
            fingerprint = hashlib.sha256(f"{rule['id']}:{masked}".encode()).hexdigest()
            if fingerprint == expected_fingerprint:
                matches.append((rule, slot))

    if len(matches) != 1:
        raise ValueError("Managed WAF rule changed. Review it before enabling updates.")
    rule, slot = matches[0]
    IPv4Address(slot.group())
    return rule, slot


def update_payload(rule: dict, slot: re.Match[str], address: IPv4Address) -> dict:
    if rule.keys() - EDITABLE_RULE_FIELDS - RULE_METADATA:
        raise ValueError("Managed WAF rule contains unrecognized fields")
    expression = rule["expression"]
    payload = {key: value for key, value in rule.items() if key in EDITABLE_RULE_FIELDS}
    payload["expression"] = expression[:slot.start()] + str(address) + expression[slot.end():]
    return payload
