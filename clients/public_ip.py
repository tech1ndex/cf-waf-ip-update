from ipaddress import IPv4Address

import requests

PRIMARY_URL = "https://ifconfig.me/ip"
SECONDARY_URL = "https://api.ipify.org"


def fetch_public_ipv4(session: requests.Session, url: str) -> IPv4Address:
    response = session.get(url, timeout=10, allow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError(f"Public address lookup failed (HTTP {response.status_code})")
    address = IPv4Address(response.text.strip())
    if not address.is_global or address.is_multicast:
        raise ValueError("Public address lookup did not return a global unicast IPv4 address")
    return address
