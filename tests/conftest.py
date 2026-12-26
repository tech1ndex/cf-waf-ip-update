import hashlib
import socket

import pytest

from settings.settings import Settings


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    def blocked(*_args, **_kwargs):
        pytest.fail("Tests must mock network requests")

    for name in ("connect", "connect_ex", "sendto", "sendmsg"):
        monkeypatch.setattr(socket.socket, name, blocked, raising=False)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getnameinfo"):
        monkeypatch.setattr(socket, name, blocked)


@pytest.fixture
def managed_rule():
    return {
        "id": "mock-rule",
        "action": "block",
        "enabled": True,
        "description": "Test rule",
        "ref": "mock-reference",
        "expression": "(not ip.src in {8.8.8.8 1.1.1.1})",
        "version": "1",
        "last_updated": "2026-12-26T00:00:00Z",
    }


@pytest.fixture
def settings(managed_rule, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    masked = managed_rule["expression"].replace("8.8.8.8", "<wan>")
    fingerprint = hashlib.sha256(f"{managed_rule['id']}:{masked}".encode()).hexdigest()
    return Settings(zone_id="test-zone", ruleset="test-ruleset", token="mock-token", expected_fingerprint=fingerprint)
