from unittest.mock import Mock

import pytest
import requests

import main
from clients.public_ip import PRIMARY_URL, SECONDARY_URL, fetch_public_ipv4
from rules import managed_slot


def response(*, status=200, text="", result=None, success=True):
    mock = Mock(spec=requests.Response, status_code=status, text=text)
    mock.json.return_value = {"success": success, "result": result}
    return mock


def test_only_managed_ip_changes_after_two_sources_agree(settings, managed_rule):
    session = Mock(spec=requests.Session)
    updated_rule = {**managed_rule, "expression": "(not ip.src in {9.9.9.9 1.1.1.1})"}
    session.request.side_effect = [
        response(result={"rules": [managed_rule]}),
        response(result={"rules": [updated_rule]}),
        response(result={"rules": [updated_rule]}),
    ]
    session.get.side_effect = [response(text="9.9.9.9\n"), response(text="9.9.9.9")]

    assert main.update_wan(settings, session)

    assert [call.args[0] for call in session.request.call_args_list] == ["GET", "PATCH", "GET"]
    patch = session.request.call_args_list[1]
    assert patch.args[1].endswith("/rules/mock-rule")
    assert patch.kwargs["json"] == {
        "action": "block",
        "enabled": True,
        "description": "Test rule",
        "ref": "mock-reference",
        "expression": "(not ip.src in {9.9.9.9 1.1.1.1})",
    }
    assert all(call.kwargs["allow_redirects"] is False for call in session.request.call_args_list)
    assert [call.args[0] for call in session.get.call_args_list] == [PRIMARY_URL, SECONDARY_URL]
    assert all("headers" not in call.kwargs for call in session.get.call_args_list)


def test_matching_ip_does_not_write(settings, managed_rule):
    session = Mock(spec=requests.Session)
    session.request.return_value = response(result={"rules": [managed_rule]})
    session.get.return_value = response(text="8.8.8.8")

    assert main.update_wan(settings, session) is False
    assert session.request.call_count == 1
    session.get.assert_called_once_with(PRIMARY_URL, timeout=10, allow_redirects=False)


def test_disagreeing_sources_do_not_write(settings, managed_rule):
    session = Mock(spec=requests.Session)
    session.request.return_value = response(result={"rules": [managed_rule]})
    session.get.side_effect = [response(text="9.9.9.9"), response(text="1.1.1.1")]

    with pytest.raises(ValueError, match="disagree"):
        main.update_wan(settings, session)

    assert session.request.call_count == 1


@pytest.mark.parametrize("change", [{"enabled": False}, {"expression": "ip.src eq 8.8.8.8"}])
def test_changed_rule_fails_closed(settings, managed_rule, change):
    with pytest.raises(ValueError, match="rule changed"):
        managed_slot([{**managed_rule, **change}], settings.expected_fingerprint)


def test_ambiguous_rule_fails_closed(settings, managed_rule):
    with pytest.raises(ValueError, match="rule changed"):
        managed_slot([managed_rule, managed_rule], settings.expected_fingerprint)


@pytest.mark.parametrize("status,text", [(302, "9.9.9.9"), (200, "192.168.1.1"), (200, "224.1.1.1")])
def test_public_lookup_rejects_redirect_and_non_public_addresses(status, text):
    session = Mock(spec=requests.Session)
    session.get.return_value = response(status=status, text=text)

    with pytest.raises((RuntimeError, ValueError)):
        fetch_public_ipv4(session, PRIMARY_URL)


def test_unsuccessful_cloudflare_response_fails_before_ip_lookup(settings):
    session = Mock(spec=requests.Session)
    session.request.return_value = response(success=False)

    with pytest.raises(RuntimeError, match="rejected"):
        main.update_wan(settings, session)

    session.get.assert_not_called()


def test_readback_is_required(settings, managed_rule):
    session = Mock(spec=requests.Session)
    session.request.return_value = response(result={"rules": [managed_rule]})
    session.get.return_value = response(text="9.9.9.9")

    with pytest.raises(RuntimeError, match="read-back"):
        main.update_wan(settings, session)

    assert [call.args[0] for call in session.request.call_args_list] == ["GET", "PATCH", "GET"]


def test_config_requires_fingerprint_and_never_logs_token(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZONE_ID", "test-zone")
    monkeypatch.setenv("RULESET", "test-ruleset")
    monkeypatch.setenv("TOKEN", "mock-sensitive-token")
    monkeypatch.delenv("EXPECTED_RULE_FINGERPRINT", raising=False)

    assert main.main() == 1
    captured = capsys.readouterr()
    assert "mock-sensitive-token" not in captured.err
    assert "ValidationError" in captured.err
