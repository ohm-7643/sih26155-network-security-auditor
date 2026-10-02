import pytest

import backend.remediation_simulation as simulation
from backend.audit import audit_arista_config, audit_cisco_config


def _finding(report, rule_id):
    return next(item for item in report["findings"] if item["rule_id"] == rule_id)


@pytest.mark.parametrize("vendor", ["cisco", "arista"])
def test_ssh_version_transformation_is_parser_visible(vendor):
    transformed = simulation._set_ssh_version("ip ssh version 1\n")
    audit = audit_cisco_config if vendor == "cisco" else audit_arista_config
    assert _finding(audit(transformed), "NET-SSH-001")["status"] == "PASS"
    assert "ip ssh version 2" in transformed


@pytest.mark.parametrize("vendor,header", [("cisco", "line vty 0 4"), ("arista", "line vty")])
def test_vty_transport_transformation_removes_telnet_and_enables_ssh(vendor, header):
    transform = lambda text: simulation._vty_transport(text, disable_telnet=True, vendor=vendor)
    audit = audit_cisco_config if vendor == "cisco" else audit_arista_config
    original = f"{header}\n transport input telnet\n"
    result = transform(original)
    report = audit(result)
    assert _finding(report, "NET-REMOTE-001")["status"] == "PASS"
    assert _finding(report, "NET-REMOTE-002")["status"] == "PASS"
    assert "transport input ssh" in result
    assert "transport input telnet" not in result


def test_cisco_http_transformation_replaces_active_directive():
    result = simulation._http_disabled("ip http server\n")
    assert _finding(audit_cisco_config(result), "NET-ACCESS-001")["status"] == "PASS"
    assert "\nip http server" not in f"\n{result}"
    assert "no ip http server" in result


@pytest.mark.parametrize("vendor", ["cisco", "arista"])
def test_vty_timeout_transformation_is_parser_visible(vendor):
    audit = audit_cisco_config if vendor == "cisco" else audit_arista_config
    result = simulation._exec_timeout("line vty 0 4\n exec-timeout 0 0\n", vendor)
    assert _finding(audit(result), "NET-ACCESS-003")["status"] == "PASS"
    assert "exec-timeout 10 0" in result


@pytest.mark.parametrize("vendor", ["cisco", "arista"])
def test_admin_login_logging_transformation_is_parser_visible(vendor):
    audit = audit_cisco_config if vendor == "cisco" else audit_arista_config
    result = simulation._admin_login_logging("hostname edge\n")
    assert _finding(audit(result), "NET-LOG-003")["status"] == "PASS"
    assert "login on-success log" in result
    assert "login on-failure log" in result


@pytest.mark.parametrize("vendor", ["cisco", "arista"])
def test_unnecessary_service_transformation_removes_active_directives(vendor):
    audit = audit_cisco_config if vendor == "cisco" else audit_arista_config
    original = "service finger\nservice pad\nip bootp server\nip identd\n"
    result = simulation._remove_risky_services(original)
    assert _finding(audit(result), "NET-HARDEN-003")["status"] == "PASS"
    assert result == ""


@pytest.mark.parametrize("transform,text", [
    (simulation._set_ssh_version, "ip ssh version 1\n"),
    (lambda text: simulation._vty_transport(text, disable_telnet=True, vendor="cisco"), "line vty 0 4\n transport input telnet\n"),
    (simulation._http_disabled, "ip http server\n"),
    (lambda text: simulation._exec_timeout(text, "cisco"), "line vty 0 4\n exec-timeout 0 0\n"),
    (simulation._admin_login_logging, "hostname edge\n"),
    (simulation._remove_risky_services, "service finger\n"),
])
def test_transformations_leave_input_unchanged_and_are_idempotent(transform, text):
    original = text
    once = transform(text)
    twice = transform(once)
    assert text == original
    assert twice == once


def test_simulation_reaudits_using_existing_audit_function(monkeypatch):
    calls = []

    def tracked_audit(text):
        calls.append(text)
        return audit_cisco_config(text)

    monkeypatch.setitem(simulation.AUDIT_FUNCTIONS, "cisco", tracked_audit)
    response = simulation.simulate_remediation("cisco", "ip ssh version 1\n", ["NET-SSH-001"])
    assert len(calls) >= 3  # before, candidate verification, and final after
    assert response["before"] == audit_cisco_config("ip ssh version 1\n")
    assert response["after"] == audit_cisco_config(calls[-1])


def test_pass_findings_are_skipped():
    response = simulation.simulate_remediation("cisco", "ip ssh version 2\n", ["NET-SSH-001"])
    assert response["applied"] == []
    assert "only FAIL" in response["skipped"][0]["reason"]


def test_unknown_findings_are_skipped():
    response = simulation.simulate_remediation("cisco", "hostname edge\n", ["NET-ACCESS-001"])
    assert response["applied"] == []
    assert "UNKNOWN" in response["skipped"][0]["reason"]


def test_unknown_rule_ids_are_skipped_safely():
    response = simulation.simulate_remediation("cisco", "hostname edge\n", ["arbitrary command"])
    assert response["skipped"] == [{
        "rule_id": "arbitrary command",
        "reason": "Unknown rule ID; no transformation is available.",
    }]


@pytest.mark.parametrize("vendor", ["juniper", "fortinet"])
def test_juniper_and_fortinet_simulations_are_skipped(vendor):
    response = simulation.simulate_remediation(vendor, "hostname edge\n", ["NET-SSH-001"])
    assert response["applied"] == []
    assert "not enabled" in response["skipped"][0]["reason"]


@pytest.mark.parametrize("rule_id", ["NET-LOG-002", "NET-ACCESS-002", "NET-HARDEN-001", "NET-HARDEN-002"])
def test_placeholder_dependent_and_unsupported_rules_are_skipped(rule_id):
    response = simulation.simulate_remediation("cisco", "hostname edge\n", [rule_id])
    assert response["applied"] == []
    assert response["skipped"]


def test_manual_review_remediation_is_never_executable():
    response = simulation.simulate_remediation("arista", "hostname edge\n", ["NET-ACCESS-001"])
    assert response["applied"] == []
    assert response["skipped"]


def test_multiple_selected_rules_preserve_each_other():
    original = "ip ssh version 1\nline vty 0 4\n transport input telnet\nservice finger\n"
    response = simulation.simulate_remediation(
        "cisco", original, ["NET-SSH-001", "NET-REMOTE-001", "NET-HARDEN-003"]
    )
    assert len(response["applied"]) == 3
    assert _finding(response["after"], "NET-SSH-001")["status"] == "PASS"
    assert _finding(response["after"], "NET-REMOTE-001")["status"] == "PASS"
    assert _finding(response["after"], "NET-HARDEN-003")["status"] == "PASS"
    assert "service finger" in original


def test_response_contains_before_after_actions_and_diff():
    response = simulation.simulate_remediation("cisco", "ip ssh version 1\n", ["NET-SSH-001"])
    assert set(response) == {"vendor", "before", "after", "applied", "skipped", "config_diff"}
    assert response["before"]["score"] != response["after"]["score"]
    assert response["config_diff"].startswith("--- original")
    assert response["applied"][0]["rule_id"] == "NET-SSH-001"


def test_api_endpoint_returns_simulation_and_forbids_command_input(client):
    response = client.post("/simulate-remediation", json={
        "vendor": "cisco", "config_text": "ip ssh version 1\n", "rule_ids": ["NET-SSH-001"],
    })
    assert response.status_code == 200
    assert response.json()["vendor"] == "cisco"
    assert response.json()["applied"][0]["rule_id"] == "NET-SSH-001"

    unsafe = client.post("/simulate-remediation", json={
        "vendor": "cisco", "config_text": "ip ssh version 1\n", "rule_ids": ["NET-SSH-001"],
        "commands": ["ip ssh version 2"],
    })
    assert unsafe.status_code == 422


def test_api_endpoint_validates_vendor_config_and_rule_ids(client):
    invalid_vendor = client.post("/simulate-remediation", json={
        "vendor": "unknown", "config_text": "hostname edge", "rule_ids": ["NET-SSH-001"],
    })
    empty_config = client.post("/simulate-remediation", json={
        "vendor": "cisco", "config_text": "  ", "rule_ids": ["NET-SSH-001"],
    })
    empty_rules = client.post("/simulate-remediation", json={
        "vendor": "cisco", "config_text": "hostname edge", "rule_ids": [],
    })
    assert invalid_vendor.status_code == 400
    assert empty_config.status_code == 400
    assert empty_rules.status_code == 422
