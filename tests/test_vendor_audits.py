"""
Tests 1-6: Cisco / Juniper / Arista, secure and insecure sample configs.

Exercises:
- backend/main.py (/audit/{vendor})
- backend/audit.py (audit_*_config)
- backend/parsers/*.py
- backend/compliance.py (check_compliance)

Uses the existing sample files under /configs.
"""

import pytest

from conftest import read_config_bytes


# (vendor, extension, secure filename, insecure filename)
VENDOR_FILES = {
    "cisco": ("cfg", "secure_router.cfg", "insecure_router.cfg"),
    "juniper": ("conf", "secure_router.conf", "insecure_router.conf"),
    "arista": ("cfg", "secure_router.cfg", "insecure_router.cfg"),
}


@pytest.mark.parametrize("vendor", ["cisco", "juniper", "arista"])
def test_secure_config_audit_returns_valid_results(client, vendor):
    _, secure_name, _ = VENDOR_FILES[vendor]

    data = read_config_bytes(vendor, secure_name)

    resp = client.post(
        f"/audit/{vendor}",
        files={"file": (secure_name, data)},
    )

    assert resp.status_code == 200

    body = resp.json()

    # Basic response validation
    assert body["vendor"] == vendor

    # Score must always be a valid percentage
    assert 0 <= body["score"] <= 100

    # We now have 15 compliance controls
    assert body["total_rules"] == 15

    # PASS + FAIL + UNKNOWN must equal total controls
    assert (
        body["passed_rules"]
        + body["failed_rules"]
        + body["unknown_rules"]
        == body["total_rules"]
    )

    # Every finding must have a valid status.
    # UNKNOWN is intentional when the parser cannot
    # reliably determine a configuration state.
    for finding in body["findings"]:
        assert finding["status"] in {"PASS", "FAIL", "UNKNOWN"}


@pytest.mark.parametrize("vendor", ["cisco", "juniper", "arista"])
def test_insecure_config_is_non_compliant(client, vendor):
    _, _, insecure_name = VENDOR_FILES[vendor]

    data = read_config_bytes(vendor, insecure_name)

    resp = client.post(
        f"/audit/{vendor}",
        files={"file": (insecure_name, data)},
    )

    assert resp.status_code == 200

    body = resp.json()

    assert body["vendor"] == vendor

    # Insecure configurations must contain
    # at least one failed security control.
    assert body["compliant"] is False
    assert body["failed_rules"] > 0

    # Confirm that at least one actual FAIL finding exists.
    assert any(
        finding["status"] == "FAIL"
        for finding in body["findings"]
    )