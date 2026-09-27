"""
Test 7: JSON audit endpoints - response shape/contract.

Exercises: backend/main.py (/audit/cisco, /audit/juniper, /audit/arista),
backend/compliance.py (check_compliance output shape).
"""
import pytest

from conftest import read_config_bytes

REPORT_KEYS = {
    "hostname", "vendor", "compliant", "score",
    "total_rules", "passed_rules", "failed_rules", "findings",
}

FINDING_KEYS = {
    "rule_id", "rule", "framework", "status", "severity",
    "message", "evidence", "recommendation", "cli_remediation",
}


@pytest.mark.parametrize(
    "vendor,filename",
    [
        ("cisco", "secure_router.cfg"),
        ("juniper", "secure_router.conf"),
        ("arista", "secure_router.cfg"),
    ],
)
def test_json_audit_response_shape(client, vendor, filename):
    data = read_config_bytes(vendor, filename)

    resp = client.post(f"/audit/{vendor}", files={"file": (filename, data)})

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")

    body = resp.json()
    assert REPORT_KEYS.issubset(body.keys())
    assert isinstance(body["findings"], list)
    assert body["total_rules"] == len(body["findings"])
    assert (
    body["passed_rules"]
    + body["failed_rules"]
    + body["unknown_rules"]
    == body["total_rules"]
)

    for finding in body["findings"]:
        assert FINDING_KEYS.issubset(finding.keys())
        assert finding["status"] in {"PASS", "FAIL", "UNKNOWN"}
