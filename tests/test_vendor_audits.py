"""
Tests 1-6: Cisco / Juniper / Arista, secure and insecure sample configs.

Exercises: backend/main.py (/audit/{vendor}), backend/audit.py
(audit_*_config), backend/parsers/*.py, backend/compliance.py
(check_compliance) end-to-end, using the existing sample files under
/configs instead of inline config text.
"""
import pytest

from conftest import config_path, read_config_bytes

# (vendor, extension, sample filename, expected upload content-type)
VENDOR_FILES = {
    "cisco": ("cfg", "secure_router.cfg", "insecure_router.cfg"),
    "juniper": ("conf", "secure_router.conf", "insecure_router.conf"),
    "arista": ("cfg", "secure_router.cfg", "insecure_router.cfg"),
}


@pytest.mark.parametrize("vendor", ["cisco", "juniper", "arista"])
def test_secure_config_is_compliant(client, vendor):
    _, secure_name, _ = VENDOR_FILES[vendor]
    data = read_config_bytes(vendor, secure_name)

    resp = client.post(
        f"/audit/{vendor}",
        files={"file": (secure_name, data)},
    )

    assert resp.status_code == 200
    body = resp.json()
    assert body["vendor"] == vendor
    assert body["compliant"] is True
    assert body["score"] == 100.0
    assert body["failed_rules"] == 0
    assert all(f["status"] == "PASS" for f in body["findings"])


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
    assert body["compliant"] is False
    assert body["failed_rules"] > 0
    assert any(f["status"] == "FAIL" for f in body["findings"])
