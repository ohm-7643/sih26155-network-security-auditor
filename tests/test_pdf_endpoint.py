"""
Test 8: PDF audit endpoint.

Exercises: backend/main.py (/audit/{vendor}/pdf), backend/pdf_report.py
(generate_pdf_report).
"""
from conftest import read_config_bytes


def test_pdf_audit_returns_valid_pdf(client):
    data = read_config_bytes("cisco", "secure_router.cfg")

    resp = client.post(
        "/audit/cisco/pdf",
        files={"file": ("secure_router.cfg", data)},
    )

    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert "attachment" in resp.headers.get("content-disposition", "")
    # A real PDF file starts with the %PDF- magic bytes.
    assert resp.content.startswith(b"%PDF-")
    assert len(resp.content) > 0


def test_pdf_audit_unsupported_vendor_returns_400(client):
    data = read_config_bytes("cisco", "secure_router.cfg")

    resp = client.post(
        "/audit/fortinet/pdf",
        files={"file": ("secure_router.cfg", data)},
    )

    assert resp.status_code == 400


def test_pdf_filename_has_no_literal_none_when_hostname_missing(client):
    # Minimal Cisco config with no "hostname" line at all.
    no_hostname_config = (
        b"ip ssh version 2\n"
        b"line vty 0 4\n"
        b" transport input ssh\n"
        b"logging 10.0.0.10\n"
    )

    resp = client.post(
        "/audit/cisco/pdf",
        files={"file": ("no_hostname.cfg", no_hostname_config)},
    )

    assert resp.status_code == 200
    content_disposition = resp.headers.get("content-disposition", "")
    assert "None" not in content_disposition
