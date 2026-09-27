"""
Tests 9-11: upload validation edge cases.

Exercises: backend/main.py (per-vendor extension check, read_file()).
"""
from conftest import read_config_bytes


def test_invalid_file_extension_rejected(client):
    data = read_config_bytes("cisco", "secure_router.cfg")

    resp = client.post(
        "/audit/cisco",
        files={"file": ("secure_router.pdf", data)},
    )

    assert resp.status_code == 400
    assert "cfg" in resp.json()["detail"].lower() or "txt" in resp.json()["detail"].lower()


def test_empty_file_rejected(client):
    resp = client.post(
        "/audit/cisco",
        files={"file": ("empty.cfg", b"")},
    )

    assert resp.status_code == 400
    assert "empty" in resp.json()["detail"].lower()


def test_invalid_utf8_file_rejected(client):
    # 0xFF is not valid anywhere in UTF-8.
    invalid_bytes = b"hostname BAD\xff\xfe\x80"

    resp = client.post(
        "/audit/cisco",
        files={"file": ("bad_encoding.cfg", invalid_bytes)},
    )

    assert resp.status_code == 400
    assert "utf-8" in resp.json()["detail"].lower()
