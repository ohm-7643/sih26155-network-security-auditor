import backend.ai_learning as ai_learning
import pytest

from backend.ai_learning import (
    interpret_unknown,
    learn_mapping,
    interpret_config,
)


def test_ssh_pattern_is_interpreted(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    result = interpret_unknown("set system services ssh")

    assert result["suggested_category"] == "SSH"
    assert result["confidence"] >= 0.90
    assert result["requires_confirmation"] is True
    assert "ssh" in result["evidence"]


def test_timeout_pattern_is_interpreted(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    result = interpret_unknown(
        "set system login idle-timeout 10"
    )

    assert result["suggested_category"] == "Session Timeout"
    assert result["confidence"] >= 0.90
    assert result["requires_confirmation"] is True


def test_unknown_line_requires_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    result = interpret_unknown(
        "set mysterious-feature enabled"
    )

    assert result["suggested_category"] == "Other"
    assert result["requires_confirmation"] is True


def test_human_confirmed_mapping_is_reused(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    learn_mapping(
        "set vendor-special security-mode",
        "Authentication",
    )

    result = interpret_unknown(
        "set vendor-special security-mode"
    )

    assert result["suggested_category"] == "Authentication"
    assert result["confidence"] == 1.0
    assert result["source"] == "learned_mapping"
    assert result["requires_confirmation"] is False


def test_interpret_config_handles_multiple_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    config_text = (
        "set system services ssh\n"
        "set system login idle-timeout 10\n"
        "access-list 101 permit ip any any\n"
    )

    results = interpret_config(config_text)

    assert len(results) == 3
    assert results[0]["suggested_category"] == "SSH"
    assert results[1]["suggested_category"] == "Session Timeout"
    assert results[2]["suggested_category"] == "ACL"
    assert all("config_line" in item for item in results)


def test_interpret_config_skips_blank_and_comment_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    config_text = """
# Juniper-style comment
! Cisco-style comment
// C-style comment

set system services ssh

    ! indented comment
"""

    results = interpret_config(config_text)

    assert len(results) == 1
    assert results[0]["config_line"] == "set system services ssh"
    assert results[0]["suggested_category"] == "SSH"


def test_interpret_config_reuses_learned_mapping(tmp_path, monkeypatch):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    learn_mapping(
        "set vendor-special security-mode",
        "Authentication",
    )

    results = interpret_config(
        "set vendor-special security-mode\n"
        "set system services ssh\n"
    )

    learned = results[0]
    assert learned["suggested_category"] == "Authentication"
    assert learned["confidence"] == 1.0
    assert learned["source"] == "learned_mapping"
    assert learned["requires_confirmation"] is False


def test_interpret_config_unknown_line_requires_confirmation(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        ai_learning,
        "MAPPINGS_FILE",
        tmp_path / "learned_mappings.json",
    )

    results = interpret_config(
        "set mysterious-feature enabled\n"
    )

    assert len(results) == 1
    assert results[0]["suggested_category"] == "Other"
    assert results[0]["requires_confirmation"] is True
    assert results[0]["source"] == "local_ai_classifier"


def test_config_analysis_only_interprets_vendor_candidates_and_does_not_learn(
    client, tmp_path, monkeypatch
):
    mappings_file = tmp_path / "learned_mappings.json"
    monkeypatch.setattr(ai_learning, "MAPPINGS_FILE", mappings_file)

    response = client.post("/ai/interpret-config", json={
        "vendor": "cisco",
        "config_text": "ip ssh version 2\nip ssh mystery-mode enabled\n",
    })

    assert response.status_code == 200
    body = response.json()
    assert body["vendor"] == "cisco"
    assert [item["config_line"] for item in body["line_analysis"]["recognized_lines"]] == [
        "ip ssh version 2"
    ]
    assert [item["config_line"] for item in body["line_analysis"]["candidate_lines"]] == [
        "ip ssh mystery-mode enabled"
    ]
    interpretation = body["interpretations"][0]
    assert interpretation["config_line"] == "ip ssh mystery-mode enabled"
    assert interpretation["coverage_status"] == "not_recognized_by_current_parser_coverage"
    assert interpretation["requires_confirmation"] is True
    assert interpretation["source"] == "local_ai_classifier"
    assert not mappings_file.exists()


def test_config_analysis_requires_supported_vendor(client):
    missing_vendor = client.post("/ai/interpret-config", json={"config_text": "ip ssh mystery"})
    unsupported_vendor = client.post("/ai/interpret-config", json={
        "vendor": "unknown", "config_text": "ip ssh mystery"
    })
    assert missing_vendor.status_code == 422
    assert unsupported_vendor.status_code == 400


@pytest.mark.parametrize(
    "vendor,config_text,candidate_line",
    [
        ("cisco", "ip ssh mystery-mode enabled", "ip ssh mystery-mode enabled"),
        ("arista", "snmp-server mystery-feature enabled", "snmp-server mystery-feature enabled"),
        ("juniper", "system { services { mystery-feature; } }", "mystery-feature"),
        ("fortinet", "config system global\nset admintimeout profile 10\nend", "set admintimeout profile 10"),
    ],
)
def test_config_analysis_dispatches_to_requested_vendor(client, vendor, config_text, candidate_line):
    response = client.post("/ai/interpret-config", json={
        "vendor": vendor,
        "config_text": config_text,
    })
    assert response.status_code == 200
    assert response.json()["vendor"] == vendor
    assert response.json()["interpretations"][0]["config_line"] == candidate_line


def test_config_analysis_reuses_learned_mapping_for_candidate(
    client, tmp_path, monkeypatch
):
    monkeypatch.setattr(ai_learning, "MAPPINGS_FILE", tmp_path / "learned_mappings.json")
    learn_mapping("ip ssh mystery-mode enabled", "Authentication")

    response = client.post("/ai/interpret-config", json={
        "vendor": "cisco",
        "config_text": "ip ssh mystery-mode enabled\n",
    })

    assert response.status_code == 200
    interpretation = response.json()["interpretations"][0]
    assert interpretation["suggested_category"] == "Authentication"
    assert interpretation["confidence"] == 1.0
    assert interpretation["source"] == "learned_mapping"
    assert interpretation["requires_confirmation"] is False
