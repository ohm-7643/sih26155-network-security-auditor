import backend.ai_learning as ai_learning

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
