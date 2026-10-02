import backend.ai_learning as ai_learning

from backend.ai_learning import (
    interpret_unknown,
    learn_mapping,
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
