"""
AI-assisted unknown configuration learning.

The learning layer is intentionally separate from the compliance engine.

Flow:
    unknown config line
        -> deterministic/AI-style interpretation
        -> category + confidence + explanation
        -> administrator confirmation
        -> persistent learned mapping
        -> future recognition
"""

import json
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
MAPPINGS_FILE = BASE_DIR / "learned_mappings.json"


ALLOWED_CATEGORIES = {
    "SSH",
    "Authentication",
    "Logging",
    "ACL",
    "Session Timeout",
    "Other",
}


# ---------------------------------------------------------
# Explainable classification rules
# ---------------------------------------------------------

CATEGORY_RULES = {
    "SSH": (
        ("ssh", 0.90),
        ("sshd", 0.90),
        ("secure shell", 0.90),
    ),

    "Authentication": (
        ("aaa", 0.90),
        ("tacacs", 0.90),
        ("radius", 0.90),
        ("authentication", 0.90),
        ("login authentication", 0.90),
    ),

    "Logging": (
        ("logging", 0.88),
        ("syslog", 0.90),
        ("log ", 0.80),
        ("audit", 0.75),
    ),

    "ACL": (
        ("access-list", 0.90),
        ("access list", 0.90),
        ("acl", 0.85),
        ("firewall", 0.85),
        ("filter", 0.75),
        ("permit", 0.70),
        ("deny", 0.70),
    ),

    "Session Timeout": (
        ("timeout", 0.90),
        ("idle-timeout", 0.95),
        ("exec-timeout", 0.95),
        ("session-timeout", 0.95),
    ),
}


# ---------------------------------------------------------
# Load learned mappings
# ---------------------------------------------------------

def _load_mappings() -> dict:
    """Load previously confirmed mappings."""

    if not MAPPINGS_FILE.exists():
        return {}

    try:
        with open(MAPPINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        return data if isinstance(data, dict) else {}

    except (json.JSONDecodeError, OSError):
        return {}


# ---------------------------------------------------------
# Save learned mappings
# ---------------------------------------------------------

def _save_mappings(mappings: dict) -> None:
    """Persist confirmed mappings."""

    with open(MAPPINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(
            mappings,
            f,
            indent=2,
            ensure_ascii=False,
        )


# ---------------------------------------------------------
# Normalize configuration line
# ---------------------------------------------------------

def _normalize_line(config_line: str) -> str:
    """
    Normalize whitespace while preserving
    the configuration meaning.
    """

    return re.sub(
        r"\s+",
        " ",
        config_line.strip(),
    )


# ---------------------------------------------------------
# Get previously learned mapping
# ---------------------------------------------------------

def get_learned_mapping(config_line: str):
    """
    Return a previously learned category,
    if available.
    """

    normalized = _normalize_line(config_line)

    mappings = _load_mappings()

    # Exact normalized lookup
    if normalized in mappings:

        value = mappings[normalized]

        # Support old mapping format:
        # "command": "SSH"
        if isinstance(value, str):
            return value

        # Support new mapping format:
        # "command": {
        #     "category": "SSH",
        #     "source": "administrator_confirmed"
        # }
        if isinstance(value, dict):
            return value.get("category")

    return None


# ---------------------------------------------------------
# Learn administrator-confirmed mapping
# ---------------------------------------------------------

def learn_mapping(
    config_line: str,
    category: str,
) -> dict:
    """
    Save a human-confirmed category for an
    unknown configuration line.
    """

    normalized = _normalize_line(config_line)
    category = category.strip()

    if not normalized:
        raise ValueError(
            "Configuration line cannot be empty."
        )

    if category not in ALLOWED_CATEGORIES:
        raise ValueError(
            "Invalid category. Choose one of: "
            + ", ".join(sorted(ALLOWED_CATEGORIES))
        )

    mappings = _load_mappings()

    mappings[normalized] = {
        "category": category,
        "source": "administrator_confirmed",
    }

    _save_mappings(mappings)

    return {
        "config_line": normalized,
        "category": category,
        "learned": True,
        "source": "administrator_confirmed",
    }


# ---------------------------------------------------------
# Local explainable classifier
# ---------------------------------------------------------

def _classify_line(
    line: str,
) -> tuple[str, float, list[str]]:
    """
    Produce a category suggestion using
    explainable security signals.

    This is deliberately local and deterministic.
    It does not claim to be an external LLM.

    Administrator confirmation is required before
    a new mapping becomes trusted.
    """

    best_category = "Other"
    best_confidence = 0.40
    matched_signals = []

    for category, rules in CATEGORY_RULES.items():

        category_score = 0.0
        category_signals = []

        for keyword, confidence in rules:

            if keyword in line:

                category_score = max(
                    category_score,
                    confidence,
                )

                category_signals.append(
                    keyword.strip()
                )

        if category_score > best_confidence:

            best_category = category
            best_confidence = category_score
            matched_signals = category_signals

    return (
        best_category,
        best_confidence,
        matched_signals,
    )


# ---------------------------------------------------------
# Interpret unknown configuration
# ---------------------------------------------------------

def interpret_unknown(
    config_line: str,
) -> dict:
    """
    Interpret an unknown configuration line.

    Previously learned mappings are trusted
    at confidence 1.0.

    New classifications provide:

        category
        confidence
        source
        reason
        evidence

    and require administrator confirmation.
    """

    normalized = _normalize_line(config_line)

    if not normalized:
        raise ValueError(
            "Configuration line cannot be empty."
        )

    # -----------------------------------------------------
    # First check administrator-learned knowledge
    # -----------------------------------------------------

    existing = get_learned_mapping(normalized)

    if existing:

        return {
            "config_line": normalized,
            "suggested_category": existing,
            "confidence": 1.0,
            "source": "learned_mapping",
            "reason": (
                "This configuration line was previously "
                "confirmed by an administrator."
            ),
            "evidence": [normalized],
            "requires_confirmation": False,
        }

    # -----------------------------------------------------
    # Run local classifier
    # -----------------------------------------------------

    line = normalized.lower()

    (
        category,
        confidence,
        signals,
    ) = _classify_line(line)

    # -----------------------------------------------------
    # Generate explanation
    # -----------------------------------------------------

    if category == "Other":

        reason = (
            "No supported security-control pattern "
            "was confidently identified. "
            "Administrator review is required."
        )

    else:

        reason = (
            f"The line contains signals associated "
            f"with the {category} category."
        )

    # -----------------------------------------------------
    # Return AI-assisted interpretation
    # -----------------------------------------------------

    return {
        "config_line": normalized,
        "suggested_category": category,
        "confidence": round(confidence, 2),
        "source": "local_ai_classifier",
        "reason": reason,
        "evidence": signals,
        "requires_confirmation": True,
    }


# ---------------------------------------------------------
# Interpret a full configuration
# ---------------------------------------------------------

def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        stripped.startswith("#")
        or stripped.startswith("!")
        or stripped.startswith("//")
    )


def interpret_config(config_text: str) -> list[dict]:
    """
    Interpret each non-empty, non-comment line of a
    full configuration using interpret_unknown().

    Blank lines and comments that begin with #, !,
    or // are skipped. Existing line classification
    and learning behavior is unchanged.
    """

    if config_text is None:
        raise ValueError(
            "Configuration text cannot be empty."
        )

    interpretations = []

    for raw_line in config_text.splitlines():
        if not raw_line.strip():
            continue

        if _is_comment_line(raw_line):
            continue

        interpretations.append(
            interpret_unknown(raw_line)
        )

    return interpretations