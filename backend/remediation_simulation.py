"""In-memory, advisory remediation simulations for a small rule allowlist.

This module only edits configuration text. It never executes device commands or
writes the simulated text to disk. Every action is checked by the existing
vendor audit before it is accepted into the simulated copy.
"""

from difflib import unified_diff
from typing import Callable

from backend.audit import (
    audit_arista_config,
    audit_cisco_config,
    audit_fortinet_config,
    audit_juniper_config,
)


AUDIT_FUNCTIONS = {
    "cisco": audit_cisco_config,
    "arista": audit_arista_config,
    "juniper": audit_juniper_config,
    "fortinet": audit_fortinet_config,
}

_RISKY_SERVICE_PREFIXES = (
    "service finger", "ip finger", "service pad", "ip bootp server",
    "ip identd", "service tcp-small-servers", "service udp-small-servers",
)


def _lines(config_text: str) -> tuple[list[str], str, bool]:
    newline = "\r\n" if "\r\n" in config_text else "\n"
    return config_text.splitlines(), newline, config_text.endswith(("\n", "\r"))


def _join(lines: list[str], newline: str, had_final_newline: bool) -> str:
    result = newline.join(lines)
    return result + newline if had_final_newline and lines else result


def _append(config_text: str, additions: list[str]) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    if lines and lines[-1] == "":
        lines.pop()
    lines.extend(additions)
    return _join(lines, newline, had_final_newline)


def _set_ssh_version(config_text: str) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    found = False
    for index, line in enumerate(lines):
        if line.strip().lower().startswith("ip ssh version"):
            indent = line[: len(line) - len(line.lstrip())]
            lines[index] = f"{indent}ip ssh version 2"
            found = True
    if not found:
        if lines and lines[-1] == "":
            lines.pop()
        lines.append("ip ssh version 2")
    return _join(lines, newline, had_final_newline)


def _vty_transport(config_text: str, *, disable_telnet: bool, vendor: str) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    if lines and lines[-1] == "":
        lines.pop()
    result: list[str] = []
    found_vty = False
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.strip().lower().startswith("line vty") and not line[:1].isspace():
            found_vty = True
            result.append(line)
            index += 1
            block: list[str] = []
            while index < len(lines):
                current = lines[index]
                stripped = current.strip()
                if stripped and not current[:1].isspace():
                    break
                block.append(current)
                index += 1
            saw_transport = False
            for entry in block:
                stripped = entry.strip()
                low = stripped.lower()
                if low.startswith("transport input"):
                    saw_transport = True
                    tokens = stripped.split()[2:]
                    if "all" in [token.lower() for token in tokens] or "none" in [token.lower() for token in tokens]:
                        tokens = []
                    if disable_telnet:
                        tokens = [token for token in tokens if token.lower() != "telnet"]
                    if not any(token.lower() == "ssh" for token in tokens):
                        tokens.append("ssh")
                    indent = entry[: len(entry) - len(entry.lstrip())]
                    result.append(f"{indent}transport input {' '.join(tokens)}")
                else:
                    result.append(entry)
            if not saw_transport:
                result.append(" transport input ssh")
            continue
        result.append(line)
        index += 1

    if not found_vty:
        header = "line vty 0 4" if vendor == "cisco" else "line vty"
        if result:
            result.append("")
        result.extend([header, " transport input ssh"])
    return _join(result, newline, had_final_newline)


def _http_disabled(config_text: str) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    found = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.lower().startswith("no ip http server"):
            found = True
        elif stripped.lower().startswith("ip http server"):
            indent = line[: len(line) - len(line.lstrip())]
            lines[index] = f"{indent}no ip http server"
            found = True
    if not found:
        return _append(config_text, ["no ip http server"])
    return _join(lines, newline, had_final_newline)


def _exec_timeout(config_text: str, vendor: str) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    if lines and lines[-1] == "":
        lines.pop()
    result: list[str] = []
    index = 0
    found_vty = False
    while index < len(lines):
        line = lines[index]
        if line.strip().lower().startswith("line vty") and not line[:1].isspace():
            found_vty = True
            result.append(line)
            index += 1
            replaced = False
            while index < len(lines):
                current = lines[index]
                if current.strip() and not current[:1].isspace():
                    break
                if current.strip().lower().startswith("exec-timeout"):
                    indent = current[: len(current) - len(current.lstrip())]
                    result.append(f"{indent}exec-timeout 10 0")
                    replaced = True
                else:
                    result.append(current)
                index += 1
            if not replaced:
                result.append(" exec-timeout 10 0")
            continue
        result.append(line)
        index += 1
    if not found_vty:
        header = "line vty 0 4" if vendor == "cisco" else "line vty"
        if result:
            result.append("")
        result.extend([header, " exec-timeout 10 0"])
    return _join(result, newline, had_final_newline)


def _admin_login_logging(config_text: str) -> str:
    present = {line.strip().lower() for line in config_text.splitlines()}
    additions = [
        directive for directive in ("login on-success log", "login on-failure log")
        if directive not in present
    ]
    return _append(config_text, additions) if additions else config_text


def _remove_risky_services(config_text: str) -> str:
    lines, newline, had_final_newline = _lines(config_text)
    kept = []
    for line in lines:
        lower = line.strip().lower()
        active = not lower.startswith("no ") and any(
            lower == prefix or lower.startswith(prefix + " ")
            for prefix in _RISKY_SERVICE_PREFIXES
        )
        if not active:
            kept.append(line)
    return _join(kept, newline, had_final_newline)


_TRANSFORMATIONS: dict[str, dict[str, tuple[Callable[[str], str], str]]] = {
    "cisco": {
        "NET-SSH-001": (_set_ssh_version, "Set the simulated SSH version directive to version 2."),
        "NET-REMOTE-001": (lambda text: _vty_transport(text, disable_telnet=True, vendor="cisco"), "Updated simulated VTY transport to allow SSH and remove Telnet."),
        "NET-REMOTE-002": (lambda text: _vty_transport(text, disable_telnet=False, vendor="cisco"), "Updated simulated VTY transport to allow SSH."),
        "NET-ACCESS-001": (_http_disabled, "Disabled the recognized HTTP server directive in the simulated configuration."),
        "NET-ACCESS-003": (lambda text: _exec_timeout(text, "cisco"), "Set the simulated VTY session timeout to 10 minutes."),
        "NET-LOG-003": (_admin_login_logging, "Added the simulated administrative login success and failure logging directives."),
        "NET-HARDEN-003": (_remove_risky_services, "Removed active legacy service directives recognized by the parser from the simulated configuration."),
    },
    "arista": {
        "NET-SSH-001": (_set_ssh_version, "Set the simulated SSH version directive to version 2."),
        "NET-REMOTE-001": (lambda text: _vty_transport(text, disable_telnet=True, vendor="arista"), "Updated simulated VTY transport to allow SSH and remove Telnet."),
        "NET-REMOTE-002": (lambda text: _vty_transport(text, disable_telnet=False, vendor="arista"), "Updated simulated VTY transport to allow SSH."),
        "NET-ACCESS-003": (lambda text: _exec_timeout(text, "arista"), "Set the simulated VTY session timeout to 10 minutes."),
        "NET-LOG-003": (_admin_login_logging, "Added the simulated administrative login success and failure logging directives."),
        "NET-HARDEN-003": (_remove_risky_services, "Removed active legacy service directives recognized by the parser from the simulated configuration."),
    },
}

_KNOWN_RULE_IDS = {
    "NET-SSH-001", "NET-REMOTE-001", "NET-REMOTE-002", "NET-ACCESS-001",
    "NET-ACCESS-002", "NET-ACCESS-003", "NET-ACCESS-004", "NET-LOG-001",
    "NET-LOG-002", "NET-LOG-003", "NET-ACL-001", "NET-ACL-002",
    "NET-HARDEN-001", "NET-HARDEN-002", "NET-HARDEN-003",
}


def simulate_remediation(vendor: str, config_text: str, rule_ids: list[str]) -> dict:
    """Apply selected allowlisted transformations to a local text copy and re-audit."""
    normalized_vendor = vendor.strip().lower()
    if normalized_vendor not in AUDIT_FUNCTIONS:
        raise ValueError("Unsupported vendor. Choose cisco, arista, juniper, or fortinet.")
    if not isinstance(config_text, str) or not config_text.strip():
        raise ValueError("config_text must contain configuration text.")
    if not isinstance(rule_ids, list) or not rule_ids:
        raise ValueError("rule_ids must be a non-empty list of rule IDs.")

    audit = AUDIT_FUNCTIONS[normalized_vendor]
    before = audit(config_text)
    simulated_text = str(config_text)
    applied: list[dict] = []
    skipped: list[dict] = []
    before_by_id = {finding.get("rule_id"): finding for finding in before.get("findings", [])}

    for rule_id in dict.fromkeys(rule_ids):
        if rule_id not in _KNOWN_RULE_IDS:
            skipped.append({"rule_id": rule_id, "reason": "Unknown rule ID; no transformation is available."})
            continue
        if normalized_vendor not in _TRANSFORMATIONS:
            skipped.append({"rule_id": rule_id, "reason": "Remediation simulation is not enabled for this vendor in Phase 1."})
            continue
        finding = before_by_id.get(rule_id)
        if finding is None:
            skipped.append({"rule_id": rule_id, "reason": "Rule ID is not present in this vendor's audit results."})
            continue
        if finding.get("status") != "FAIL":
            state = finding.get("status", "UNKNOWN")
            skipped.append({"rule_id": rule_id, "reason": f"Current finding status is {state}; only FAIL findings can be simulated."})
            continue
        action = _TRANSFORMATIONS[normalized_vendor].get(rule_id)
        if action is None:
            skipped.append({"rule_id": rule_id, "reason": "No safe Phase 1 text transformation is allowlisted for this vendor and rule."})
            continue

        transform, description = action
        candidate_text = transform(simulated_text)
        candidate_report = audit(candidate_text)
        candidate = next((item for item in candidate_report.get("findings", []) if item.get("rule_id") == rule_id), None)
        if candidate is None or candidate.get("status") != "PASS":
            skipped.append({"rule_id": rule_id, "reason": "The existing parser did not confirm this simulated change as passing; no change was retained."})
            continue
        simulated_text = candidate_text
        applied.append({"rule_id": rule_id, "description": description})

    after = audit(simulated_text)
    config_diff = "".join(unified_diff(
        config_text.splitlines(keepends=True),
        simulated_text.splitlines(keepends=True),
        fromfile="original",
        tofile="simulated",
    ))
    return {
        "vendor": normalized_vendor,
        "before": before,
        "after": after,
        "applied": applied,
        "skipped": skipped,
        "config_diff": config_diff,
    }
