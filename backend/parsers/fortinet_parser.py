"""
Simple FortiGate configuration parser.

Extracts security-relevant facts from a FortiOS configuration
using deterministic line-by-line parsing.

This is a prototype parser for the SIH project. It reports
UNKNOWN when the configuration does not provide enough evidence
rather than guessing.
"""

import re


def analyze_config_lines(config_text: str) -> dict:
    """Return conservative advisory coverage, preserving FortiOS section state."""
    result = {"recognized_lines": [], "candidate_lines": [],
              "ignored_lines": [], "unclassified_lines": []}
    section = None
    edit_context = False
    for number, raw_line in enumerate(config_text.splitlines(), 1):
        line = raw_line.strip()
        item = {"line_number": number, "config_line": line,
                "context": section or "global"}
        if not line or line.startswith(("#", "!", "//")):
            result["ignored_lines"].append(item)
            continue
        lower = line.lower()
        if lower in {"config system global", "config system snmp community",
                     "config firewall policy"}:
            section = lower.removeprefix("config ")
            edit_context = False
            item["context"] = section
            result["recognized_lines"].append(item)
            continue
        if lower == "end":
            result["recognized_lines"].append(item)
            section = None
            edit_context = False
            continue
        if lower == "next" and section == "firewall policy":
            result["recognized_lines"].append(item)
            edit_context = False
            continue
        if lower.startswith("edit "):
            edit_context = section == "firewall policy"
            result["recognized_lines" if section else "unclassified_lines"].append(item)
            continue

        recognized = (
            (section == "system global" and (
                bool(re.match(r'^set\s+hostname\s+"?[^\"]+', line, re.I))
                or lower.startswith(("set admin-sport", "set admin-https-redirect"))
                or bool(re.match(r"^set\s+admintimeout\s+\d+", lower))
            ))
            or ("allowaccess" in lower and (
                lower.startswith("set allowaccess") or lower.startswith("unset allowaccess")
            ))
            or "set status enable" in lower
            or "config log" in lower
            or ("set server" in lower and ("syslog" in lower or "log" in lower))
            or lower.startswith("config system ntp")
            or lower.startswith("set ntpsync enable")
            or section == "system snmp community"
            or (section == "firewall policy" and edit_context and (
                lower.startswith(("set action accept", "set service", "set dstaddr"))
            ))
        )
        if recognized:
            result["recognized_lines"].append(item)
            continue

        candidate = (
            (section == "system global" and lower.startswith((
                "set hostname", "set admin-sport", "set admin-https-redirect", "set admintimeout"
            )))
            or lower.startswith(("set allowaccess", "unset allowaccess"))
            or "set status" in lower
            or lower.startswith(("config log", "set server"))
            or lower.startswith(("config system ntp", "set ntpsync"))
            or (section == "system snmp community" and lower.startswith(("set ", "unset ")))
            or (section == "firewall policy" and edit_context and lower.startswith("set ")
                and any(key in lower for key in ("action", "service", "dstaddr")))
        )
        item["context"] = f"{section or 'global'}{':edit' if edit_context else ''}"
        result["candidate_lines" if candidate else "unclassified_lines"].append(item)
    return result


def parse_fortinet_config(config_text: str) -> dict:
    """
    Parse a FortiGate/FortiOS configuration and return
    security-relevant facts.
    """

    hostname = None

    ssh_enabled = None
    telnet_enabled = None
    http_mgmt_enabled = None
    https_mgmt_enabled = None

    logging_enabled = None
    ntp_configured = False

    admin_timeout_minutes = None

    snmp_configured = False
    snmp_v3_seen = False

    firewall_policy_configured = False
    permissive_policy_detected = False

    lines = config_text.splitlines()

    in_system_global = False
    in_snmp = False
    in_firewall_policy = False

    current_policy_has_accept = False
    current_policy_has_all_service = False
    current_policy_has_all_destination = False

    for raw_line in lines:

        line = raw_line.strip()
        lower = line.lower()

        # -------------------------------------------------
        # Section tracking
        # -------------------------------------------------

        if lower == "config system global":
            in_system_global = True
            in_snmp = False
            in_firewall_policy = False
            continue

        if lower == "config system snmp community":
            in_system_global = False
            in_snmp = True
            in_firewall_policy = False
            snmp_configured = True
            continue

        if lower == "config firewall policy":
            in_system_global = False
            in_snmp = False
            in_firewall_policy = True
            firewall_policy_configured = True
            continue

        if lower == "end":
            in_system_global = False
            in_snmp = False
            in_firewall_policy = False
            continue

        # -------------------------------------------------
        # Hostname
        # -------------------------------------------------

        if in_system_global:

            match = re.search(
                r'^set\s+hostname\s+"?([^"]+)"?',
                line,
                re.IGNORECASE,
            )

            if match:
                hostname = match.group(1).strip()

        # -------------------------------------------------
        # Administrator HTTPS management
        # -------------------------------------------------

        if in_system_global:

            if lower.startswith("set admin-sport"):
                https_mgmt_enabled = True

            if lower.startswith("set admin-https-redirect"):
                https_mgmt_enabled = True

        # -------------------------------------------------
        # SSH / Telnet / HTTP / HTTPS
        # -------------------------------------------------

        if "allowaccess" in lower:

            if re.search(r'\bssh\b', lower):
                ssh_enabled = True

            if re.search(r'\btelnet\b', lower):
                telnet_enabled = True

            if re.search(r'\bhttp\b', lower):
                http_mgmt_enabled = True

            if re.search(r'\bhttps\b', lower):
                https_mgmt_enabled = True

        # -------------------------------------------------
        # Explicitly removed access
        # -------------------------------------------------

        if lower.startswith("unset allowaccess"):

            if "ssh" in lower:
                ssh_enabled = False

            if "telnet" in lower:
                telnet_enabled = False

            if "http" in lower:
                http_mgmt_enabled = False

            if "https" in lower:
                https_mgmt_enabled = False

        # -------------------------------------------------
        # Logging
        # -------------------------------------------------

        if "set status enable" in lower:
            logging_enabled = True

        if "config log" in lower:
            logging_enabled = True

        if "set server" in lower and (
            "syslog" in lower or "log" in lower
        ):
            logging_enabled = True

        # -------------------------------------------------
        # NTP
        # -------------------------------------------------

        if "config system ntp" in lower:
            ntp_configured = True

        if lower.startswith("set ntpsync enable"):
            ntp_configured = True

        # -------------------------------------------------
        # Administrator session timeout
        # -------------------------------------------------

        if in_system_global:

            timeout_match = re.search(
                r'^set\s+admintimeout\s+(\d+)',
                lower,
            )

            if timeout_match:
                admin_timeout_minutes = int(
                    timeout_match.group(1)
                )

        # -------------------------------------------------
        # SNMP
        # -------------------------------------------------

        if in_snmp:

            snmp_configured = True

            if "v3" in lower:
                snmp_v3_seen = True

        # -------------------------------------------------
        # Firewall policies
        # -------------------------------------------------

        if in_firewall_policy:

            if lower.startswith("edit "):
                current_policy_has_accept = False
                current_policy_has_all_service = False
                current_policy_has_all_destination = False

            if lower.startswith("set action accept"):
                current_policy_has_accept = True

            if lower.startswith("set service"):

                if "all" in lower:
                    current_policy_has_all_service = True

            if lower.startswith("set dstaddr"):

                if "all" in lower:
                    current_policy_has_all_destination = True

            if (
                current_policy_has_accept
                and current_policy_has_all_service
                and current_policy_has_all_destination
            ):
                permissive_policy_detected = True

    # -----------------------------------------------------
    # Conservative defaults
    # -----------------------------------------------------

    if ssh_enabled is None:
        ssh_enabled = False

    if telnet_enabled is None:
        telnet_enabled = False

    # -----------------------------------------------------
    # Return normalized security facts
    # -----------------------------------------------------

    return {
        "vendor": "fortinet",
        "hostname": hostname,

        "ssh_version": None,
        "ssh_enabled": ssh_enabled,
        "telnet_enabled": telnet_enabled,

        "http_mgmt_enabled": http_mgmt_enabled,
        "https_mgmt_enabled": https_mgmt_enabled,

        "aaa_configured": None,

        "exec_timeout_seconds": (
            admin_timeout_minutes * 60
            if admin_timeout_minutes is not None
            else None
        ),

        "logging_enabled": logging_enabled,
        "logging_subsystem_enabled": logging_enabled,
        "admin_login_logging_enabled": None,

        "acl_configured": firewall_policy_configured,

        "acl_permissive": (
            permissive_policy_detected
            if firewall_policy_configured
            else None
        ),

        "mgmt_access_restricted": None,

        "ntp_configured": ntp_configured,

        "snmp_status": (
            "secure"
            if snmp_v3_seen
            else "weak"
            if snmp_configured
            else "not_configured"
        ),

        "unnecessary_services_detected": False,
    }
