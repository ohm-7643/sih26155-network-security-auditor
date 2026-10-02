"""
Simple Arista EOS configuration parser.

Converts Arista EOS-style configuration into the same normalized security
facts used by the Cisco and Juniper parsers. EOS CLI is close to Cisco IOS
for most of the lines we check below, so several regexes mirror
cisco_parser.py - but this stays a fully independent, vendor-specific
parser (no shared code with cisco_parser.py), since EOS syntax and
defaults do diverge in places.

Where EOS behavior is genuinely uncertain from config text alone (HTTP/eAPI
management, generic logging-subsystem on/off, and admin login-event
logging conventions we can't confidently confirm for EOS), fields are left
as None so the compliance engine reports UNKNOWN instead of guessing.

No external dependencies.
"""

import re

_RISKY_SERVICE_PATTERNS = [
    "service finger",
    "ip finger",
    "service pad",
    "ip bootp server",
    "ip identd",
    "service tcp-small-servers",
    "service udp-small-servers",
]


def analyze_config_lines(config_text: str) -> dict:
    """Return conservative advisory coverage for parser-handled EOS families."""
    result = {"recognized_lines": [], "candidate_lines": [],
              "ignored_lines": [], "unclassified_lines": []}
    for number, raw_line in enumerate(config_text.splitlines(), 1):
        line = raw_line.strip()
        item = {"line_number": number, "config_line": line}
        if not line or line.startswith(("!", "#", "//")):
            result["ignored_lines"].append(item)
            continue
        lower = line.lower()
        recognized = (
            line.startswith("hostname ")
            or bool(re.search(r"\bip ssh version 2\b", line))
            or line == "management ssh"
            or line == "management telnet"
            or bool(re.search(r"\btransport(?: input)? ssh\b", line))
            or bool(re.search(r"\btransport(?: input)? telnet\b", line))
            or line.startswith("logging host ")
            or lower.startswith(("aaa authentication login", "aaa group server"))
            or bool(re.search(r"exec-timeout\s+\d+\s+\d+", lower))
            or lower.startswith(("login on-success log", "login on-failure log"))
            or lower.startswith(("access-list ", "ip access-list "))
            or bool(re.search(r"permit\s+ip\s+any\s+any\b|\bpermit\s+any\s+any\b", lower))
            or bool(re.search(r"access-class\s+\S+\s+in\b", lower))
            or lower.startswith("ntp server ")
            or bool(re.search(r"snmp-server community\s+\S+", lower))
            or ("snmp-server" in lower and re.search(r"\bv3\b", lower))
            or (not lower.startswith("no ") and any(
                lower == p or lower.startswith(p + " ") for p in _RISKY_SERVICE_PATTERNS
            ))
        )
        if recognized:
            result["recognized_lines"].append(item)
            continue
        candidate = (
            lower.startswith(("hostname", "ip ssh", "management ssh", "management telnet",
                              "transport", "logging host", "aaa authentication", "aaa group",
                              "exec-timeout", "login on-success", "login on-failure",
                              "access-list", "ip access-list", "access-class", "ntp ",
                              "snmp-server"))
            or any(lower.startswith(p) for p in _RISKY_SERVICE_PATTERNS)
        )
        result["candidate_lines" if candidate else "unclassified_lines"].append(item)
    return result


def parse_arista_config(config_text: str) -> dict:
    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False  # remote syslog destination configured

    # --- New fields (Priority 1 expansion) ---
    http_mgmt_enabled = None          # EOS eAPI/HTTP config not reliably detectable here -> UNKNOWN
    aaa_configured = False
    exec_timeout_seconds = None
    logging_subsystem_enabled = None  # EOS default-logging semantics not confidently known -> UNKNOWN
    admin_login_logging_enabled = False
    acl_configured = False
    acl_permissive = None
    mgmt_access_restricted = False
    ntp_configured = False
    snmp_status = "not_configured"
    unnecessary_services_detected = False

    snmp_weak_seen = False
    snmp_secure_seen = False
    snmp_any_seen = False

    lines = config_text.splitlines()

    for raw_line in lines:
        line = raw_line.strip()
        lower = line.lower()

        # -------------------------
        # Hostname
        # -------------------------
        if line.startswith("hostname "):
            hostname = line.split("hostname ", 1)[1].strip()

        # -------------------------
        # SSH version
        # -------------------------
        elif re.search(r"\bip ssh version 2\b", line):
            ssh_version = 2
            ssh_enabled = True

        # -------------------------
        # SSH management service
        # -------------------------
        elif line == "management ssh":
            ssh_enabled = True
            ssh_version = 2

        # -------------------------
        # SSH transport
        # -------------------------
        elif re.search(r"\btransport(?: input)? ssh\b", line):
            ssh_enabled = True
            ssh_version = 2

        # -------------------------
        # Telnet transport
        # -------------------------
        elif re.search(r"\btransport(?: input)? telnet\b", line):
            telnet_enabled = True

        # -------------------------
        # Telnet management service
        # -------------------------
        elif line == "management telnet":
            telnet_enabled = True

        # -------------------------
        # Logging (remote syslog destination)
        # -------------------------
        elif line.startswith("logging host "):
            logging_enabled = True

        # --- AAA ---
        if lower.startswith("aaa authentication login") or lower.startswith("aaa group server"):
            aaa_configured = True

        # --- Session (exec) timeout ---
        exec_match = re.search(r"exec-timeout\s+(\d+)\s+(\d+)", lower)
        if exec_match:
            minutes, seconds = int(exec_match.group(1)), int(exec_match.group(2))
            exec_timeout_seconds = minutes * 60 + seconds

        # --- Administrative (login event) logging ---
        if lower.startswith("login on-success log") or lower.startswith("login on-failure log"):
            admin_login_logging_enabled = True

        # --- ACLs ---
        if lower.startswith("access-list ") or lower.startswith("ip access-list "):
            acl_configured = True
        if re.search(r"permit\s+ip\s+any\s+any\b", lower) or re.search(r"\bpermit\s+any\s+any\b", lower):
            acl_permissive = True

        # --- Management access restriction on vty ---
        if re.search(r"access-class\s+\S+\s+in\b", lower):
            mgmt_access_restricted = True

        # --- NTP ---
        if lower.startswith("ntp server "):
            ntp_configured = True

        # --- SNMP ---
        community_match = re.search(r"snmp-server community\s+(\S+)", lower)
        if community_match:
            snmp_any_seen = True
            community = community_match.group(1)
            if community in ("public", "private"):
                snmp_weak_seen = True
        if "snmp-server" in lower and re.search(r"\bv3\b", lower):
            snmp_any_seen = True
            snmp_secure_seen = True

        # --- Unnecessary/legacy services ---
        if not lower.startswith("no "):
            for pattern in _RISKY_SERVICE_PATTERNS:
                if lower == pattern or lower.startswith(pattern + " "):
                    unnecessary_services_detected = True
                    break

    if acl_configured and acl_permissive is None:
        acl_permissive = False

    if snmp_weak_seen:
        snmp_status = "weak"
    elif snmp_secure_seen:
        snmp_status = "secure"
    elif snmp_any_seen:
        snmp_status = "weak"
    else:
        snmp_status = "not_configured"

    return {
        "vendor": "arista",
        "hostname": hostname,
        "ssh_version": ssh_version,
        "telnet_enabled": telnet_enabled,
        "ssh_enabled": ssh_enabled,
        "logging_enabled": logging_enabled,
        "http_mgmt_enabled": http_mgmt_enabled,
        "aaa_configured": aaa_configured,
        "exec_timeout_seconds": exec_timeout_seconds,
        "logging_subsystem_enabled": logging_subsystem_enabled,
        "admin_login_logging_enabled": admin_login_logging_enabled,
        "acl_configured": acl_configured,
        "acl_permissive": acl_permissive,
        "mgmt_access_restricted": mgmt_access_restricted,
        "ntp_configured": ntp_configured,
        "snmp_status": snmp_status,
        "unnecessary_services_detected": unnecessary_services_detected,
    }


if __name__ == "__main__":
    secure_config = """
hostname EDGE-SW-01

ip ssh version 2

logging host 10.0.0.20

line vty
 transport input ssh
"""

    insecure_config = """
hostname BAD-SW-01

line vty
 transport input telnet
"""

    import json

    print("SECURE:")
    print(json.dumps(parse_arista_config(secure_config), indent=2))

    print("\nINSECURE:")
    print(json.dumps(parse_arista_config(insecure_config), indent=2))
