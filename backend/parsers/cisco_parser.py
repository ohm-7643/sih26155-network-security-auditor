"""
Simple Cisco IOS configuration parser.

Extracts security-relevant facts from a Cisco IOS running-config (given as
plain text) using basic line-by-line string/regex parsing. No external
dependencies - standard library only.

Fields are only set to True/False when the config gives us a reasonably
confident, deterministic signal (an explicit line either enabling or
implying absence of a feature). Where Cisco IOS behavior genuinely depends
on device defaults we can't see from the config alone, the field is left
as None so the compliance engine can report UNKNOWN instead of guessing.
"""

import re

# Legacy/unnecessary services we can confidently flag if explicitly enabled.
# "ip http server" is intentionally excluded here - it has its own dedicated
# HTTP-management rule in compliance.py.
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
    """Return conservative advisory coverage for Cisco IOS-style lines.

    Only parser-handled directives and unmatched variants in those same
    explicitly covered command families are classified. Other commands are
    left unclassified because this parser is not a complete IOS grammar.
    """
    result = {"recognized_lines": [], "candidate_lines": [],
              "ignored_lines": [], "unclassified_lines": []}
    vty_context = False
    for number, raw_line in enumerate(config_text.splitlines(), 1):
        line = raw_line.strip()
        item = {"line_number": number, "config_line": line}
        if not line or line.startswith(("!", "#", "//")):
            result["ignored_lines"].append(item)
            continue

        lower = line.lower()
        if line.startswith("line vty"):
            vty_context = True
            result["recognized_lines"].append(item)
            continue
        if re.match(r"^(?:line|interface|router|ip access-list|access-list)\b", lower):
            vty_context = lower.startswith("line vty")

        recognized = (
            line.startswith("hostname ")
            or (line.startswith("ip ssh version") and re.search(r"ip ssh version\s+\d+", line))
            or line.startswith("transport input")
            or (line.startswith("logging ") and not line.startswith("logging synchronous"))
            or lower == "no logging on"
            or lower.startswith(("no ip http server", "ip http server", "aaa new-model"))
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

        # Candidate only inside command families actually examined by this parser.
        candidate = (
            lower.startswith(("hostname", "ip ssh", "logging",
                              "no logging", "ip http", "no ip http", "aaa ",
                              "exec-timeout", "login on-success", "login on-failure",
                              "access-list", "ip access-list", "access-class", "ntp ",
                              "snmp-server"))
            or any(lower.startswith(p) for p in _RISKY_SERVICE_PATTERNS)
            or (vty_context and lower.startswith("transport input"))
        )
        result["candidate_lines" if candidate else "unclassified_lines"].append(item)
    return result


def parse_cisco_config(config_text: str) -> dict:
    """
    Parse a Cisco IOS config and return security-relevant facts.
    """

    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False  # remote syslog destination configured

    # --- New fields (Priority 1 expansion) ---
    http_mgmt_enabled = None   # True/False/None (UNKNOWN if neither directive present)
    aaa_configured = False
    exec_timeout_seconds = None  # None = not found; int = configured value
    logging_subsystem_enabled = True  # Cisco logging is on by default
    admin_login_logging_enabled = False
    acl_configured = False
    acl_permissive = None      # None until we know an ACL exists to evaluate
    mgmt_access_restricted = False
    ntp_configured = False
    snmp_status = "not_configured"  # "not_configured" | "weak" | "secure"
    unnecessary_services_detected = False

    snmp_weak_seen = False
    snmp_secure_seen = False
    snmp_any_seen = False

    lines = config_text.splitlines()

    for raw_line in lines:
        line = raw_line.strip()
        lower = line.lower()

        # --- hostname ---
        if line.startswith("hostname "):
            hostname = line.split("hostname ", 1)[1].strip()

        # --- SSH version ---
        elif line.startswith("ip ssh version"):
            match = re.search(r"ip ssh version\s+(\d+)", line)
            if match:
                ssh_version = int(match.group(1))

        # --- Telnet / SSH access under "line vty" sections ---
        elif line.startswith("transport input"):
            allowed_protocols = line.replace("transport input", "").split()
            if "telnet" in allowed_protocols:
                telnet_enabled = True
            if "ssh" in allowed_protocols:
                ssh_enabled = True

        # --- Remote syslog destination ---
        elif line.startswith("logging ") and not line.startswith("logging synchronous"):
            logging_enabled = True

        # --- Logging subsystem on/off ---
        if lower == "no logging on":
            logging_subsystem_enabled = False

        # --- HTTP management ---
        if lower.startswith("no ip http server"):
            http_mgmt_enabled = False
        elif lower.startswith("ip http server"):
            http_mgmt_enabled = True

        # --- AAA ---
        if lower.startswith("aaa new-model"):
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
        # Community-based SNMP with a non-default string but no v3 seen.
        snmp_status = "weak"
    else:
        snmp_status = "not_configured"

    return {
        "vendor": "cisco",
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
hostname CORE-RTR-01
ip ssh version 2
line vty 0 4
 transport input ssh
logging 10.0.0.10
"""

    insecure_config = """
hostname BAD-RTR-01
ip ssh version 1
line vty 0 4
 transport input telnet
"""

    print("SECURE:", parse_cisco_config(secure_config))
    print("INSECURE:", parse_cisco_config(insecure_config))
