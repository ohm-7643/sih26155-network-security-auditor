"""
Simple Juniper Junos configuration parser.

Extracts the same security-relevant facts as cisco_parser.py, but from
Junos-style "curly brace" configuration text instead of Cisco IOS line
syntax. The output dictionary uses the exact same normalized keys/shape
as parse_cisco_config(), so it can be fed straight into the existing
compliance engine (check_compliance()) without any changes there.

Several Priority-1 controls (ACL/firewall-filter permissiveness,
management-access restriction, generic admin login-event logging, and the
generic logging-subsystem on/off toggle) don't have a simple, reliably
detectable Junos equivalent with the block-parsing approach used here, so
those fields are left as None. The compliance engine reports those as
UNKNOWN for Juniper rather than guessing PASS or FAIL.

No external dependencies - standard library only.
"""

import re


def _extract_block(text: str, keyword: str) -> str:
    """
    Find the first "<keyword> {" in text and return everything between
    its matching opening and closing braces (not including the braces
    themselves). Returns an empty string if the keyword/block isn't found.
    """
    pattern = re.compile(r"\b" + re.escape(keyword) + r"\s*\{")
    match = pattern.search(text)
    if not match:
        return ""

    start = match.end()
    depth = 1
    pos = start

    while pos < len(text) and depth > 0:
        char = text[pos]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        pos += 1

    return text[start:pos - 1]


def parse_juniper_config(config_text: str) -> dict:
    """
    Parse a Juniper Junos config and return security-relevant facts,
    normalized to the same shape used by parse_cisco_config().
    """

    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False  # remote syslog destination configured

    # --- New fields (Priority 1 expansion) ---
    http_mgmt_enabled = False
    aaa_configured = False
    exec_timeout_seconds = None
    logging_subsystem_enabled = None   # no simple Junos on/off toggle -> UNKNOWN
    admin_login_logging_enabled = None  # not reliably detectable here -> UNKNOWN
    acl_configured = None               # firewall-filter parsing not implemented -> UNKNOWN
    acl_permissive = None               # -> UNKNOWN
    mgmt_access_restricted = None       # -> UNKNOWN
    ntp_configured = False
    snmp_status = "not_configured"
    unnecessary_services_detected = False

    # --- hostname ---
    hostname_match = re.search(r"host-name\s+([^\s;]+)\s*;", config_text)
    if hostname_match:
        hostname = hostname_match.group(1)

    # --- SSH / Telnet ---
    system_block = _extract_block(config_text, "system")
    services_block = _extract_block(system_block, "services") if system_block else ""

    if re.search(r"\bssh\s*;", services_block):
        ssh_enabled = True
        ssh_version = 2

    if re.search(r"\btelnet\s*;", services_block):
        telnet_enabled = True

    # --- Remote syslog ---
    syslog_block = _extract_block(system_block, "syslog") if system_block else ""
    if syslog_block.strip():
        logging_enabled = True

    # --- HTTP management (J-Web) ---
    web_mgmt_block = _extract_block(services_block, "web-management") if services_block else ""
    if re.search(r"\bhttp\s*;", web_mgmt_block):
        http_mgmt_enabled = True

    # --- AAA ---
    if re.search(r"\bauthentication-order\b", config_text) or \
            re.search(r"\btacplus-server\b", config_text) or \
            re.search(r"\bradius-server\b", config_text):
        aaa_configured = True

    # --- Session (idle) timeout ---
    login_block = _extract_block(system_block, "login") if system_block else ""
    idle_match = re.search(r"idle-timeout\s+(\d+)\s*;", login_block)
    if idle_match:
        exec_timeout_seconds = int(idle_match.group(1)) * 60

    # --- NTP ---
    ntp_block = _extract_block(system_block, "ntp") if system_block else ""
    if re.search(r"\bserver\b", ntp_block):
        ntp_configured = True

    # --- SNMP (top-level "snmp { }" stanza, not nested under "system") ---
    snmp_block = _extract_block(config_text, "snmp")
    if snmp_block.strip():
        if re.search(r"community\s+(public|private)\b", snmp_block):
            snmp_status = "weak"
        elif re.search(r"\busm\b|\bv3\b", snmp_block):
            snmp_status = "secure"
        else:
            snmp_status = "weak"  # community-based, non-default string
    else:
        snmp_status = "not_configured"

    # --- Unnecessary/legacy services under "system { services { } }" ---
    if re.search(r"\bftp\s*;", services_block) or \
            re.search(r"\bfinger\s*;", services_block) or \
            re.search(r"\brlogin\s*;", services_block):
        unnecessary_services_detected = True

    return {
        "vendor": "juniper",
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
system {
    host-name EDGE-RTR-01;
    services {
        ssh;
    }
    syslog {
        host {
            10.0.0.10 {
                any info;
            }
        }
    }
}
"""

    insecure_config = """
system {
    host-name EDGE-RTR-02;
    services {
        telnet;
    }
}
"""

    import json
    print("SECURE:", json.dumps(parse_juniper_config(secure_config), indent=2))
    print("INSECURE:", json.dumps(parse_juniper_config(insecure_config), indent=2))