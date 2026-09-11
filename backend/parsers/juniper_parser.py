"""
Simple Juniper Junos configuration parser.

Extracts the same security-relevant facts as cisco_parser.py, but from
Junos-style "curly brace" configuration text instead of Cisco IOS line
syntax. The output dictionary uses the exact same normalized keys/shape
as parse_cisco_config(), so it can be fed straight into the existing
compliance engine (check_compliance()) without any changes there.

No external dependencies - standard library only.
"""

import re


def _extract_block(text: str, keyword: str) -> str:
    """
    Find the first "<keyword> {" in text and return everything between
    its matching opening and closing braces (not including the braces
    themselves).

    Junos config is nested ("system { services { ssh; } }"), so we can't
    just use a simple regex for nested content - we have to walk the
    braces ourselves to find the matching closing "}". Returns an empty
    string if the keyword/block isn't found.
    """
    # Find where "<keyword> {" starts (allowing whitespace before the brace).
    pattern = re.compile(r"\b" + re.escape(keyword) + r"\s*\{")
    match = pattern.search(text)
    if not match:
        return ""

    # Start walking right after the opening brace we just matched.
    start = match.end()
    depth = 1  # we're already inside one "{"
    pos = start

    while pos < len(text) and depth > 0:
        char = text[pos]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        pos += 1

    # pos is now just past the matching closing brace.
    # The block content is everything between start and (pos - 1).
    return text[start:pos - 1]


def parse_juniper_config(config_text: str) -> dict:
    """
    Parse a Juniper Junos config and return security-relevant facts,
    normalized to the same shape used by parse_cisco_config().
    """

    # Default/starting values in case a setting is missing from the config.
    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False

    # --- hostname ---
    # Junos syntax: "host-name EDGE-RTR-01;" (usually inside "system { }").
    hostname_match = re.search(r"host-name\s+([^\s;]+)\s*;", config_text)
    if hostname_match:
        hostname = hostname_match.group(1)

    # --- SSH / Telnet ---
    # Both live inside "system { services { ... } }". We first pull out the
    # "system" block, then the "services" block inside that, so a stray
    # "ssh;" or "telnet;" elsewhere in the config (unlikely, but possible)
    # doesn't get mistaken for the services setting.
    system_block = _extract_block(config_text, "system")
    services_block = _extract_block(system_block, "services") if system_block else ""

    if re.search(r"\bssh\s*;", services_block):
        ssh_enabled = True
        # This compliance model treats all configured Junos SSH as SSHv2,
        # since Junos doesn't expose a separate "ssh version" setting the
        # way Cisco IOS does.
        ssh_version = 2

    if re.search(r"\btelnet\s*;", services_block):
        telnet_enabled = True

    # --- Logging ---
    # Junos syntax: "system { syslog { ... } }". We just check that a
    # non-empty "syslog { }" block exists under "system" - we don't need
    # to parse its contents for this prototype.
    syslog_block = _extract_block(system_block, "syslog") if system_block else ""
    if syslog_block.strip():
        logging_enabled = True

    return {
        "vendor": "juniper",
        "hostname": hostname,
        "ssh_version": ssh_version,
        "telnet_enabled": telnet_enabled,
        "ssh_enabled": ssh_enabled,
        "logging_enabled": logging_enabled,
    }


if __name__ == "__main__":
    # Quick manual check against a secure and an insecure sample config.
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