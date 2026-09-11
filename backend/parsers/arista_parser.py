"""
Simple Arista EOS configuration parser.

Converts Arista EOS-style configuration into the same normalized
security facts used by the Cisco and Juniper parsers.

No external dependencies.
"""

import re


def parse_arista_config(config_text: str) -> dict:
    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False

    lines = config_text.splitlines()

    for raw_line in lines:
        line = raw_line.strip()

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
        # Handles:
        # transport ssh
        # transport input ssh
        # -------------------------
        elif re.search(r"\btransport(?: input)? ssh\b", line):
            ssh_enabled = True
            ssh_version = 2

        # -------------------------
        # Telnet transport
        # Handles:
        # transport telnet
        # transport input telnet
        # -------------------------
        elif re.search(r"\btransport(?: input)? telnet\b", line):
            telnet_enabled = True

        # -------------------------
        # Telnet management service
        # -------------------------
        elif line == "management telnet":
            telnet_enabled = True

        # -------------------------
        # Logging
        # -------------------------
        elif line.startswith("logging host "):
            logging_enabled = True

    return {
        "vendor": "arista",
        "hostname": hostname,
        "ssh_version": ssh_version,
        "telnet_enabled": telnet_enabled,
        "ssh_enabled": ssh_enabled,
        "logging_enabled": logging_enabled,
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