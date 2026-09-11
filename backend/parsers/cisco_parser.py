"""
Simple Cisco IOS configuration parser.

Extracts a handful of security-relevant facts from a Cisco IOS running-config
(given as plain text) using basic line-by-line string/regex parsing.
No external dependencies — standard library only.
"""

import re


def parse_cisco_config(config_text: str) -> dict:
    """
    Parse a Cisco IOS config and return security-relevant facts.

    Returns a dict with exactly these keys:
        vendor, hostname, ssh_version, telnet_enabled,
        ssh_enabled, logging_enabled
    """

    # Default/starting values in case a setting is missing from the config.
    hostname = None
    ssh_version = None
    telnet_enabled = False
    ssh_enabled = False
    logging_enabled = False

    # Split the config into individual lines so we can inspect each one.
    # We strip whitespace so indentation (e.g. under "line vty 0 4") doesn't
    # get in the way of matching.
    lines = config_text.splitlines()

    for raw_line in lines:
        line = raw_line.strip()

        # --- hostname ---
        # A hostname line looks like: "hostname CORE-RTR-01"
        if line.startswith("hostname "):
            # Everything after "hostname " is the device name.
            hostname = line.split("hostname ", 1)[1].strip()

        # --- SSH version ---
        # A line like: "ip ssh version 2"
        elif line.startswith("ip ssh version"):
            # Pull out the trailing number with a regex.
            match = re.search(r"ip ssh version\s+(\d+)", line)
            if match:
                ssh_version = int(match.group(1))
            # Note: this only tells us SSH is *configured* on the device.
            # Whether it's actually *enabled* as an access method depends on
            # the "transport input" setting below, so we don't touch
            # ssh_enabled here.

        # --- Telnet / SSH access under "line vty" sections ---
        # A line like: "transport input ssh" or "transport input telnet"
        # or even "transport input ssh telnet" (both allowed).
        elif line.startswith("transport input"):
            allowed_protocols = line.replace("transport input", "").split()
            if "telnet" in allowed_protocols:
                telnet_enabled = True
            if "ssh" in allowed_protocols:
                ssh_enabled = True

        # --- Logging ---
        # A line like: "logging 10.0.0.10" (sends logs to a remote host).
        # We exclude "logging synchronous", which just affects console
        # output formatting and has nothing to do with actual log collection.
        elif line.startswith("logging ") and not line.startswith("logging synchronous"):
            logging_enabled = True

    return {
        "vendor": "cisco",
        "hostname": hostname,
        "ssh_version": ssh_version,
        "telnet_enabled": telnet_enabled,
        "ssh_enabled": ssh_enabled,
        "logging_enabled": logging_enabled,
    }


if __name__ == "__main__":
    # Quick manual check against the two sample configs from the spec.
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