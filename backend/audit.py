"""
Audit orchestration for Cisco, Juniper and Arista configs.
"""

import json
import os
from backend.parsers.cisco_parser import parse_cisco_config
from backend.parsers.juniper_parser import parse_juniper_config
from backend.parsers.arista_parser import parse_arista_config
from backend.parsers.fortinet_parser import parse_fortinet_config
from backend.compliance import check_compliance

# ---------------- Cisco ----------------
def audit_cisco_config(config_text: str) -> dict:
    parsed = parse_cisco_config(config_text)
    return check_compliance(parsed)


# ---------------- Juniper ----------------
def audit_juniper_config(config_text: str) -> dict:
    parsed = parse_juniper_config(config_text)
    return check_compliance(parsed)


# ---------------- Arista ----------------
def audit_arista_config(config_text: str) -> dict:
    parsed = parse_arista_config(config_text)
    return check_compliance(parsed)


# ---------------- Fortinet ----------------
def audit_fortinet_config(config_text: str) -> dict:
    parsed = parse_fortinet_config(config_text)
    return check_compliance(parsed)


# ---------------- Testing ----------------
if __name__ == "__main__":

    base = os.path.dirname(os.path.abspath(__file__))
    configs = os.path.join(base, "..", "configs")

    samples = [
        ("Cisco Secure", audit_cisco_config,
         os.path.join(configs, "cisco", "secure_router.cfg")),

        ("Cisco Insecure", audit_cisco_config,
         os.path.join(configs, "cisco", "insecure_router.cfg")),

        ("Juniper Secure", audit_juniper_config,
         os.path.join(configs, "juniper", "secure_router.conf")),

        ("Juniper Insecure", audit_juniper_config,
         os.path.join(configs, "juniper", "insecure_router.conf")),

        ("Arista Secure", audit_arista_config,
         os.path.join(configs, "arista", "secure_router.cfg")),

        ("Arista Insecure", audit_arista_config,
         os.path.join(configs, "arista", "insecure_router.cfg")),
    ]

    for title, fn, path in samples:
        if os.path.exists(path):
            with open(path) as f:
                print(f"\n===== {title} =====")
                print(json.dumps(fn(f.read()), indent=2))
