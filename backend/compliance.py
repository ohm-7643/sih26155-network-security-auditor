"""
Simple rule-based compliance engine.

Takes a parsed config dict (as produced by parsers like cisco_parser.py)
and checks it against a fixed set of security rules, returning a report
with per-rule findings and an overall compliance score.

NOTE on "framework": the four rules implemented here are a small baseline
mapping we've built for this SIH prototype, inspired by common CIS network
hardening guidance (disable Telnet, require SSHv2, enable logging, etc).
This is NOT a claim of full/certified CIS Benchmark compliance - it's just
our current, limited rule set for this project.
"""

FRAMEWORK_NAME = "CIS Network Security Baseline"


def check_compliance(parsed_config: dict) -> dict:
    """
    Check a parsed device config against baseline security rules.

    parsed_config is expected to look like the output of
    parse_cisco_config(), e.g.:
        {
            "vendor": "cisco",
            "hostname": "...",
            "ssh_version": 2,
            "telnet_enabled": False,
            "ssh_enabled": True,
            "logging_enabled": True,
        }

    Returns a dict with overall compliance status/score plus a list of
    per-rule findings.
    """

    findings = []

    # --- Rule 1: SSH version must be 2 ---
    ssh_version = parsed_config.get("ssh_version")
    if ssh_version == 2:
        findings.append({
            "rule_id": "NET-SSH-001",
            "rule": "SSH Version",
            "framework": FRAMEWORK_NAME,
            "status": "PASS",
            "severity": "HIGH",
            "message": "SSH version 2 is configured.",
            "evidence": "Detected 'ip ssh version 2' in the device configuration.",
            "recommendation": "Continue enforcing SSH version 2 for all remote access.",
            "cli_remediation": "No remediation required.",
        })
    else:
        findings.append({
            "rule_id": "NET-SSH-001",
            "rule": "SSH Version",
            "framework": FRAMEWORK_NAME,
            "status": "FAIL",
            "severity": "HIGH",
            "message": (
                f"SSH version {ssh_version} is insecure. "
                "SSH version 2 is required."
            ),
            "evidence": f"Detected ssh_version = {ssh_version} in the device configuration.",
            "recommendation": "Enable SSH version 2.",
            "cli_remediation": (
                "configure terminal\n"
                "ip ssh version 2"
            ),
        })

    # --- Rule 2: Telnet must be disabled ---
    telnet_enabled = parsed_config.get("telnet_enabled")
    if not telnet_enabled:
        findings.append({
            "rule_id": "NET-REMOTE-001",
            "rule": "Telnet Disabled",
            "framework": FRAMEWORK_NAME,
            "status": "PASS",
            "severity": "CRITICAL",
            "message": "Telnet access is disabled.",
            "evidence": "'telnet' was not found in the vty 'transport input' setting.",
            "recommendation": "Continue keeping Telnet disabled on all vty lines.",
            "cli_remediation": "No remediation required.",
        })
    else:
        findings.append({
            "rule_id": "NET-REMOTE-001",
            "rule": "Telnet Disabled",
            "framework": FRAMEWORK_NAME,
            "status": "FAIL",
            "severity": "CRITICAL",
            "message": "Telnet is enabled. Telnet is an unencrypted protocol and is insecure.",
            "evidence": "Detected 'telnet' in the vty 'transport input' setting.",
            "recommendation": "Disable Telnet by removing it from allowed transport inputs.",
            "cli_remediation": (
                "configure terminal\n"
                "line vty 0 4\n"
                "transport input ssh"
            ),
        })

    # --- Rule 3: SSH access must be enabled ---
    ssh_enabled = parsed_config.get("ssh_enabled")
    if ssh_enabled:
        findings.append({
            "rule_id": "NET-REMOTE-002",
            "rule": "SSH Access Enabled",
            "framework": FRAMEWORK_NAME,
            "status": "PASS",
            "severity": "HIGH",
            "message": "SSH access is enabled.",
            "evidence": "Detected 'ssh' in the vty 'transport input' setting.",
            "recommendation": "Continue allowing SSH as the remote management method.",
            "cli_remediation": "No remediation required.",
        })
    else:
        findings.append({
            "rule_id": "NET-REMOTE-002",
            "rule": "SSH Access Enabled",
            "framework": FRAMEWORK_NAME,
            "status": "FAIL",
            "severity": "HIGH",
            "message": "SSH access is not enabled for remote management.",
            "evidence": "'ssh' was not found in the vty 'transport input' setting.",
            "recommendation": "Allow SSH under the transport input setting on vty lines.",
            "cli_remediation": (
                "configure terminal\n"
                "line vty 0 4\n"
                "transport input ssh"
            ),
        })

    # --- Rule 4: Logging must be configured ---
    logging_enabled = parsed_config.get("logging_enabled")
    if logging_enabled:
        findings.append({
            "rule_id": "NET-LOG-001",
            "rule": "Logging Configured",
            "framework": FRAMEWORK_NAME,
            "status": "PASS",
            "severity": "MEDIUM",
            "message": "Logging is configured.",
            "evidence": "Detected a 'logging <server-ip>' entry in the device configuration.",
            "recommendation": "Continue sending logs to a centralized logging/syslog server.",
            "cli_remediation": "No remediation required.",
        })
    else:
        findings.append({
            "rule_id": "NET-LOG-001",
            "rule": "Logging Configured",
            "framework": FRAMEWORK_NAME,
            "status": "FAIL",
            "severity": "MEDIUM",
            "message": "No logging destination is configured.",
            "evidence": "No 'logging <server-ip>' entry was found in the device configuration.",
            "recommendation": "Configure a logging destination (e.g. 'logging <server-ip>').",
            "cli_remediation": (
                "configure terminal\n"
                "logging <SYSLOG_SERVER_IP>"
            ),
        })

    # Tally up pass/fail counts from the findings we just built.
    total_rules = len(findings)
    passed_rules = sum(1 for finding in findings if finding["status"] == "PASS")
    failed_rules = total_rules - passed_rules

    # Score as a percentage of rules passed, rounded to 2 decimal places.
    score = round((passed_rules / total_rules) * 100, 2)

    return {
        "hostname": parsed_config.get("hostname"),
        "vendor": parsed_config.get("vendor"),
        "compliant": failed_rules == 0,
        "score": score,
        "total_rules": total_rules,
        "passed_rules": passed_rules,
        "failed_rules": failed_rules,
        "findings": findings,
    }


if __name__ == "__main__":
    # Quick manual check using the SECURE/INSECURE examples from the parser.
    secure_parsed = {
        "vendor": "cisco",
        "hostname": "CORE-RTR-01",
        "ssh_version": 2,
        "telnet_enabled": False,
        "ssh_enabled": True,
        "logging_enabled": True,
    }

    insecure_parsed = {
        "vendor": "cisco",
        "hostname": "BAD-RTR-01",
        "ssh_version": 1,
        "telnet_enabled": True,
        "ssh_enabled": False,
        "logging_enabled": False,
    }

    import json
    print("SECURE:", json.dumps(check_compliance(secure_parsed), indent=2))
    print("INSECURE:", json.dumps(check_compliance(insecure_parsed), indent=2))