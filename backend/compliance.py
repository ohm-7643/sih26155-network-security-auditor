"""
Simple rule-based compliance engine.

Takes a parsed config dict (as produced by parsers like cisco_parser.py,
juniper_parser.py, arista_parser.py) and checks it against a fixed set of
security rules, returning a report with per-rule findings and an overall
compliance score.

NOTE on "framework": the rules implemented here are a small baseline
mapping we've built for this SIH prototype, inspired by common CIS network
hardening guidance (disable Telnet, require SSHv2, enable logging, restrict
management access, etc). This is NOT a claim of full/certified CIS
Benchmark compliance - it's just our current, limited rule set for this
project.

Every rule can resolve to one of three statuses:
    PASS    - the parser found a clear, secure signal.
    FAIL    - the parser found a clear, insecure signal.
    UNKNOWN - the parser could not reliably determine this setting for the
              given vendor/config (we do NOT assume "secure" or "insecure"
              in this case - see parser docstrings for why).

Remediation (cli_remediation) is vendor-aware: Cisco findings get Cisco IOS
commands, Juniper findings get Junos configuration syntax, and Arista
findings get Arista EOS commands. A control that is UNKNOWN for a given
vendor gets a note that automated remediation isn't available rather than
another vendor's CLI syntax.
"""

FRAMEWORK_NAME = "CIS Network Security Baseline"

_NO_REMEDIATION = "No remediation required."
_MANUAL_REVIEW = (
    "This control could not be automatically determined for this vendor's "
    "configuration syntax. Manually review the device configuration and "
    "re-run the audit once support is added."
)


def _vendor_text(vendor: str, cisco: str, juniper: str, arista: str) -> str:
    """Pick vendor-specific text, falling back to a manual-review note."""
    mapping = {"cisco": cisco, "juniper": juniper, "arista": arista}
    text = mapping.get(vendor)
    return text if text else _MANUAL_REVIEW


def _finding(rule_id, rule, severity, status, message, evidence, expected,
             recommendation, cli_remediation):
    return {
        "rule_id": rule_id,
        "rule": rule,
        "framework": FRAMEWORK_NAME,
        "status": status,
        "severity": severity,
        "message": message,
        "evidence": evidence,
        "expected": expected,
        "recommendation": recommendation,
        "cli_remediation": cli_remediation,
    }


def check_compliance(parsed_config: dict) -> dict:
    """
    Check a parsed device config against baseline security rules.

    Returns a dict with overall compliance status/score plus a list of
    per-rule findings.
    """

    vendor = parsed_config.get("vendor")
    findings = []

    # =====================================================
    # ACCESS
    # =====================================================

    # --- Rule 1: SSH version must be 2 ---
    ssh_version = parsed_config.get("ssh_version")
    if ssh_version == 2:
        findings.append(_finding(
            "NET-SSH-001", "SSH Version 2", "HIGH", "PASS",
            "SSH version 2 is configured.",
            "Detected SSH version 2 in the device configuration.",
            "SSH version 2 enabled; SSHv1 not in use.",
            "Continue enforcing SSH version 2 for all remote access.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-SSH-001", "SSH Version 2", "HIGH", "FAIL",
            f"SSH version {ssh_version} is insecure or not confirmed. SSH version 2 is required.",
            f"Detected ssh_version = {ssh_version} in the device configuration.",
            "SSH version 2 enabled; SSHv1 not in use.",
            "Enable SSH version 2.",
            _vendor_text(
                vendor,
                "configure terminal\nip ssh version 2",
                "set system services ssh\ndelete system services ssh protocol-version v1",
                "configure terminal\nip ssh version 2\nmanagement ssh",
            ),
        ))

    # --- Rule 2: Telnet must be disabled ---
    telnet_enabled = parsed_config.get("telnet_enabled")
    if not telnet_enabled:
        findings.append(_finding(
            "NET-REMOTE-001", "Telnet Disabled", "CRITICAL", "PASS",
            "Telnet access is disabled.",
            "'telnet' was not found in the remote-access transport setting.",
            "Telnet not present as an allowed remote-access transport.",
            "Continue keeping Telnet disabled on all management lines.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-REMOTE-001", "Telnet Disabled", "CRITICAL", "FAIL",
            "Telnet is enabled. Telnet is an unencrypted protocol and is insecure.",
            "Detected 'telnet' in the remote-access transport setting.",
            "Telnet not present as an allowed remote-access transport.",
            "Disable Telnet by removing it from allowed transport inputs.",
            _vendor_text(
                vendor,
                "configure terminal\nline vty 0 4\ntransport input ssh",
                "delete system services telnet",
                "configure terminal\nline vty\ntransport input ssh",
            ),
        ))

    # --- Rule 3: SSH access must be enabled ---
    ssh_enabled = parsed_config.get("ssh_enabled")
    if ssh_enabled:
        findings.append(_finding(
            "NET-REMOTE-002", "SSH Access Enabled", "HIGH", "PASS",
            "SSH access is enabled.",
            "Detected 'ssh' as an allowed remote-access transport.",
            "SSH present as an allowed remote-access transport.",
            "Continue allowing SSH as the remote management method.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-REMOTE-002", "SSH Access Enabled", "HIGH", "FAIL",
            "SSH access is not enabled for remote management.",
            "'ssh' was not found as an allowed remote-access transport.",
            "SSH present as an allowed remote-access transport.",
            "Allow SSH under the remote-access transport setting.",
            _vendor_text(
                vendor,
                "configure terminal\nline vty 0 4\ntransport input ssh",
                "set system services ssh",
                "configure terminal\nline vty\ntransport input ssh",
            ),
        ))

    # --- Rule 4: HTTP management should be disabled ---
    http_mgmt_enabled = parsed_config.get("http_mgmt_enabled")
    if http_mgmt_enabled is None:
        findings.append(_finding(
            "NET-ACCESS-001", "HTTP Management Disabled", "MEDIUM", "UNKNOWN",
            "Could not determine whether unencrypted HTTP management is enabled.",
            "No explicit HTTP-management directive (enable or disable) was found in the configuration.",
            "HTTP (unencrypted) management interface disabled.",
            "Explicitly disable the unencrypted HTTP management interface if not required.",
            _vendor_text(
                vendor,
                "configure terminal\nno ip http server",
                "delete system services web-management http",
                None,
            ),
        ))
    elif http_mgmt_enabled:
        findings.append(_finding(
            "NET-ACCESS-001", "HTTP Management Disabled", "MEDIUM", "FAIL",
            "Unencrypted HTTP management access is enabled.",
            "Detected an explicit directive enabling unencrypted HTTP management.",
            "HTTP (unencrypted) management interface disabled.",
            "Disable unencrypted HTTP management; use HTTPS or SSH instead.",
            _vendor_text(
                vendor,
                "configure terminal\nno ip http server",
                "delete system services web-management http",
                None,
            ),
        ))
    else:
        findings.append(_finding(
            "NET-ACCESS-001", "HTTP Management Disabled", "MEDIUM", "PASS",
            "Unencrypted HTTP management access is disabled.",
            "Detected an explicit directive disabling unencrypted HTTP management.",
            "HTTP (unencrypted) management interface disabled.",
            "Continue keeping unencrypted HTTP management disabled.",
            _NO_REMEDIATION,
        ))

    # --- Rule 5: AAA / authentication configured ---
    aaa_configured = parsed_config.get("aaa_configured")
    if aaa_configured:
        findings.append(_finding(
            "NET-ACCESS-002", "AAA/Authentication Configured", "HIGH", "PASS",
            "Centralized AAA/authentication is configured.",
            "Detected an AAA/authentication configuration directive.",
            "AAA or equivalent centralized authentication configured.",
            "Continue using centralized AAA/authentication for administrative access.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-ACCESS-002", "AAA/Authentication Configured", "HIGH", "FAIL",
            "No centralized AAA/authentication configuration was detected.",
            "No AAA/authentication directive was found in the configuration.",
            "AAA or equivalent centralized authentication configured.",
            "Configure centralized authentication (AAA/TACACS+/RADIUS) for administrative access.",
            _vendor_text(
                vendor,
                "configure terminal\naaa new-model\naaa authentication login default group tacacs+ local",
                "set system authentication-order [tacplus password]\nset system tacplus-server <TACACS_SERVER_IP>",
                "configure terminal\naaa authentication login default group tacacs+ local",
            ),
        ))

    # --- Rule 6: Session (exec) timeout configured ---
    exec_timeout_seconds = parsed_config.get("exec_timeout_seconds")
    if exec_timeout_seconds is None:
        findings.append(_finding(
            "NET-ACCESS-003", "Session Timeout Configured", "MEDIUM", "UNKNOWN",
            "Could not determine whether an administrative session (idle) timeout is configured.",
            "No explicit session/idle-timeout directive was found in the configuration.",
            "A non-zero administrative session timeout is explicitly configured.",
            "Explicitly configure an idle session timeout for administrative sessions.",
            _vendor_text(
                vendor,
                "configure terminal\nline vty 0 4\nexec-timeout 10 0",
                "set system login idle-timeout 10",
                "configure terminal\nline vty\nexec-timeout 10 0",
            ),
        ))
    elif exec_timeout_seconds == 0:
        findings.append(_finding(
            "NET-ACCESS-003", "Session Timeout Configured", "MEDIUM", "FAIL",
            "Administrative sessions are configured to never time out.",
            "Detected a session/idle timeout explicitly set to 0 (no timeout).",
            "A non-zero administrative session timeout is explicitly configured.",
            "Set a reasonable non-zero idle session timeout.",
            _vendor_text(
                vendor,
                "configure terminal\nline vty 0 4\nexec-timeout 10 0",
                "set system login idle-timeout 10",
                "configure terminal\nline vty\nexec-timeout 10 0",
            ),
        ))
    else:
        findings.append(_finding(
            "NET-ACCESS-003", "Session Timeout Configured", "MEDIUM", "PASS",
            "An administrative session timeout is configured.",
            f"Detected a session timeout of {exec_timeout_seconds} seconds.",
            "A non-zero administrative session timeout is explicitly configured.",
            "Continue enforcing a reasonable idle session timeout.",
            _NO_REMEDIATION,
        ))

    # =====================================================
    # LOGGING
    # =====================================================

    # --- Rule 7: Logging subsystem enabled ---
    logging_subsystem_enabled = parsed_config.get("logging_subsystem_enabled")
    if logging_subsystem_enabled is None:
        findings.append(_finding(
            "NET-LOG-001", "Logging Enabled", "MEDIUM", "UNKNOWN",
            "Could not reliably determine whether the general logging subsystem is enabled.",
            "This vendor's configuration syntax does not expose a simple, reliably detectable logging on/off toggle.",
            "The device's logging subsystem is active.",
            "Manually confirm the logging subsystem is enabled on this device.",
            _vendor_text(vendor, None, None, None),
        ))
    elif logging_subsystem_enabled:
        findings.append(_finding(
            "NET-LOG-001", "Logging Enabled", "MEDIUM", "PASS",
            "The logging subsystem is enabled.",
            "No directive disabling the logging subsystem was found.",
            "The device's logging subsystem is active.",
            "Continue keeping the logging subsystem enabled.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-LOG-001", "Logging Enabled", "MEDIUM", "FAIL",
            "The logging subsystem has been explicitly disabled.",
            "Detected a directive disabling the logging subsystem.",
            "The device's logging subsystem is active.",
            "Re-enable the logging subsystem.",
            _vendor_text(vendor, "configure terminal\nlogging on", None, None),
        ))

    # --- Rule 8: Remote syslog configured ---
    logging_enabled = parsed_config.get("logging_enabled")
    if logging_enabled:
        findings.append(_finding(
            "NET-LOG-002", "Remote Syslog Configured", "MEDIUM", "PASS",
            "A remote syslog destination is configured.",
            "Detected a remote logging/syslog destination in the device configuration.",
            "At least one remote syslog server is configured.",
            "Continue sending logs to a centralized logging/syslog server.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-LOG-002", "Remote Syslog Configured", "MEDIUM", "FAIL",
            "No remote syslog destination is configured.",
            "No remote logging/syslog destination was found in the device configuration.",
            "At least one remote syslog server is configured.",
            "Configure a remote syslog destination.",
            _vendor_text(
                vendor,
                "configure terminal\nlogging <SYSLOG_SERVER_IP>",
                "set system syslog host <SYSLOG_SERVER_IP> any info",
                "configure terminal\nlogging host <SYSLOG_SERVER_IP>",
            ),
        ))

    # --- Rule 9: Administrative (login event) logging ---
    admin_login_logging_enabled = parsed_config.get("admin_login_logging_enabled")
    if admin_login_logging_enabled is None:
        findings.append(_finding(
            "NET-LOG-003", "Administrative Login Logging", "LOW", "UNKNOWN",
            "Could not reliably determine whether administrative login attempts are logged.",
            "This vendor's configuration syntax for login-event logging is not yet reliably detected.",
            "Successful and failed administrative logins are logged.",
            "Manually confirm login-event logging is configured on this device.",
            _vendor_text(vendor, None, None, None),
        ))
    elif admin_login_logging_enabled:
        findings.append(_finding(
            "NET-LOG-003", "Administrative Login Logging", "LOW", "PASS",
            "Administrative login attempts are logged.",
            "Detected a directive logging successful and/or failed login attempts.",
            "Successful and failed administrative logins are logged.",
            "Continue logging administrative login attempts.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-LOG-003", "Administrative Login Logging", "LOW", "FAIL",
            "Administrative login attempts are not explicitly logged.",
            "No directive logging successful/failed login attempts was found.",
            "Successful and failed administrative logins are logged.",
            "Configure logging of successful and failed administrative logins.",
            _vendor_text(
                vendor,
                "configure terminal\nlogin on-success log\nlogin on-failure log",
                None,
                "configure terminal\nlogin on-success log\nlogin on-failure log",
            ),
        ))

    # =====================================================
    # NETWORK SECURITY
    # =====================================================

    # --- Rule 10: ACL configured ---
    acl_configured = parsed_config.get("acl_configured")
    if acl_configured is None:
        findings.append(_finding(
            "NET-ACL-001", "ACL Configured", "MEDIUM", "UNKNOWN",
            "Could not reliably determine whether an access control list is configured.",
            "This vendor's ACL/firewall-filter syntax is not yet parsed by this tool.",
            "At least one access control list restricts traffic to/from the device.",
            "Manually review the device for configured access control lists / firewall filters.",
            _vendor_text(vendor, None, None, None),
        ))
    elif acl_configured:
        findings.append(_finding(
            "NET-ACL-001", "ACL Configured", "MEDIUM", "PASS",
            "At least one access control list is configured.",
            "Detected an access-list definition in the device configuration.",
            "At least one access control list restricts traffic to/from the device.",
            "Continue maintaining access control lists appropriate to your network.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-ACL-001", "ACL Configured", "MEDIUM", "FAIL",
            "No access control list was found in the device configuration.",
            "No access-list definition was found in the device configuration.",
            "At least one access control list restricts traffic to/from the device.",
            "Configure access control lists appropriate to your network segmentation.",
            _vendor_text(
                vendor,
                "configure terminal\nip access-list extended MGMT-ACL\npermit tcp <TRUSTED_SUBNET> any eq 22",
                None,
                "configure terminal\nip access-list MGMT-ACL\npermit tcp <TRUSTED_SUBNET> any eq 22",
            ),
        ))

    # --- Rule 11: Overly permissive ACL ---
    acl_permissive = parsed_config.get("acl_permissive")
    if acl_configured is None or acl_permissive is None:
        findings.append(_finding(
            "NET-ACL-002", "Overly Permissive ACL", "HIGH", "UNKNOWN",
            "Could not evaluate ACL rules for overly permissive entries.",
            "No ACL was confirmed as configured (or ACL contents are not parsed) for this vendor, so permissiveness cannot be assessed.",
            "No ACL entries permit all traffic from any source ('permit ip any any').",
            "Manually review any configured ACLs for overly permissive 'permit any any' style rules.",
            _vendor_text(vendor, None, None, None),
        ))
    elif acl_permissive:
        findings.append(_finding(
            "NET-ACL-002", "Overly Permissive ACL", "HIGH", "FAIL",
            "An overly permissive ACL entry (permit any/any) was detected.",
            "Detected a 'permit ip any any' (or equivalent) rule in a configured ACL.",
            "No ACL entries permit all traffic from any source ('permit ip any any').",
            "Replace broad 'permit any any' rules with specific, least-privilege entries.",
            _vendor_text(
                vendor,
                "configure terminal\nip access-list extended MGMT-ACL\nno permit ip any any\npermit tcp <TRUSTED_SUBNET> any eq 22",
                None,
                "configure terminal\nip access-list MGMT-ACL\nno permit ip any any\npermit tcp <TRUSTED_SUBNET> any eq 22",
            ),
        ))
    else:
        findings.append(_finding(
            "NET-ACL-002", "Overly Permissive ACL", "HIGH", "PASS",
            "No overly permissive ACL entries were detected.",
            "No 'permit ip any any' (or equivalent) rule was found in the configured ACL(s).",
            "No ACL entries permit all traffic from any source ('permit ip any any').",
            "Continue avoiding broad 'permit any any' style ACL entries.",
            _NO_REMEDIATION,
        ))

    # --- Rule 12: Management access restriction ---
    mgmt_access_restricted = parsed_config.get("mgmt_access_restricted")
    if mgmt_access_restricted is None:
        findings.append(_finding(
            "NET-ACCESS-004", "Management Access Restriction", "HIGH", "UNKNOWN",
            "Could not reliably determine whether management access is restricted to trusted sources.",
            "This vendor's syntax for restricting management-plane access is not yet reliably detected.",
            "Remote management access is restricted to a trusted source ACL/list.",
            "Manually confirm management access is restricted to trusted administrative sources.",
            _vendor_text(vendor, None, None, None),
        ))
    elif mgmt_access_restricted:
        findings.append(_finding(
            "NET-ACCESS-004", "Management Access Restriction", "HIGH", "PASS",
            "Remote management access is restricted to a trusted source.",
            "Detected an access-class (or equivalent) restriction applied to remote management lines.",
            "Remote management access is restricted to a trusted source ACL/list.",
            "Continue restricting remote management access to trusted sources.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-ACCESS-004", "Management Access Restriction", "HIGH", "FAIL",
            "Remote management access is not restricted to a trusted source.",
            "No access-class (or equivalent) restriction was found on remote management lines.",
            "Remote management access is restricted to a trusted source ACL/list.",
            "Restrict remote management access using a trusted-source ACL.",
            _vendor_text(
                vendor,
                "configure terminal\nline vty 0 4\naccess-class MGMT-ACL in",
                None,
                "configure terminal\nline vty\naccess-class MGMT-ACL in",
            ),
        ))

    # =====================================================
    # HARDENING
    # =====================================================

    # --- Rule 13: NTP configured ---
    ntp_configured = parsed_config.get("ntp_configured")
    if ntp_configured:
        findings.append(_finding(
            "NET-HARDEN-001", "NTP Configured", "LOW", "PASS",
            "An NTP time source is configured.",
            "Detected an NTP server directive in the device configuration.",
            "At least one NTP server is configured for accurate time sync.",
            "Continue synchronizing device time with a trusted NTP source.",
            _NO_REMEDIATION,
        ))
    else:
        findings.append(_finding(
            "NET-HARDEN-001", "NTP Configured", "LOW", "FAIL",
            "No NTP time source is configured.",
            "No NTP server directive was found in the device configuration.",
            "At least one NTP server is configured for accurate time sync.",
            "Configure at least one trusted NTP server.",
            _vendor_text(
                vendor,
                "configure terminal\nntp server <NTP_SERVER_IP>",
                "set system ntp server <NTP_SERVER_IP>",
                "configure terminal\nntp server <NTP_SERVER_IP>",
            ),
        ))

    # --- Rule 14: SNMP security ---
    snmp_status = parsed_config.get("snmp_status")
    if snmp_status == "secure":
        findings.append(_finding(
            "NET-HARDEN-002", "SNMP Security", "HIGH", "PASS",
            "SNMP is configured with SNMPv3 (no default community strings detected).",
            "Detected SNMPv3/USM configuration and no default 'public'/'private' community string.",
            "SNMP, if configured, uses SNMPv3 rather than default community strings.",
            "Continue using SNMPv3 with strong authentication/privacy.",
            _NO_REMEDIATION,
        ))
    elif snmp_status == "weak":
        findings.append(_finding(
            "NET-HARDEN-002", "SNMP Security", "HIGH", "FAIL",
            "SNMP is configured with a weak/default community string or without SNMPv3.",
            "Detected community-based SNMP access (including possibly the default 'public'/'private' strings) without SNMPv3.",
            "SNMP, if configured, uses SNMPv3 rather than default community strings.",
            "Migrate to SNMPv3 and remove default/weak community strings.",
            _vendor_text(
                vendor,
                "configure terminal\nno snmp-server community public\nno snmp-server community private\nsnmp-server group ADMINS v3 priv",
                "delete snmp community public\nset snmp v3 usm local-engine user <SNMP_USER> authentication-sha authentication-password <PASS> privacy-aes128 privacy-password <PASS>",
                "configure terminal\nno snmp-server community public\nno snmp-server community private\nsnmp-server group ADMINS v3 priv",
            ),
        ))
    else:
        findings.append(_finding(
            "NET-HARDEN-002", "SNMP Security", "HIGH", "PASS",
            "SNMP does not appear to be configured on this device.",
            "No SNMP community/user configuration was found in the device configuration.",
            "SNMP, if configured, uses SNMPv3 rather than default community strings.",
            "If SNMP is not required, leave it disabled. If needed later, configure SNMPv3 only.",
            _NO_REMEDIATION,
        ))

    # --- Rule 15: Unnecessary/unused services ---
    unnecessary_services_detected = parsed_config.get("unnecessary_services_detected")
    if unnecessary_services_detected:
        findings.append(_finding(
            "NET-HARDEN-003", "Unnecessary/Unused Services Disabled", "MEDIUM", "FAIL",
            "One or more legacy/unnecessary services appear to be enabled.",
            "Detected a directive enabling a legacy/unnecessary service (e.g. finger, pad, bootp, identd, or small-servers).",
            "Legacy/unnecessary services (finger, pad, bootp, identd, small-servers) are disabled.",
            "Disable unused legacy services to reduce attack surface.",
            _vendor_text(
                vendor,
                "configure terminal\nno service finger\nno service pad\nno ip bootp server\nno ip identd",
                "delete system services finger\ndelete system services rlogin\ndelete system services ftp",
                "configure terminal\nno service finger\nno service pad\nno ip bootp server\nno ip identd",
            ),
        ))
    else:
        findings.append(_finding(
            "NET-HARDEN-003", "Unnecessary/Unused Services Disabled", "MEDIUM", "PASS",
            "No known legacy/unnecessary services were found enabled.",
            "No directive enabling a checked legacy/unnecessary service was found.",
            "Legacy/unnecessary services (finger, pad, bootp, identd, small-servers) are disabled.",
            "Continue keeping unused legacy services disabled.",
            _NO_REMEDIATION,
        ))

    # =====================================================
    # Tally
    # =====================================================

    total_rules = len(findings)
    passed_rules = sum(1 for f in findings if f["status"] == "PASS")
    failed_rules = sum(1 for f in findings if f["status"] == "FAIL")
    unknown_rules = sum(1 for f in findings if f["status"] == "UNKNOWN")

    applicable_rules = passed_rules + failed_rules
    score = round((passed_rules / applicable_rules) * 100, 2) if applicable_rules else 0.0

    return {
        "hostname": parsed_config.get("hostname"),
        "vendor": vendor,
        "compliant": failed_rules == 0,
        "score": score,
        "total_rules": total_rules,
        "passed_rules": passed_rules,
        "failed_rules": failed_rules,
        "unknown_rules": unknown_rules,
        "findings": findings,
    }


if __name__ == "__main__":
    secure_parsed = {
        "vendor": "cisco",
        "hostname": "CORE-RTR-01",
        "ssh_version": 2,
        "telnet_enabled": False,
        "ssh_enabled": True,
        "logging_enabled": True,
        "http_mgmt_enabled": False,
        "aaa_configured": True,
        "exec_timeout_seconds": 600,
        "logging_subsystem_enabled": True,
        "admin_login_logging_enabled": True,
        "acl_configured": True,
        "acl_permissive": False,
        "mgmt_access_restricted": True,
        "ntp_configured": True,
        "snmp_status": "secure",
        "unnecessary_services_detected": False,
    }

    insecure_parsed = {
        "vendor": "cisco",
        "hostname": "BAD-RTR-01",
        "ssh_version": 1,
        "telnet_enabled": True,
        "ssh_enabled": False,
        "logging_enabled": False,
        "http_mgmt_enabled": True,
        "aaa_configured": False,
        "exec_timeout_seconds": 0,
        "logging_subsystem_enabled": False,
        "admin_login_logging_enabled": False,
        "acl_configured": False,
        "acl_permissive": None,
        "mgmt_access_restricted": False,
        "ntp_configured": False,
        "snmp_status": "weak",
        "unnecessary_services_detected": True,
    }

    import json
    print("SECURE:", json.dumps(check_compliance(secure_parsed), indent=2))
    print("INSECURE:", json.dumps(check_compliance(insecure_parsed), indent=2))