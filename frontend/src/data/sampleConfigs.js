/**
 * Pre-loaded sample network configurations for SIH demo presentations.
 * Matches backend parsers and CIS benchmark compliance rules.
 */

export const SAMPLE_CONFIGS = [
  // Cisco IOS
  {
    id: 'cisco-secure',
    vendor: 'cisco',
    filename: 'secure_router.cfg',
    title: 'Cisco IOS (Hardened Core)',
    badge: 'SECURE BASELINE',
    badgeType: 'pass',
    description: 'Enforces SSHv2, Telnet disabled, transport input restricted, and remote syslog active.',
    content: `hostname CORE-RTR-01
ip ssh version 2

line vty 0 4
 transport input ssh
logging 10.0.0.10
`
  },
  {
    id: 'cisco-insecure',
    vendor: 'cisco',
    filename: 'insecure_router.cfg',
    title: 'Cisco IOS (Vulnerable Router)',
    badge: 'NON-COMPLIANT',
    badgeType: 'fail',
    description: 'Insecure Telnet transport allowed, deprecated SSHv1 configured, logging missing.',
    content: `hostname BAD-RTR-01
ip ssh version 1

line vty 0 4
 transport input telnet
`
  },

  // Juniper Junos
  {
    id: 'juniper-secure',
    vendor: 'juniper',
    filename: 'secure_router.conf',
    title: 'Juniper Junos (Hardened Edge)',
    badge: 'SECURE BASELINE',
    badgeType: 'pass',
    description: 'Configures secure SSH system service and centralized syslog host destination.',
    content: `system {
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
`
  },
  {
    id: 'juniper-insecure',
    vendor: 'juniper',
    filename: 'insecure_router.conf',
    title: 'Juniper Junos (Insecure Edge)',
    badge: 'NON-COMPLIANT',
    badgeType: 'fail',
    description: 'Unencrypted Telnet service enabled in system services configuration.',
    content: `system {
    host-name BAD-EDGE-RTR-01;

    services {
        telnet;
    }
}
`
  },

  // Arista EOS
  {
    id: 'arista-secure',
    vendor: 'arista',
    filename: 'secure_router.cfg',
    title: 'Arista EOS (Hardened Switch)',
    badge: 'SECURE BASELINE',
    badgeType: 'pass',
    description: 'Enforces SSHv2, dedicated remote syslog host target, and line vty input restrictions.',
    content: `hostname EDGE-SW-01

ip ssh version 2

logging host 10.0.0.20

line vty
 transport input ssh
`
  },
  {
    id: 'arista-insecure',
    vendor: 'arista',
    filename: 'insecure_router.cfg',
    title: 'Arista EOS (Vulnerable Switch)',
    badge: 'NON-COMPLIANT',
    badgeType: 'fail',
    description: 'Remote management line allows plaintext Telnet transport.',
    content: `hostname BAD-SW-01

line vty
 transport input telnet
`
  },

  // Fortinet FortiOS
  {
    id: 'fortinet-secure',
    vendor: 'fortinet',
    filename: 'secure_fortigate.conf',
    title: 'Fortinet FortiOS (Hardened Gateway)',
    badge: 'SECURE BASELINE',
    badgeType: 'pass',
    description: 'HTTPS & SSH management only, encrypted admin port, centralized syslog, and NTP configured.',
    content: `config system global
    set hostname "CORE-FG-01"
    set admin-sport 443
    set admin-https-redirect enable
end

config system interface
    edit "mgmt1"
        set allowaccess https ssh ping
    next
end

config log syslogd setting
    set status enable
    set server "10.0.0.10"
end

config system ntp
    set ntpserver "10.0.0.1"
end

config system snmp sysinfo
    set status disable
end
`
  },
  {
    id: 'fortinet-insecure',
    vendor: 'fortinet',
    filename: 'insecure_fortigate.conf',
    title: 'Fortinet FortiOS (Permissive Firewall)',
    badge: 'NON-COMPLIANT',
    badgeType: 'fail',
    description: 'Permissive allow-all firewall policy and weak SNMP v2 public community string.',
    content: `config system global
    set hostname "BAD-FG-01"
end

config system snmp community
    edit 1
        set name "public"
    next
end

config firewall policy
    edit 1
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set service "all"
    next
end
`
  }
];
