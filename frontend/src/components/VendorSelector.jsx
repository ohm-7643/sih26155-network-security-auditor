import React from 'react';
import { ShieldCheck, Cpu, Terminal, Lock, Check, Layers } from 'lucide-react';

const VENDORS = [
  {
    id: 'cisco',
    name: 'Cisco IOS',
    subtitle: 'Routers & Catalyst Switches',
    allowedExtensions: ['.cfg', '.txt'],
    icon: Cpu,
    color: '#0ea5e9',
    description: 'Audits SSHv2 enforcement, Telnet transport disablement, line vty access-class, AAA authentication, and remote syslog.',
    rulesSummary: '15 CIS Baseline Controls'
  },
  {
    id: 'juniper',
    name: 'Juniper Junos',
    subtitle: 'SRX & MX Junos OS Devices',
    allowedExtensions: ['.conf', '.txt'],
    icon: Terminal,
    color: '#38bdf8',
    description: 'Verifies system services (Telnet/SSH protocol version), remote syslog destination hosts, and management port hardening.',
    rulesSummary: '15 CIS Baseline Controls'
  },
  {
    id: 'arista',
    name: 'Arista EOS',
    subtitle: 'Data Center 7000-Series Switches',
    allowedExtensions: ['.cfg', '.txt'],
    icon: ShieldCheck,
    color: '#818cf8',
    description: 'Audits EOS management SSH, transport input restrictions, centralized logging host targets, and unused services.',
    rulesSummary: '15 CIS Baseline Controls'
  },
  {
    id: 'fortinet',
    name: 'Fortinet FortiOS',
    subtitle: 'FortiGate Security Gateways',
    allowedExtensions: ['.conf', '.txt'],
    icon: Lock,
    color: '#f43f5e',
    description: 'Parses system global admin access, HTTPS management redirection, SNMP community strings, and firewall policies.',
    rulesSummary: '15 CIS Baseline Controls'
  }
];

export default function VendorSelector({ selectedVendor, onSelectVendor }) {
  return (
    <section style={{ marginBottom: '28px' }}>
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        marginBottom: '14px'
      }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className="step-number">01</span>
            <h2 style={{ fontSize: '1.05rem', fontWeight: '700', color: 'var(--text-main)' }}>
              Select vendor
            </h2>
          </div>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '2px', marginLeft: '32px' }}>
            Choose the network architecture to apply vendor-specific syntax parsers and CIS hardening rules
          </p>
        </div>
      </div>

      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(270px, 1fr))',
        gap: '14px'
      }} role="radiogroup" aria-label="Select network vendor">
        {VENDORS.map((v) => {
          const isSelected = selectedVendor === v.id;
          const Icon = v.icon;

          return (
            <div
              key={v.id}
              onClick={() => onSelectVendor(v.id)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  onSelectVendor(v.id);
                } else if (['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'].includes(event.key)) {
                  event.preventDefault();
                  const direction = ['ArrowRight', 'ArrowDown'].includes(event.key) ? 1 : -1;
                  const nextIndex = (VENDORS.findIndex((vendor) => vendor.id === v.id) + direction + VENDORS.length) % VENDORS.length;
                  onSelectVendor(VENDORS[nextIndex].id);
                  event.currentTarget.parentElement?.querySelectorAll('[role="radio"]')[nextIndex]?.focus();
                }
              }}
              role="radio"
              aria-checked={isSelected}
              aria-label={`${v.name}, ${v.subtitle}`}
              tabIndex={isSelected ? 0 : -1}
              className={`sec-card sec-card-interactive ${isSelected ? 'sec-card-active' : ''}`}
              style={{
                padding: '18px 20px',
                position: 'relative',
              }}
            >
              {isSelected && (
                <div style={{
                  position: 'absolute',
                  top: '12px',
                  right: '12px',
                  width: '20px',
                  height: '20px',
                  borderRadius: 'var(--radius-xs)',
                  background: 'var(--cyan-primary)',
                  color: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center'
                }}>
                  <Check size={13} strokeWidth={3} />
                </div>
              )}

              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '10px' }}>
                <div style={{
                  width: '38px',
                  height: '38px',
                  borderRadius: 'var(--radius-sm)',
                  background: isSelected ? 'rgba(14, 165, 233, 0.15)' : 'var(--bg-app)',
                  border: `1px solid ${isSelected ? 'var(--cyan-primary)' : 'var(--border-subtle)'}`,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: isSelected ? 'var(--cyan-primary)' : v.color,
                  flexShrink: 0
                }}>
                  <Icon size={20} />
                </div>

                <div>
                  <h3 style={{ fontSize: '0.95rem', fontWeight: '700', color: 'var(--text-main)', lineHeight: 1.2 }}>
                    {v.name}
                  </h3>
                  <span style={{ fontSize: '0.74rem', color: 'var(--text-subtle)' }}>
                    {v.subtitle}
                  </span>
                </div>
              </div>

              <p style={{
                fontSize: '0.78rem',
                color: 'var(--text-muted)',
                marginBottom: '12px',
                lineHeight: 1.45,
                minHeight: '42px'
              }}>
                {v.description}
              </p>

              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                paddingTop: '10px',
                borderTop: '1px solid var(--border-subtle)'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ fontSize: '0.7rem', color: 'var(--text-subtle)', fontWeight: '600' }}>
                    EXT:
                  </span>
                  {v.allowedExtensions.map((ext) => (
                    <span key={ext} style={{
                      fontSize: '0.68rem',
                      fontFamily: 'var(--font-mono)',
                      padding: '1px 5px',
                      borderRadius: 'var(--radius-xs)',
                      background: 'var(--bg-app)',
                      color: 'var(--cyan-hover)',
                      border: '1px solid var(--border-subtle)'
                    }}>
                      {ext}
                    </span>
                  ))}
                </div>

                <span style={{ fontSize: '0.7rem', color: 'var(--text-subtle)', fontWeight: '600' }}>
                  {v.rulesSummary}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
