import React from 'react';
import { Shield, Sparkles, RefreshCw, Server, History, CheckCircle2, AlertTriangle } from 'lucide-react';

export default function Header({
  apiStatus,
  onCheckHealth,
  onResetAudit,
  onOpenAiAssistant,
  onOpenHistory,
  historyCount = 0,
  hasActiveResults,
  selectedVendor
}) {
  return (
    <header style={{
      borderBottom: '1px solid var(--border-subtle)',
      background: 'var(--bg-surface)',
      position: 'sticky',
      top: 0,
      zIndex: 40,
      padding: '12px 24px'
    }}>
      <div style={{
        maxWidth: '1440px',
        margin: '0 auto',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '16px'
      }}>
        {/* Brand & Identity */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div style={{
            width: '42px',
            height: '42px',
            borderRadius: 'var(--radius-sm)',
            background: 'linear-gradient(135deg, rgba(14, 165, 233, 0.2) 0%, rgba(37, 99, 235, 0.3) 100%)',
            border: '1px solid var(--border-cyan)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'var(--cyan-primary)'
          }}>
            <Shield size={24} strokeWidth={2.2} />
          </div>

          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{
                fontSize: '1.35rem',
                fontWeight: '800',
                letterSpacing: '-0.02em',
                color: '#ffffff',
                lineHeight: 1.1
              }}>
                NetSure
              </span>
              <span style={{
                fontSize: '0.68rem',
                fontWeight: '700',
                padding: '2px 8px',
                borderRadius: 'var(--radius-xs)',
                background: 'rgba(14, 165, 233, 0.12)',
                color: 'var(--cyan-hover)',
                border: '1px solid rgba(14, 165, 233, 0.25)',
                letterSpacing: '0.06em'
              }}>
                SIH26155
              </span>
            </div>
            <p style={{
              fontSize: '0.76rem',
              color: 'var(--text-muted)',
              fontWeight: '500',
              marginTop: '1px'
            }}>
              AI-Driven Multi-Vendor Network Security Compliance
            </p>
          </div>
        </div>

        {/* Vendor Status Badges */}
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '8px',
          background: 'var(--bg-app)',
          padding: '6px 14px',
          borderRadius: 'var(--radius-sm)',
          border: '1px solid var(--border-subtle)'
        }}>
          <Server size={14} style={{ color: 'var(--text-subtle)' }} />
          <span style={{ fontSize: '0.72rem', color: 'var(--text-subtle)', fontWeight: '700', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Supported Vendors:
          </span>
          {[
            { id: 'cisco', label: 'Cisco IOS' },
            { id: 'juniper', label: 'Juniper Junos' },
            { id: 'arista', label: 'Arista EOS' },
            { id: 'fortinet', label: 'Fortinet' },
          ].map((v) => {
            const isActive = selectedVendor === v.id;
            return (
              <span
                key={v.id}
                style={{
                  fontSize: '0.72rem',
                  fontWeight: '600',
                  padding: '2px 8px',
                  borderRadius: 'var(--radius-xs)',
                  background: isActive ? 'rgba(14, 165, 233, 0.18)' : 'rgba(255, 255, 255, 0.04)',
                  color: isActive ? 'var(--cyan-hover)' : 'var(--text-muted)',
                  border: `1px solid ${isActive ? 'var(--cyan-primary)' : 'transparent'}`
                }}
              >
                {v.label}
              </span>
            );
          })}
        </div>

        {/* Header Actions */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          {/* Health Status Indicator */}
          <button
            onClick={onCheckHealth}
            title={apiStatus.message || 'Click to verify backend connection'}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '6px 12px',
              borderRadius: 'var(--radius-sm)',
              background: apiStatus.online ? 'var(--status-pass-bg)' : 'var(--status-fail-bg)',
              border: `1px solid ${apiStatus.online ? 'var(--status-pass-border)' : 'var(--status-fail-border)'}`,
              color: apiStatus.online ? 'var(--status-pass)' : 'var(--status-fail)',
              fontSize: '0.75rem',
              fontWeight: '700',
              cursor: 'pointer'
            }}
          >
            <span style={{
              width: '7px',
              height: '7px',
              borderRadius: '50%',
              background: apiStatus.online ? 'var(--status-pass)' : 'var(--status-fail)',
            }} />
            {apiStatus.online ? 'API ONLINE' : 'API DISCONNECTED'}
          </button>

          {/* Audit History Drawer Button */}
          <button
            onClick={onOpenHistory}
            className="btn btn-secondary"
            style={{ fontSize: '0.8rem', padding: '7px 12px' }}
            title="View recent audits conducted in this session"
          >
            <History size={14} />
            History
            {historyCount > 0 && (
              <span style={{
                fontSize: '0.68rem',
                fontWeight: '700',
                background: 'var(--cyan-primary)',
                color: '#000000',
                borderRadius: 'var(--radius-xs)',
                padding: '1px 5px',
                marginLeft: '2px'
              }}>
                {historyCount}
              </span>
            )}
          </button>

          {/* AI Assistant Button */}
          <button
            onClick={onOpenAiAssistant}
            className="btn btn-outline-cyan"
            style={{ fontSize: '0.8rem', padding: '7px 14px' }}
            title="Open AI configuration line interpretation and active learning assistant"
          >
            <Sparkles size={14} />
            AI Assistant
          </button>

          {/* Reset / New Audit Button */}
          {hasActiveResults && (
            <button
              onClick={onResetAudit}
              className="btn btn-secondary"
              style={{ fontSize: '0.8rem', padding: '7px 14px' }}
              title="Start a new security compliance audit"
            >
              <RefreshCw size={14} />
              New Audit
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
