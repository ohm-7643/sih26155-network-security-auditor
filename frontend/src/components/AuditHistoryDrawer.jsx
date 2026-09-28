import React from 'react';
import { X, History, Trash2, ArrowRight, ShieldCheck, ShieldAlert, Clock, Server } from 'lucide-react';

export default function AuditHistoryDrawer({
  isOpen,
  onClose,
  history = [],
  onSelectAudit,
  onClearHistory
}) {
  if (!isOpen) return null;

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      background: 'rgba(3, 7, 18, 0.75)',
      backdropFilter: 'blur(4px)',
      zIndex: 90,
      display: 'flex',
      justifyContent: 'flex-end'
    }}>
      <div className="sec-card" style={{
        width: '100%',
        maxWidth: '440px',
        height: '100%',
        background: 'var(--bg-surface)',
        borderRadius: 0,
        borderLeft: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
        boxShadow: 'var(--shadow-lg)'
      }}>
        {/* Drawer Header */}
        <div style={{
          padding: '18px 20px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          background: 'var(--bg-app)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <History size={18} style={{ color: 'var(--cyan-primary)' }} />
            <h3 style={{ fontSize: '1rem', fontWeight: '800', color: 'var(--text-main)' }}>
              Audit Session History
            </h3>
            <span style={{
              fontSize: '0.7rem',
              fontWeight: '700',
              padding: '1px 6px',
              borderRadius: 'var(--radius-xs)',
              background: 'var(--bg-surface-elevated)',
              color: 'var(--text-muted)'
            }}>
              {history.length}
            </span>
          </div>

          <button
            onClick={onClose}
            className="btn btn-secondary"
            style={{ padding: '6px', border: 'none', color: 'var(--text-subtle)' }}
            title="Close history drawer"
          >
            <X size={18} />
          </button>
        </div>

        {/* Drawer Body / List */}
        <div style={{ flex: 1, overflowY: 'auto', padding: '16px' }}>
          {history.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '40px 16px', color: 'var(--text-muted)' }}>
              <Clock size={32} style={{ color: 'var(--text-subtle)', marginBottom: '12px' }} />
              <h4 style={{ fontSize: '0.9rem', color: 'var(--text-main)', marginBottom: '4px' }}>
                No audits conducted yet
              </h4>
              <p style={{ fontSize: '0.78rem' }}>
                Run your first network security compliance audit to see execution snapshots recorded here.
              </p>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {history.map((item, idx) => {
                const isCompliant = item.report.compliant;
                const score = item.report.score;

                return (
                  <div
                    key={item.id || idx}
                    onClick={() => {
                      onSelectAudit(item.report, item.vendor, item.filename, item.content);
                      onClose();
                    }}
                    className="sec-card sec-card-interactive"
                    style={{
                      padding: '14px',
                      background: 'var(--bg-surface-card)',
                      borderLeft: `3px solid ${isCompliant ? 'var(--status-pass)' : 'var(--status-fail)'}`
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px' }}>
                      <span style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.82rem',
                        fontWeight: '700',
                        color: 'var(--text-main)'
                      }}>
                        {item.report.hostname || item.filename}
                      </span>

                      <span className={`badge ${isCompliant ? 'badge-pass' : 'badge-fail'}`} style={{ fontSize: '0.66rem' }}>
                        {isCompliant ? 'COMPLIANT' : `${score}%`}
                      </span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.74rem', color: 'var(--text-subtle)' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <Server size={12} />
                        <span style={{ color: 'var(--cyan-hover)', fontWeight: '600' }}>
                          {item.vendor?.toUpperCase()}
                        </span>
                        <span>•</span>
                        <span>{item.timestamp}</span>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '4px', color: 'var(--cyan-primary)' }}>
                        <span>Restore</span>
                        <ArrowRight size={12} />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Drawer Footer Actions */}
        {history.length > 0 && (
          <div style={{
            padding: '14px 20px',
            borderTop: '1px solid var(--border-subtle)',
            background: 'var(--bg-app)',
            display: 'flex',
            justifyContent: 'flex-end'
          }}>
            <button
              onClick={onClearHistory}
              className="btn btn-secondary"
              style={{ fontSize: '0.78rem', padding: '6px 12px', color: '#fca5a5' }}
            >
              <Trash2 size={13} />
              Clear History
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
