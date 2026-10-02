import React, { useState } from 'react';
import {
  Sparkles,
  X,
  Send,
  CheckCircle2,
  AlertCircle,
  Cpu,
  BookOpen,
  ArrowRight,
  ShieldCheck,
  Zap,
  HelpCircle
} from 'lucide-react';
import { interpretUnknownConfig, learnConfigMapping, interpretConfigText } from '../services/api';

const CATEGORIES = ['SSH', 'Authentication', 'Logging', 'ACL', 'Session Timeout', 'Other'];

const SAMPLE_UNKNOWN_LINES = [
  'no service finger',
  'set system services ssh',
  'snmp-server community public RO',
  'exec-timeout 10 0',
  'aaa authentication login default group tacacs+',
  'access-list 101 permit ip any any',
  'logging host 192.168.1.50',
];

export default function AiAssistant({ isOpen, onClose, fileContent, selectedVendor }) {
  const [configLine, setConfigLine] = useState('');
  const [isInterpreting, setIsInterpreting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const [selectedCategory, setSelectedCategory] = useState('');
  const [isLearning, setIsLearning] = useState(false);
  const [learnSuccess, setLearnSuccess] = useState(false);

  const [isAnalyzingConfig, setIsAnalyzingConfig] = useState(false);
  const [configInterpretations, setConfigInterpretations] = useState(null);

  const hasUploadedConfig = Boolean(fileContent && fileContent.trim());

  if (!isOpen) return null;

  const handleInterpret = async (e) => {
    if (e) e.preventDefault();
    if (!configLine.trim()) return;

    setIsInterpreting(true);
    setError(null);
    setResult(null);
    setLearnSuccess(false);

    try {
      const res = await interpretUnknownConfig(configLine);
      setResult(res);
      setSelectedCategory(res.suggested_category || 'Other');
    } catch (err) {
      setError(err.message || 'Failed to interpret configuration line.');
    } finally {
      setIsInterpreting(false);
    }
  };

  const handleSelectSample = (sample) => {
    setConfigLine(sample);
    setError(null);
    setResult(null);
    setLearnSuccess(false);
  };

  const handleAnalyzeUploadedConfig = async () => {
    if (!hasUploadedConfig) return;

    setIsAnalyzingConfig(true);
    setError(null);
    setConfigInterpretations(null);

    try {
      const res = await interpretConfigText(selectedVendor, fileContent);
      setConfigInterpretations(res.interpretations || []);
    } catch (err) {
      setError(err.message || 'Failed to interpret uploaded configuration.');
    } finally {
      setIsAnalyzingConfig(false);
    }
  };

  const handleConfirmLearning = async () => {
    if (!configLine || !selectedCategory) return;

    setIsLearning(true);
    setError(null);

    try {
      await learnConfigMapping(configLine, selectedCategory);
      setLearnSuccess(true);
      // Re-query backend to show updated confidence 1.0 learned state
      const updatedRes = await interpretUnknownConfig(configLine);
      setResult(updatedRes);
    } catch (err) {
      setError(err.message || 'Failed to save learned mapping.');
    } finally {
      setIsLearning(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      background: 'rgba(3, 7, 18, 0.85)',
      backdropFilter: 'blur(6px)',
      zIndex: 100,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '20px'
    }}>
      <div className="sec-card" style={{
        width: '100%',
        maxWidth: '680px',
        background: 'var(--bg-surface)',
        borderRadius: 'var(--radius-md)',
        overflow: 'hidden',
        boxShadow: 'var(--shadow-lg)',
        border: '1px solid var(--border-cyan)'
      }}>
        {/* Modal Header */}
        <div style={{
          padding: '16px 20px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          background: 'linear-gradient(90deg, rgba(14, 165, 233, 0.08) 0%, transparent 100%)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div style={{
              width: '34px',
              height: '34px',
              borderRadius: 'var(--radius-xs)',
              background: 'rgba(14, 165, 233, 0.15)',
              border: '1px solid var(--cyan-primary)',
              color: 'var(--cyan-primary)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center'
            }}>
              <Sparkles size={18} />
            </div>
            <div>
              <h3 style={{ fontSize: '1.05rem', fontWeight: '800', color: 'var(--text-main)' }}>
                NetSure AI Configuration Assistant
              </h3>
              <p style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                Explainable classification of unknown syntax with active administrator learning
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="btn btn-secondary"
            style={{ padding: '6px', borderRadius: 'var(--radius-xs)', border: 'none', color: 'var(--text-subtle)' }}
            title="Close dialog"
          >
            <X size={18} />
          </button>
        </div>

        {/* Modal Body */}
        <div style={{ padding: '20px', maxHeight: '80vh', overflowY: 'auto' }}>
          {/* Quick Preset Test Pills */}
          <div style={{ marginBottom: '16px' }}>
            <span style={{ fontSize: '0.72rem', color: 'var(--text-subtle)', fontWeight: '700', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Quick Test Prompts (Click to evaluate):
            </span>
            <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: '6px' }}>
              {SAMPLE_UNKNOWN_LINES.map((sample) => (
                <button
                  key={sample}
                  type="button"
                  onClick={() => handleSelectSample(sample)}
                  style={{
                    fontSize: '0.72rem',
                    fontFamily: 'var(--font-mono)',
                    padding: '3px 8px',
                    borderRadius: 'var(--radius-xs)',
                    background: configLine === sample ? 'rgba(14, 165, 233, 0.18)' : 'var(--bg-app)',
                    color: configLine === sample ? 'var(--cyan-hover)' : 'var(--text-secondary)',
                    border: `1px solid ${configLine === sample ? 'var(--cyan-primary)' : 'var(--border-subtle)'}`,
                    cursor: 'pointer'
                  }}
                >
                  {sample}
                </button>
              ))}
            </div>
          </div>

          {/* Form Input */}
          <form onSubmit={handleInterpret} style={{ marginBottom: '18px' }}>
            <label style={{ display: 'block', fontSize: '0.78rem', fontWeight: '700', color: 'var(--text-secondary)', marginBottom: '6px' }}>
              Enter Network Configuration Directive:
            </label>
            <div style={{ display: 'flex', gap: '8px' }}>
              <input
                type="text"
                placeholder='e.g. "no service finger" or "set system services ssh"'
                value={configLine}
                onChange={(e) => setConfigLine(e.target.value)}
                style={{
                  flex: 1,
                  padding: '10px 14px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-terminal)',
                  border: '1px solid var(--border-subtle)',
                  color: '#a5f3fc',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.84rem',
                  outline: 'none'
                }}
              />
              <button
                type="submit"
                disabled={isInterpreting || !configLine.trim()}
                className="btn btn-primary"
                style={{ padding: '10px 18px', fontSize: '0.84rem' }}
              >
                {isInterpreting ? (
                  <>
                    <div className="animate-spin" style={{ width: '14px', height: '14px', border: '2px solid rgba(255,255,255,0.3)', borderTopColor: '#ffffff', borderRadius: '50%' }} />
                    Analyzing...
                  </>
                ) : (
                  <>
                    <Send size={14} />
                    Interpret
                  </>
                )}
              </button>
            </div>
          </form>

          {hasUploadedConfig && (
            <div style={{
              marginBottom: '18px',
              padding: '12px 14px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-app)',
              border: '1px solid var(--border-subtle)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '2px' }}>
                    <Cpu size={14} style={{ color: 'var(--cyan-primary)' }} />
                    <span style={{ fontSize: '0.8rem', fontWeight: '700', color: 'var(--text-main)' }}>
                      Uploaded configuration
                    </span>
                  </div>
                  <p style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                    Check parser coverage for the currently loaded {selectedVendor} config. Only candidate lines are interpreted; this does not change audit results or save mappings.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleAnalyzeUploadedConfig}
                  disabled={isAnalyzingConfig}
                  className="btn btn-outline-cyan"
                  style={{ padding: '7px 14px', fontSize: '0.8rem' }}
                >
                  {isAnalyzingConfig ? (
                    <>
                      <div className="animate-spin" style={{ width: '14px', height: '14px', border: '2px solid rgba(14, 165, 233, 0.3)', borderTopColor: 'var(--cyan-primary)', borderRadius: '50%' }} />
                      Analyzing config...
                    </>
                  ) : (
                    'Analyze Uploaded Config'
                  )}
                </button>
              </div>

              {configInterpretations && (
                <div style={{ marginTop: '12px' }}>
                  <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase' }}>
                    Candidate lines not recognized by current parser coverage ({configInterpretations.length})
                  </span>

                  {configInterpretations.length === 0 ? (
                    <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '8px' }}>
                      No candidate lines were found within the current parser coverage rules.
                    </p>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '8px', maxHeight: '240px', overflowY: 'auto' }}>
                      {configInterpretations.map((item, idx) => (
                        <div
                          key={`${item.config_line}-${idx}`}
                          className="sec-card"
                          style={{ padding: '10px 12px', background: 'var(--bg-surface-elevated)', border: '1px solid var(--border-muted)' }}
                        >
                          <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.76rem', color: '#a5f3fc', marginBottom: '6px' }}>
                            {item.config_line}
                          </div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px 12px', alignItems: 'center' }}>
                            <span style={{ fontSize: '0.78rem', color: 'var(--text-main)', fontWeight: '700' }}>
                              {item.suggested_category}
                            </span>
                            <span style={{ fontSize: '0.74rem', fontFamily: 'var(--font-mono)', color: 'var(--cyan-hover)' }}>
                              {Math.round((item.confidence || 0) * 100)}%
                            </span>
                            <span style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                              {item.source}
                            </span>
                            <span className={`badge ${item.requires_confirmation ? 'badge-unknown' : 'badge-pass'}`} style={{ fontSize: '0.66rem' }}>
                              {item.requires_confirmation ? 'Confirmation required' : 'Confirmed mapping'}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Error Banner */}
          {error && (
            <div style={{
              padding: '10px 14px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--status-fail-bg)',
              border: '1px solid var(--status-fail-border)',
              color: '#fca5a5',
              fontSize: '0.82rem',
              marginBottom: '16px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px'
            }}>
              <AlertCircle size={16} style={{ flexShrink: 0 }} />
              <span>{error}</span>
            </div>
          )}

          {/* AI Result Card */}
          {result && (
            <div className="sec-card" style={{ padding: '18px', background: 'var(--bg-app)', border: '1px solid var(--border-muted)' }}>
              {/* Status & Confidence Badge */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px' }}>
                <span className={`badge ${result.confidence === 1.0 ? 'badge-pass' : 'badge-unknown'}`} style={{ fontSize: '0.72rem' }}>
                  {result.confidence === 1.0 ? <CheckCircle2 size={12} /> : <Zap size={12} />}
                  {result.confidence === 1.0 ? 'CONFIRMED KNOWLEDGE' : 'AI SIGNAL ANALYSIS'}
                </span>

                <span style={{ fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--cyan-hover)' }}>
                  CONFIDENCE: <strong>{Math.round(result.confidence * 100)}%</strong>
                </span>
              </div>

              {/* Categorization Summary Grid */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: '10px',
                marginBottom: '14px',
                background: 'var(--bg-surface-elevated)',
                padding: '12px',
                borderRadius: 'var(--radius-sm)'
              }}>
                <div>
                  <span style={{ fontSize: '0.68rem', color: 'var(--text-subtle)', fontWeight: '700', textTransform: 'uppercase' }}>
                    SUGGESTED CATEGORY
                  </span>
                  <div style={{ fontSize: '1.05rem', fontWeight: '800', color: 'var(--text-main)', marginTop: '2px' }}>
                    {result.suggested_category}
                  </div>
                </div>

                <div>
                  <span style={{ fontSize: '0.68rem', color: 'var(--text-subtle)', fontWeight: '700', textTransform: 'uppercase' }}>
                    CLASSIFIER SOURCE
                  </span>
                  <div style={{ fontSize: '0.85rem', fontWeight: '600', color: 'var(--text-secondary)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                    {result.source}
                  </div>
                </div>
              </div>

              {/* Reasoning */}
              <div style={{ marginBottom: '12px' }}>
                <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase' }}>
                  CLASSIFICATION REASONING:
                </span>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginTop: '4px', lineHeight: 1.45 }}>
                  {result.reason}
                </p>
              </div>

              {/* Matched Signals */}
              {result.evidence && result.evidence.length > 0 && (
                <div style={{ marginBottom: '16px' }}>
                  <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase' }}>
                    MATCHED SECURITY PATTERNS:
                  </span>
                  <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: '6px' }}>
                    {result.evidence.map((sig, idx) => (
                      <span key={idx} style={{
                        fontSize: '0.72rem',
                        fontFamily: 'var(--font-mono)',
                        padding: '2px 7px',
                        borderRadius: 'var(--radius-xs)',
                        background: 'rgba(14, 165, 233, 0.1)',
                        color: 'var(--cyan-hover)',
                        border: '1px solid rgba(14, 165, 233, 0.25)'
                      }}>
                        {sig}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Active Learning Confirmation Form */}
              <div style={{
                borderTop: '1px solid var(--border-subtle)',
                paddingTop: '14px',
                marginTop: '14px'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px' }}>
                  <BookOpen size={15} style={{ color: 'var(--cyan-primary)' }} />
                  <h4 style={{ fontSize: '0.85rem', fontWeight: '700', color: 'var(--text-main)' }}>
                    Administrator Category Confirmation
                  </h4>
                </div>
                <p style={{ fontSize: '0.76rem', color: 'var(--text-muted)', marginBottom: '10px' }}>
                  Confirm or correct this category mapping to persist it into the NetSure knowledge base (`learned_mappings.json`).
                </p>

                <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                  <select
                    value={selectedCategory}
                    onChange={(e) => setSelectedCategory(e.target.value)}
                    style={{
                      padding: '7px 12px',
                      borderRadius: 'var(--radius-sm)',
                      background: 'var(--bg-surface-elevated)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--text-main)',
                      fontSize: '0.82rem',
                      outline: 'none'
                    }}
                  >
                    {CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>{cat}</option>
                    ))}
                  </select>

                  <button
                    onClick={handleConfirmLearning}
                    disabled={isLearning}
                    className="btn btn-outline-cyan"
                    style={{ padding: '7px 14px', fontSize: '0.8rem' }}
                  >
                    {isLearning ? (
                      'Saving Knowledge...'
                    ) : (
                      <>
                        <ShieldCheck size={14} />
                        Confirm & Save Mapping
                      </>
                    )}
                  </button>
                </div>

                {learnSuccess && (
                  <div style={{
                    marginTop: '10px',
                    fontSize: '0.78rem',
                    color: 'var(--status-pass)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px'
                  }}>
                    <CheckCircle2 size={15} />
                    Mapping successfully learned and stored! Future audits will recognize this pattern automatically.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
