import React, { useEffect, useState } from 'react';
import { simulateRemediation } from '../services/api';
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Copy,
  Check,
  Search,
  Filter,
  Terminal,
  AlertCircle,
  ArrowUpDown,
  BookOpen
} from 'lucide-react';

const SIMULATABLE_RULES = {
  cisco: new Set(['NET-SSH-001', 'NET-REMOTE-001', 'NET-REMOTE-002', 'NET-ACCESS-001', 'NET-ACCESS-003', 'NET-LOG-003', 'NET-HARDEN-003']),
  arista: new Set(['NET-SSH-001', 'NET-REMOTE-001', 'NET-REMOTE-002', 'NET-ACCESS-003', 'NET-LOG-003', 'NET-HARDEN-003']),
};

export default function FindingsViewer({ findings = [], vendor, configText = '', highRiskRequest = 0 }) {
  const [activeFilter, setActiveFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState('SEVERITY'); // 'SEVERITY' | 'STATUS' | 'RULE_ID'
  const [copiedRuleId, setCopiedRuleId] = useState(null);
  const [simulation, setSimulation] = useState(null);
  const [simulationError, setSimulationError] = useState('');
  const [simulatingRule, setSimulatingRule] = useState(null);

  useEffect(() => {
    if (highRiskRequest > 0) {
      setActiveFilter('HIGH_RISK');
      setSearchTerm('');
    }
  }, [highRiskRequest]);

  const runSimulation = async (ruleId) => {
    setSimulatingRule(ruleId);
    setSimulation(null);
    setSimulationError('');
    try {
      const result = await simulateRemediation(vendor, configText, [ruleId]);
      setSimulation(result);
    } catch (error) {
      setSimulationError(error.message || 'Remediation simulation failed.');
    } finally {
      setSimulatingRule(null);
    }
  };

  const handleCopyCli = (ruleId, cliText) => {
    navigator.clipboard.writeText(cliText);
    setCopiedRuleId(ruleId);
    setTimeout(() => setCopiedRuleId(null), 2500);
  };

  // Severity weights for sorting
  const severityWeight = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  const statusWeight = { FAIL: 3, UNKNOWN: 2, PASS: 1 };

  // Filter findings
  const filteredFindings = findings.filter(f => {
    if (activeFilter === 'CRITICAL' && (f.severity !== 'CRITICAL' || f.status !== 'FAIL')) return false;
    if (activeFilter === 'HIGH' && (f.severity !== 'HIGH' || f.status !== 'FAIL')) return false;
    if (activeFilter === 'MEDIUM' && (f.severity !== 'MEDIUM' || f.status !== 'FAIL')) return false;
    if (activeFilter === 'LOW' && (f.severity !== 'LOW' || f.status !== 'FAIL')) return false;
    if (activeFilter === 'HIGH_RISK' && (!['CRITICAL', 'HIGH'].includes(f.severity) || f.status !== 'FAIL')) return false;
    if (activeFilter === 'FAIL' && f.status !== 'FAIL') return false;
    if (activeFilter === 'PASS' && f.status !== 'PASS') return false;
    if (activeFilter === 'UNKNOWN' && f.status !== 'UNKNOWN') return false;

    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      const matchId = f.rule_id?.toLowerCase().includes(q);
      const matchName = f.rule?.toLowerCase().includes(q);
      const matchMsg = f.message?.toLowerCase().includes(q);
      const matchEvidence = f.evidence?.toLowerCase().includes(q);
      const matchRec = f.recommendation?.toLowerCase().includes(q);
      return matchId || matchName || matchMsg || matchEvidence || matchRec;
    }

    return true;
  });

  // Sort findings
  const sortedFindings = [...filteredFindings].sort((a, b) => {
    if (sortBy === 'SEVERITY') {
      const diff = (severityWeight[b.severity] || 0) - (severityWeight[a.severity] || 0);
      if (diff !== 0) return diff;
      return (statusWeight[b.status] || 0) - (statusWeight[a.status] || 0);
    }
    if (sortBy === 'STATUS') {
      const diff = (statusWeight[b.status] || 0) - (statusWeight[a.status] || 0);
      if (diff !== 0) return diff;
      return (severityWeight[b.severity] || 0) - (severityWeight[a.severity] || 0);
    }
    if (sortBy === 'RULE_ID') {
      return (a.rule_id || '').localeCompare(b.rule_id || '');
    }
    return 0;
  });

  const getStatusBadge = (status) => {
    if (status === 'PASS') {
      return <span className="badge badge-pass"><CheckCircle2 size={12} /> PASS</span>;
    }
    if (status === 'FAIL') {
      return <span className="badge badge-fail"><XCircle size={12} /> FAIL</span>;
    }
    return <span className="badge badge-unknown"><HelpCircle size={12} /> NOT CHECKED</span>;
  };

  const getSeverityBadge = (sev) => {
    switch (sev) {
      case 'CRITICAL': return <span className="badge badge-critical">CRITICAL</span>;
      case 'HIGH': return <span className="badge badge-high">HIGH</span>;
      case 'MEDIUM': return <span className="badge badge-medium">MEDIUM</span>;
      case 'LOW': return <span className="badge badge-low">LOW</span>;
      default: return null;
    }
  };

  const getCardBorderColor = (finding) => {
    if (finding.status === 'PASS') return 'var(--status-pass)';
    if (finding.status === 'UNKNOWN') return 'var(--status-unknown)';
    if (finding.severity === 'CRITICAL') return 'var(--sev-critical)';
    if (finding.severity === 'HIGH') return 'var(--sev-high)';
    if (finding.severity === 'MEDIUM') return 'var(--sev-medium)';
    return 'var(--sev-low)';
  };

  return (
    <section id="audit-findings">
      {/* Section Title & Controls Bar */}
      <div className="finding-filterbar" style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '14px',
        marginBottom: '16px'
      }}>
        <div>
          <h2 style={{ fontSize: '1.15rem', fontWeight: '800', color: 'var(--text-main)', letterSpacing: '-0.01em' }}>
          Control findings
          </h2>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '2px' }}>
            Review the control, evidence, and safe response options. Expand a finding for its full analysis.
          </p>
        </div>

        {/* Search & Sort Controls */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          {/* Search Box */}
          <div style={{ position: 'relative', width: '260px' }}>
            <Search size={15} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-subtle)' }} />
            <input
              type="text"
              placeholder="Search Rule ID or keyword..."
              aria-label="Search findings by control or keyword"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              style={{
                width: '100%',
                padding: '7px 12px 7px 32px',
                fontSize: '0.8rem',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--bg-app)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-main)',
                outline: 'none'
              }}
            />
          </div>

          {/* Sort Dropdown */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <ArrowUpDown size={14} style={{ color: 'var(--text-subtle)' }} />
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              style={{
                padding: '7px 10px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--bg-app)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-secondary)',
                fontSize: '0.8rem',
                outline: 'none'
              }}
            >
              <option value="SEVERITY">Sort: Severity (High to Low)</option>
              <option value="STATUS">Sort: Status (Failures First)</option>
              <option value="RULE_ID">Sort: Rule ID (A to Z)</option>
            </select>
          </div>
        </div>
      </div>

      {/* Filter Tabs */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        gap: '6px',
        overflowX: 'auto',
        paddingBottom: '10px',
        marginBottom: '16px',
        borderBottom: '1px solid var(--border-subtle)'
      }}>
        {[
          { id: 'ALL', label: 'All Controls', count: findings.length },
          { id: 'CRITICAL', label: 'Critical Risks', count: findings.filter(f => f.severity === 'CRITICAL' && f.status === 'FAIL').length },
          { id: 'HIGH', label: 'High Risks', count: findings.filter(f => f.severity === 'HIGH' && f.status === 'FAIL').length },
          { id: 'HIGH_RISK', label: 'Critical + High', count: findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity) && f.status === 'FAIL').length },
          { id: 'MEDIUM', label: 'Medium Risks', count: findings.filter(f => f.severity === 'MEDIUM' && f.status === 'FAIL').length },
          { id: 'LOW', label: 'Low Risks', count: findings.filter(f => f.severity === 'LOW' && f.status === 'FAIL').length },
          { id: 'FAIL', label: 'All Failures', count: findings.filter(f => f.status === 'FAIL').length },
          { id: 'PASS', label: 'Passed', count: findings.filter(f => f.status === 'PASS').length },
          { id: 'UNKNOWN', label: 'Not Checked', count: findings.filter(f => f.status === 'UNKNOWN').length },
        ].map((tab) => {
          const isActive = activeFilter === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveFilter(tab.id)}
              aria-pressed={isActive}
              style={{
                padding: '5px 12px',
                borderRadius: 'var(--radius-xs)',
                fontSize: '0.76rem',
                fontWeight: '600',
                border: '1px solid',
                borderColor: isActive ? 'var(--cyan-primary)' : 'var(--border-subtle)',
                background: isActive ? 'rgba(14, 165, 233, 0.15)' : 'var(--bg-surface-card)',
                color: isActive ? 'var(--cyan-hover)' : 'var(--text-muted)',
                cursor: 'pointer',
                whiteSpace: 'nowrap'
              }}
            >
              {tab.label} <span style={{ opacity: 0.8, fontSize: '0.7rem' }}>({tab.count})</span>
            </button>
          );
        })}
      </div>

      {/* Findings List */}
      {sortedFindings.length === 0 ? (
        <div className="sec-card" style={{ padding: '36px', textAlign: 'center' }}>
          <AlertCircle size={28} style={{ color: 'var(--text-subtle)', marginBottom: '8px' }} />
          <h4 style={{ fontSize: '0.95rem', color: 'var(--text-main)' }}>No findings match your filter criteria</h4>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            Try clearing search keywords or selecting a different status/severity tab.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {sortedFindings.map((finding, idx) => {
            const isFailed = finding.status === 'FAIL';
            const hasCliRemediation = finding.cli_remediation && finding.cli_remediation !== 'No remediation required.';
            const canSimulate = isFailed
              && Boolean(configText.trim())
              && Boolean(SIMULATABLE_RULES[vendor?.toLowerCase()]?.has(finding.rule_id));
            const leftBorder = getCardBorderColor(finding);

            return (
              <div
                key={`${finding.rule_id}-${idx}`}
                className={`sec-card finding-card finding-${finding.status.toLowerCase()}`}
                style={{
                  padding: '18px 20px',
                  borderLeft: `4px solid ${leftBorder}`,
                  background: isFailed ? 'linear-gradient(90deg, rgba(239, 68, 68, 0.03) 0%, var(--bg-surface-card) 100%)' : 'var(--bg-surface-card)'
                }}
              >
                {/* Rule ID & Title Header */}
                <div style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: '10px',
                  marginBottom: '10px'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                    <span style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.78rem',
                      fontWeight: '700',
                      padding: '2px 8px',
                      borderRadius: 'var(--radius-xs)',
                      background: 'var(--bg-app)',
                      color: 'var(--cyan-hover)',
                      border: '1px solid var(--border-subtle)'
                    }}>
                      {finding.rule_id}
                    </span>

                    <h3 style={{ fontSize: '1rem', fontWeight: '700', color: 'var(--text-main)' }}>
                      {finding.rule}
                    </h3>

                    <span style={{ fontSize: '0.72rem', color: 'var(--text-subtle)', background: 'var(--bg-app)', padding: '2px 6px', borderRadius: 'var(--radius-xs)', border: '1px solid var(--border-subtle)' }}>
                      {finding.framework || 'CIS Benchmark'}
                    </span>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    {getSeverityBadge(finding.severity)}
                    {getStatusBadge(finding.status)}
                  </div>
                </div>

                {/* Finding Message */}
                <p style={{
                  fontSize: '0.85rem',
                  color: isFailed ? '#fca5a5' : 'var(--text-secondary)',
                  fontWeight: '500',
                  marginBottom: '14px',
                  lineHeight: 1.45
                }}>
                  {finding.message}
                </p>

                <details className="finding-details">
                  <summary aria-label={`View evidence and remediation for ${finding.rule_id}`}>
                    <span>{hasCliRemediation ? 'Remediation available' : 'View evidence and recommendation'}</span>
                    <span className="finding-summary-secondary">Evidence · Recommendation{hasCliRemediation ? ' · CLI guidance' : ''}</span>
                  </summary>

                {/* Technical Evidence & Expected State Grid */}
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
                  gap: '12px',
                  marginBottom: '14px'
                }}>
                  {/* Detected Evidence */}
                  <div style={{
                    background: 'var(--bg-terminal)',
                    padding: '10px 12px',
                    borderRadius: 'var(--radius-xs)',
                    border: '1px solid var(--border-subtle)'
                  }}>
                    <span style={{ fontSize: '0.68rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                      PARSED CONFIGURATION EVIDENCE:
                    </span>
                    <p style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)', color: '#93c5fd', marginTop: '3px' }}>
                      {finding.evidence || 'No direct evidence line identified.'}
                    </p>
                  </div>

                  {/* Expected Benchmark State */}
                  <div style={{
                    background: 'var(--bg-terminal)',
                    padding: '10px 12px',
                    borderRadius: 'var(--radius-xs)',
                    border: '1px solid var(--border-subtle)'
                  }}>
                    <span style={{ fontSize: '0.68rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                      CIS BENCHMARK EXPECTED STATE:
                    </span>
                    <p style={{ fontSize: '0.8rem', color: '#86efac', marginTop: '3px' }}>
                      {finding.expected || 'Standard security hardening condition.'}
                    </p>
                  </div>
                </div>

                {/* Remediation Recommendation */}
                {finding.recommendation && (
                  <div style={{ marginBottom: hasCliRemediation ? '12px' : '0', fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                    <strong style={{ color: 'var(--text-main)' }}>Recommendation: </strong>
                    {finding.recommendation}
                  </div>
                )}

                {/* Vendor CLI Remediation Commands */}
                {isFailed && hasCliRemediation && (
                  <div style={{
                    background: 'rgba(14, 165, 233, 0.04)',
                    border: '1px solid rgba(14, 165, 233, 0.25)',
                    borderRadius: 'var(--radius-xs)',
                    padding: '12px 14px',
                    marginTop: '10px'
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px' }}>
                      <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--cyan-hover)', display: 'flex', alignItems: 'center', gap: '6px', textTransform: 'uppercase' }}>
                        <Terminal size={13} />
                        CLI Remediation Syntax ({vendor?.toUpperCase()}):
                      </span>

                      <button
                        onClick={() => handleCopyCli(finding.rule_id, finding.cli_remediation)}
                        className="btn btn-outline-cyan"
                        style={{ padding: '2px 8px', fontSize: '0.7rem' }}
                        title="Copy CLI remediation syntax to clipboard"
                      >
                        {copiedRuleId === finding.rule_id ? (
                          <>
                            <Check size={12} /> Copied!
                          </>
                        ) : (
                          <>
                            <Copy size={12} /> Copy CLI
                          </>
                        )}
                      </button>
                    </div>

                    <pre style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.8rem',
                      color: '#a5f3fc',
                      margin: 0,
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-all',
                      background: 'var(--bg-terminal)',
                      padding: '8px 10px',
                      borderRadius: 'var(--radius-xs)',
                      border: '1px solid var(--border-subtle)'
                    }}>
                      {finding.cli_remediation}
                    </pre>
                  </div>
                )}

                {canSimulate && (
                  <button
                    type="button"
                    className="btn btn-outline-cyan"
                    onClick={() => runSimulation(finding.rule_id)}
                    disabled={simulatingRule !== null}
                    style={{ marginTop: '12px', padding: '7px 11px', fontSize: '0.78rem' }}
                  >
                    {simulatingRule === finding.rule_id ? 'Simulating…' : 'Simulate Remediation'}
                  </button>
                )}
                </details>
              </div>
            );
          })}
        </div>
      )}

      {(simulationError || simulation) && (
        <div className="simulation-panel" style={{ marginTop: '18px', padding: '22px 24px' }}>
          <div className="simulation-heading">
            <div><span className="simulation-kicker">SAFE REMEDIATION PREVIEW</span><h3>Remediation simulation</h3></div>
            <span className="simulation-safety"><ShieldAlert size={15} /> Original configuration unchanged</span>
          </div>
          <p className="simulation-intro">
            NetSure applies allowlisted changes to a temporary copy, then reruns the audit to verify the simulated outcome.
          </p>
          {simulationError && <p role="alert" style={{ color: '#fca5a5', marginBottom: '12px' }}>{simulationError}</p>}
          {simulation && (
            <>
              <div className="simulation-flow" aria-label="Before, simulated change, and after audit">
                <div className="simulation-state"><span>BEFORE</span><strong>{simulation.before.score}%</strong><small>{simulation.before.passed_rules} pass · {simulation.before.failed_rules} fail</small></div>
                <div className="simulation-arrow" aria-hidden="true">→</div>
                <div className="simulation-change"><span>SIMULATED CHANGE</span><strong>{simulation.applied.length} action{simulation.applied.length === 1 ? '' : 's'} applied</strong><small>Temporary configuration copy</small></div>
                <div className="simulation-arrow" aria-hidden="true">→</div>
                <div className="simulation-state simulation-after"><span>AFTER · RE-AUDIT</span><strong>{simulation.after.score}%</strong><small>{simulation.after.passed_rules} pass · {simulation.after.failed_rules} fail</small></div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '14px' }}>
                <div className="simulation-action-list">
                  <strong style={{ color: 'var(--text-main)' }}>Applied remediations</strong>
                  {simulation.applied.length ? simulation.applied.map(item => (
                    <p key={item.rule_id} style={{ color: 'var(--text-secondary)', fontSize: '0.82rem', marginTop: '6px' }}>
                      <code>{item.rule_id}</code>: {item.description}
                    </p>
                  )) : <p style={{ color: 'var(--text-muted)', fontSize: '0.82rem', marginTop: '6px' }}>None</p>}
                </div>
                <div className="simulation-action-list">
                  <strong style={{ color: 'var(--text-main)' }}>Skipped remediations</strong>
                  {simulation.skipped.length ? simulation.skipped.map(item => (
                    <p key={item.rule_id} style={{ color: 'var(--text-secondary)', fontSize: '0.82rem', marginTop: '6px' }}>
                      <code>{item.rule_id}</code>: {item.reason}
                    </p>
                  )) : <p style={{ color: 'var(--text-muted)', fontSize: '0.82rem', marginTop: '6px' }}>None</p>}
                </div>
              </div>
              <div className="simulation-diff" style={{ marginTop: '14px' }}>
                <strong style={{ color: 'var(--text-main)' }}>Unified configuration diff</strong>
                <pre style={{ whiteSpace: 'pre-wrap', overflowX: 'auto', background: 'var(--bg-terminal)', color: '#a5f3fc', padding: '12px', borderRadius: 'var(--radius-xs)', marginTop: '7px', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                  {simulation.config_diff || 'No configuration text changes.'}
                </pre>
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}
