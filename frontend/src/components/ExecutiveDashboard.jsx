import React, { useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Download,
  FileCode,
  Copy,
  Check,
  Calendar,
  Server,
  Layers,
  AlertTriangle
} from 'lucide-react';

export default function ExecutiveDashboard({
  auditReport,
  onDownloadPdf,
  isGeneratingPdf
}) {
  const [copiedSummary, setCopiedSummary] = useState(false);

  if (!auditReport) return null;

  const {
    hostname,
    vendor,
    compliant,
    score,
    total_rules,
    passed_rules,
    failed_rules,
    unknown_rules,
    findings = []
  } = auditReport;

  // Severity counts for failed rules
  const criticalCount = findings.filter(f => f.severity === 'CRITICAL' && f.status === 'FAIL').length;
  const highCount = findings.filter(f => f.severity === 'HIGH' && f.status === 'FAIL').length;
  const mediumCount = findings.filter(f => f.severity === 'MEDIUM' && f.status === 'FAIL').length;
  const lowCount = findings.filter(f => f.severity === 'LOW' && f.status === 'FAIL').length;

  const handleExportJson = () => {
    const jsonString = `data:text/json;charset=utf-8,${encodeURIComponent(JSON.stringify(auditReport, null, 2))}`;
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', jsonString);
    downloadAnchor.setAttribute('download', `${hostname || 'device'}-audit-report.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleCopySummary = () => {
    const summaryText = `NetSure Audit Executive Summary (SIH26155)
----------------------------------------
Device: ${hostname || 'Unknown'} (${vendor?.toUpperCase()})
Compliance Score: ${score}%
Overall Posture: ${compliant ? 'COMPLIANT' : 'NON-COMPLIANT'}
Total Controls: ${total_rules}
Passed: ${passed_rules} | Failed: ${failed_rules} | Not Checked: ${unknown_rules}
Failed Severities: Critical: ${criticalCount}, High: ${highCount}, Medium: ${mediumCount}, Low: ${lowCount}
Framework: CIS Network Security Baseline
`;
    navigator.clipboard.writeText(summaryText);
    setCopiedSummary(true);
    setTimeout(() => setCopiedSummary(false), 2500);
  };

  // Score color determinations
  const scoreColor = score >= 80 ? 'var(--status-pass)' : score >= 50 ? 'var(--status-unknown)' : 'var(--status-fail)';
  const postureRating = score >= 80 ? 'HIGH POSTURE' : score >= 50 ? 'MODERATE RISK' : 'CRITICAL RISKS';

  return (
    <section style={{ marginBottom: '32px' }}>
      {/* Executive Header Bar */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '16px',
        marginBottom: '18px'
      }}>
        <div>
          {/* Posture & Device Info Badges */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '6px' }}>
            <span className={`badge ${compliant ? 'badge-pass' : 'badge-fail'}`} style={{ fontSize: '0.78rem', padding: '4px 10px' }}>
              {compliant ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />}
              {compliant ? 'SECURE / COMPLIANT' : 'NON-COMPLIANT / RISKS DETECTED'}
            </span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-subtle)' }}>•</span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
              HOST: <strong style={{ color: 'var(--text-main)' }}>{hostname || 'device-config'}</strong>
            </span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-subtle)' }}>•</span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              VENDOR: <strong style={{ color: 'var(--cyan-hover)' }}>{vendor?.toUpperCase()}</strong>
            </span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-subtle)' }}>•</span>

            <span style={{ fontSize: '0.8rem', color: 'var(--text-subtle)' }}>
              CIS Network Security Baseline
            </span>
          </div>

          <h2 style={{ fontSize: '1.25rem', fontWeight: '800', color: 'var(--text-main)', letterSpacing: '-0.01em' }}>
            Executive Audit Dashboard & Security Posture
          </h2>
        </div>

        {/* Action Controls */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <button
            onClick={handleCopySummary}
            className="btn btn-secondary"
            style={{ fontSize: '0.8rem', padding: '8px 12px' }}
            title="Copy plain text executive summary to clipboard"
          >
            {copiedSummary ? <><Check size={14} color="var(--status-pass)" /> Copied Summary</> : <><Copy size={14} /> Copy Summary</>}
          </button>

          <button
            onClick={handleExportJson}
            className="btn btn-secondary"
            style={{ fontSize: '0.8rem', padding: '8px 12px' }}
            title="Download complete JSON audit payload"
          >
            <FileCode size={14} />
            Export JSON
          </button>

          <button
            onClick={onDownloadPdf}
            disabled={isGeneratingPdf}
            className="btn btn-primary"
            style={{ fontSize: '0.82rem', padding: '8px 16px' }}
            title="Generate and download official PDF Compliance Report"
          >
            {isGeneratingPdf ? (
              <>
                <div className="animate-spin" style={{
                  width: '14px',
                  height: '14px',
                  border: '2px solid rgba(255,255,255,0.3)',
                  borderTopColor: '#ffffff',
                  borderRadius: '50%'
                }} />
                Generating PDF...
              </>
            ) : (
              <>
                <Download size={15} />
                Download PDF Report
              </>
            )}
          </button>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
        gap: '14px',
        marginBottom: '16px'
      }}>
        {/* Compliance Score Gauge Card */}
        <div className="sec-card" style={{
          padding: '18px 20px',
          display: 'flex',
          alignItems: 'center',
          gap: '16px',
          background: 'linear-gradient(145deg, var(--bg-surface-card) 0%, rgba(14, 165, 233, 0.05) 100%)',
          borderColor: scoreColor
        }}>
          {/* Radial visual ring */}
          <div style={{
            position: 'relative',
            width: '74px',
            height: '74px',
            borderRadius: '50%',
            background: `conic-gradient(${scoreColor} ${score}%, rgba(255,255,255,0.06) 0%)`,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0
          }}>
            <div style={{
              width: '58px',
              height: '58px',
              borderRadius: '50%',
              background: 'var(--bg-app)',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center'
            }}>
              <span style={{ fontSize: '1.15rem', fontWeight: '800', lineHeight: 1, color: 'var(--text-main)' }}>
                {score}%
              </span>
              <span style={{ fontSize: '0.58rem', color: 'var(--text-subtle)', marginTop: '2px', fontWeight: '700' }}>
                SCORE
              </span>
            </div>
          </div>

          <div>
            <span style={{ fontSize: '0.7rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              COMPLIANCE SCORE
            </span>
            <div style={{
              fontSize: '1rem',
              fontWeight: '800',
              color: scoreColor,
              margin: '2px 0 2px 0'
            }}>
              {postureRating}
            </div>
            <p style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              CIS Hardening Standard
            </p>
          </div>
        </div>

        {/* Total Controls */}
        <div className="sec-card" style={{ padding: '18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--text-subtle)', textTransform: 'uppercase' }}>
              TOTAL CONTROLS
            </span>
            <Layers size={16} style={{ color: 'var(--cyan-primary)' }} />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: '800', color: 'var(--text-main)', lineHeight: 1 }}>
            {total_rules}
          </div>
          <p style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
            Security Rules Evaluated
          </p>
        </div>

        {/* Passed Controls */}
        <div className="sec-card" style={{ padding: '18px', borderColor: 'var(--status-pass-border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--status-pass)', textTransform: 'uppercase' }}>
              PASSED
            </span>
            <CheckCircle2 size={16} style={{ color: 'var(--status-pass)' }} />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: '800', color: 'var(--status-pass)', lineHeight: 1 }}>
            {passed_rules}
          </div>
          <p style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
            Compliant Security Settings
          </p>
        </div>

        {/* Failed Controls */}
        <div className="sec-card" style={{ padding: '18px', borderColor: 'var(--status-fail-border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--status-fail)', textTransform: 'uppercase' }}>
              FAILED
            </span>
            <XCircle size={16} style={{ color: 'var(--status-fail)' }} />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: '800', color: 'var(--status-fail)', lineHeight: 1 }}>
            {failed_rules}
          </div>
          <p style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
            Vulnerabilities & Hardening Gaps
          </p>
        </div>

        {/* Not Checked */}
        <div className="sec-card" style={{ padding: '18px', borderColor: 'var(--status-unknown-border)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ fontSize: '0.72rem', fontWeight: '700', color: 'var(--status-unknown)', textTransform: 'uppercase' }}>
              NOT CHECKED
            </span>
            <HelpCircle size={16} style={{ color: 'var(--status-unknown)' }} />
          </div>
          <div style={{ fontSize: '1.75rem', fontWeight: '800', color: 'var(--status-unknown)', lineHeight: 1 }}>
            {unknown_rules}
          </div>
          <p style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '6px' }}>
            Controls without enough parser evidence
          </p>
        </div>
      </div>

      {/* Severity Breakdown Bar Card */}
      <div className="sec-card" style={{ padding: '14px 18px' }}>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '12px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertTriangle size={15} style={{ color: 'var(--sev-high)' }} />
            <span style={{ fontSize: '0.76rem', fontWeight: '700', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
              Failed Controls Severity Distribution:
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <span className="badge badge-critical">CRITICAL: {criticalCount}</span>
            <span className="badge badge-high">HIGH: {highCount}</span>
            <span className="badge badge-medium">MEDIUM: {mediumCount}</span>
            <span className="badge badge-low">LOW: {lowCount}</span>
          </div>
        </div>

        {/* Visual Stacked Proportional Bar */}
        {failed_rules > 0 && (
          <div style={{
            marginTop: '10px',
            height: '6px',
            width: '100%',
            background: 'var(--bg-app)',
            borderRadius: 'var(--radius-full)',
            overflow: 'hidden',
            display: 'flex'
          }}>
            {criticalCount > 0 && (
              <div
                style={{
                  width: `${(criticalCount / failed_rules) * 100}%`,
                  background: 'var(--sev-critical)'
                }}
                title={`Critical: ${criticalCount}`}
              />
            )}
            {highCount > 0 && (
              <div
                style={{
                  width: `${(highCount / failed_rules) * 100}%`,
                  background: 'var(--sev-high)'
                }}
                title={`High: ${highCount}`}
              />
            )}
            {mediumCount > 0 && (
              <div
                style={{
                  width: `${(mediumCount / failed_rules) * 100}%`,
                  background: 'var(--sev-medium)'
                }}
                title={`Medium: ${mediumCount}`}
              />
            )}
            {lowCount > 0 && (
              <div
                style={{
                  width: `${(lowCount / failed_rules) * 100}%`,
                  background: 'var(--sev-low)'
                }}
                title={`Low: ${lowCount}`}
              />
            )}
          </div>
        )}
      </div>
    </section>
  );
}
