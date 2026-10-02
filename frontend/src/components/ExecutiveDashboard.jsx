import React, { useState } from 'react';
import { ShieldCheck, ShieldAlert, Download, FileCode, Copy, Check, AlertTriangle, ArrowRight } from 'lucide-react';

export default function ExecutiveDashboard({ auditReport, onDownloadPdf, isGeneratingPdf, onViewHighRisk }) {
  const [copiedSummary, setCopiedSummary] = useState(false);
  if (!auditReport) return null;

  const { hostname, vendor, compliant, score, total_rules, passed_rules, failed_rules, unknown_rules, findings = [] } = auditReport;
  const criticalCount = findings.filter(f => f.severity === 'CRITICAL' && f.status === 'FAIL').length;
  const highCount = findings.filter(f => f.severity === 'HIGH' && f.status === 'FAIL').length;
  const mediumCount = findings.filter(f => f.severity === 'MEDIUM' && f.status === 'FAIL').length;
  const lowCount = findings.filter(f => f.severity === 'LOW' && f.status === 'FAIL').length;
  const hasHighRiskFindings = criticalCount + highCount > 0;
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
    const summaryText = `NetSure Audit Executive Summary (SIH26155)\n----------------------------------------\nDevice: ${hostname || 'Unknown'} (${vendor?.toUpperCase()})\nCompliance Score: ${score}%\nOverall Posture: ${compliant ? 'COMPLIANT' : 'NON-COMPLIANT'}\nTotal Controls: ${total_rules}\nPassed: ${passed_rules} | Failed: ${failed_rules} | Not Checked: ${unknown_rules}\nFailed Severities: Critical: ${criticalCount}, High: ${highCount}, Medium: ${mediumCount}, Low: ${lowCount}\nFramework: CIS Network Security Baseline\n`;
    navigator.clipboard.writeText(summaryText);
    setCopiedSummary(true);
    setTimeout(() => setCopiedSummary(false), 2500);
  };
  const scoreColor = score >= 80 ? 'var(--status-pass)' : score >= 50 ? 'var(--status-unknown)' : 'var(--status-fail)';
  const postureRating = score >= 80 ? 'Strong posture' : score >= 50 ? 'Improvement needed' : 'Immediate attention required';
  const severityItems = [
    ['Critical', criticalCount, 'var(--sev-critical)'], ['High', highCount, 'var(--sev-high)'],
    ['Medium', mediumCount, 'var(--sev-medium)'], ['Low', lowCount, 'var(--sev-low)']
  ];

  return (
    <section className="posture-section" aria-labelledby="posture-title">
      <div className="posture-heading">
        <div>
          <div className="posture-meta"><span>{vendor?.toUpperCase()}</span><span>{hostname || 'Device configuration'}</span><span>CIS Network Security Baseline</span></div>
          <h2 id="posture-title">Security assessment</h2>
          <p>Overall posture and control coverage from this configuration analysis.</p>
        </div>
        <div className="report-actions">
          <button type="button" onClick={handleCopySummary} className="btn btn-secondary" title="Copy plain text executive summary to clipboard" aria-label="Copy executive summary">
            {copiedSummary ? <><Check size={14} /> Copied</> : <><Copy size={14} /> Copy summary</>}
          </button>
          <button type="button" onClick={handleExportJson} className="btn btn-secondary" title="Download complete JSON audit payload"><FileCode size={14} /> Export JSON</button>
          <button type="button" onClick={onDownloadPdf} disabled={isGeneratingPdf} className="btn btn-primary" title="Generate and download official PDF Compliance Report">
            <Download size={15} /> {isGeneratingPdf ? 'Generating PDF…' : 'Download report'}
          </button>
        </div>
      </div>

      <div className="posture-panel">
        <div className="score-block" style={{ '--score-color': scoreColor }}>
          <div className="score-number">{score}<span>%</span></div>
          <div className="score-label">Security score</div>
          <div className={`posture-state ${compliant ? 'is-pass' : 'is-fail'}`}>
            {compliant ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
            {compliant ? 'Compliant' : 'Risks detected'}
          </div>
          <p>{postureRating}. {failed_rules > 0 ? `${failed_rules} control${failed_rules === 1 ? '' : 's'} need attention.` : 'No failed controls were identified.'}</p>
        </div>
        <div className="posture-data">
          <div className="control-counts" aria-label="Control results">
            <div className="control-count count-pass"><strong>{passed_rules}</strong><span>Pass</span></div>
            <div className="control-count count-fail"><strong>{failed_rules}</strong><span>Fail</span></div>
            <div className="control-count count-unknown"><strong>{unknown_rules}</strong><span>Not checked</span></div>
            <div className="control-count count-total"><strong>{total_rules}</strong><span>Total controls</span></div>
          </div>
          <div className="severity-summary">
            <div className="severity-heading-row">
              <div className="severity-title"><AlertTriangle size={15} /><span>Failed controls by severity</span></div>
              {hasHighRiskFindings && <button type="button" className="high-risk-link" onClick={onViewHighRisk}>View High-Risk Findings <ArrowRight size={14} /></button>}
            </div>
            <div className="severity-track" aria-label={`${criticalCount} critical, ${highCount} high, ${mediumCount} medium, ${lowCount} low severity findings`}>
              {severityItems.map(([label, count, color]) => count > 0 && <span key={label} style={{ width: `${failed_rules ? (count / failed_rules) * 100 : 0}%`, background: color }} title={`${label}: ${count}`} />)}
            </div>
            <div className="severity-legend">
              {severityItems.map(([label, count, color]) => <span key={label}><i style={{ background: color }} />{label} <b>{count}</b></span>)}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
