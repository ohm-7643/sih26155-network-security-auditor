import React, { useState, useEffect } from 'react';
import Header from './components/Header';
import VendorSelector from './components/VendorSelector';
import AuditWorkspace from './components/AuditWorkspace';
import ExecutiveDashboard from './components/ExecutiveDashboard';
import FindingsViewer from './components/FindingsViewer';
import AiAssistant from './components/AiAssistant';
import AuditHistoryDrawer from './components/AuditHistoryDrawer';

import { checkBackendHealth, auditVendor, generatePdfReport } from './services/api';

const HISTORY_STORAGE_KEY = 'netsure_audit_history';

export default function App() {
  const [selectedVendor, setSelectedVendor] = useState('cisco');
  const [file, setFile] = useState(null);
  const [fileContent, setFileContent] = useState('');

  const [isAuditing, setIsAuditing] = useState(false);
  const [auditReport, setAuditReport] = useState(null);
  const [error, setError] = useState(null);

  const [apiStatus, setApiStatus] = useState({ online: true, message: 'Checking backend status...' });
  const [isAiOpen, setIsAiOpen] = useState(false);
  const [isHistoryOpen, setIsHistoryOpen] = useState(false);
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);
  const [highRiskRequest, setHighRiskRequest] = useState(0);

  const [auditHistory, setAuditHistory] = useState(() => {
    try {
      const saved = localStorage.getItem(HISTORY_STORAGE_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch (e) {
      return [];
    }
  });

  // Check backend health on initial mount
  useEffect(() => {
    handleCheckHealth();
  }, []);

  const handleCheckHealth = async () => {
    const status = await checkBackendHealth();
    setApiStatus(status);
  };

  // Vendor selection handler
  const handleVendorSelect = (vendorId) => {
    setSelectedVendor(vendorId);
    setError(null);
  };

  // File selection handler
  const handleFileSelected = (selectedFile, textContent) => {
    setFile(selectedFile);
    setFileContent(textContent);
    setError(null);
  };

  // Clear file handler
  const handleClearFile = () => {
    setFile(null);
    setFileContent('');
    setAuditReport(null);
    setError(null);
  };

  // Save audit to history
  const recordAuditHistory = (report, currentVendor, currentFilename, currentContent) => {
    const newEntry = {
      id: `${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
      vendor: currentVendor,
      filename: currentFilename,
      report,
      content: currentContent
    };

    setAuditHistory((prev) => {
      const updated = [newEntry, ...prev.slice(0, 9)];
      try {
        localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(updated));
      } catch (e) {
        // LocalStorage quota or unavailable
      }
      return updated;
    });
  };

  // Clear history
  const handleClearHistory = () => {
    setAuditHistory([]);
    try {
      localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch (e) {}
  };

  // Restore audit from history
  const handleRestoreFromHistory = (report, histVendor, histFilename, histContent) => {
    setSelectedVendor(histVendor);
    setAuditReport(report);
    if (histContent) {
      const blob = new Blob([histContent], { type: 'text/plain' });
      const f = new File([blob], histFilename || `restored_${histVendor}.cfg`, { type: 'text/plain' });
      setFile(f);
      setFileContent(histContent);
    }
    setError(null);
  };

  // Run Security Compliance Audit
  const handleRunAudit = async () => {
    if (!file) return;

    setIsAuditing(true);
    setError(null);

    try {
      const report = await auditVendor(selectedVendor, file, file.name);
      setAuditReport(report);
      setApiStatus({ online: true, message: 'Backend connected.' });

      // Save to audit history
      recordAuditHistory(report, selectedVendor, file.name, fileContent);

      // Smooth scroll down to results
      setTimeout(() => {
        const resultsEl = document.getElementById('results-dashboard');
        if (resultsEl) {
          resultsEl.scrollIntoView({ behavior: 'smooth' });
        }
      }, 100);

    } catch (err) {
      setError(err.message || 'Audit execution failed. Please check backend connection.');
      setApiStatus({ online: false, message: 'Backend request failed.' });
    } finally {
      setIsAuditing(false);
    }
  };

  // Generate & Download PDF Report
  const handleDownloadPdf = async () => {
    if (!file || !auditReport) return;

    setIsGeneratingPdf(true);
    setError(null);

    try {
      const pdfBlob = await generatePdfReport(selectedVendor, file, file.name);
      
      const blobUrl = window.URL.createObjectURL(pdfBlob);
      const link = document.createElement('a');
      link.href = blobUrl;
      const hostname = auditReport.hostname || 'network-device';
      link.download = `${hostname}-compliance-report.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(blobUrl);
    } catch (err) {
      setError(`PDF Export Error: ${err.message}`);
    } finally {
      setIsGeneratingPdf(false);
    }
  };

  // Reset workflow
  const handleResetAudit = () => {
    setFile(null);
    setFileContent('');
    setAuditReport(null);
    setError(null);
  };

  const handleViewHighRisk = () => {
    setHighRiskRequest((request) => request + 1);
    setTimeout(() => {
      document.getElementById('audit-findings')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 0);
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Background SOC technical grid */}
      <div className="soc-grid-bg" />

      {/* Top Header */}
      <Header
        apiStatus={apiStatus}
        onCheckHealth={handleCheckHealth}
        onResetAudit={handleResetAudit}
        onOpenAiAssistant={() => setIsAiOpen(true)}
        onOpenHistory={() => setIsHistoryOpen(true)}
        historyCount={auditHistory.length}
        hasActiveResults={!!auditReport}
        selectedVendor={selectedVendor}
      />

      {/* Main Container */}
      <main style={{
        maxWidth: '1440px',
        width: '100%',
        margin: '0 auto',
        padding: '28px 24px',
        flex: 1,
        position: 'relative',
        zIndex: 1
      }}>
        <section className="product-intro" aria-label="Audit workflow">
          <div className="product-intro-copy">
            <span className="product-eyebrow">NETWORK SECURITY ASSURANCE</span>
            <h1>See every security gap. Fix it safely. Prove the result.</h1>
            <p>NetSure provides AI-assisted multi-vendor configuration analysis, compliance auditing, and safe remediation simulation—so teams can understand exposure and verify improvements with confidence.</p>
          </div>
          <ol className="workflow-steps">
            <li><span>01</span><strong>Select vendor</strong></li>
            <li><span>02</span><strong>Provide configuration</strong></li>
            <li><span>03</span><strong>Run security audit</strong></li>
          </ol>
        </section>
        {/* Step 1: Multi-Vendor Selection */}
        <VendorSelector
          selectedVendor={selectedVendor}
          onSelectVendor={handleVendorSelect}
        />

        {/* Step 2: Upload & Audit Workspace */}
        <AuditWorkspace
          selectedVendor={selectedVendor}
          file={file}
          fileContent={fileContent}
          onFileSelected={handleFileSelected}
          onClearFile={handleClearFile}
          onRunAudit={handleRunAudit}
          isAuditing={isAuditing}
          error={error}
        />

        {/* Step 3: Executive Results & Findings Dashboard */}
        {auditReport && (
          <div id="results-dashboard" style={{ scrollMarginTop: '80px' }}>
            <ExecutiveDashboard
              auditReport={auditReport}
              onDownloadPdf={handleDownloadPdf}
              isGeneratingPdf={isGeneratingPdf}
              onViewHighRisk={handleViewHighRisk}
            />

            <FindingsViewer
              findings={auditReport.findings || []}
              vendor={selectedVendor}
              configText={fileContent}
              highRiskRequest={highRiskRequest}
            />
          </div>
        )}
      </main>

      {/* AI Assistant Modal */}
      <AiAssistant
        isOpen={isAiOpen}
        onClose={() => setIsAiOpen(false)}
        fileContent={fileContent}
        selectedVendor={selectedVendor}
        auditReport={auditReport}
      />

      {/* Audit History Drawer */}
      <AuditHistoryDrawer
        isOpen={isHistoryOpen}
        onClose={() => setIsHistoryOpen(false)}
        history={auditHistory}
        onSelectAudit={handleRestoreFromHistory}
        onClearHistory={handleClearHistory}
      />

      {/* Enterprise Footer */}
      <footer style={{
        borderTop: '1px solid var(--border-subtle)',
        background: 'var(--bg-surface)',
        padding: '16px 24px',
        fontSize: '0.76rem',
        color: 'var(--text-subtle)',
        position: 'relative',
        zIndex: 1
      }}>
        <div style={{
          maxWidth: '1440px',
          margin: '0 auto',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px'
        }}>
          <div>
            <strong style={{ color: 'var(--text-secondary)' }}>NetSure</strong> — AI-Driven Multi-Vendor Network Security Compliance Auditor
            <span style={{ margin: '0 8px', opacity: 0.4 }}>|</span>
            <span>Smart India Hackathon • Problem ID <strong>SIH26155</strong></span>
          </div>
          <div>
            CIS Network Hardening Baseline • Cisco IOS • Juniper Junos • Arista EOS • Fortinet FortiOS
          </div>
        </div>
      </footer>
    </div>
  );
}
