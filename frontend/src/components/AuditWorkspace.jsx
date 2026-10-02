import React, { useState, useRef } from 'react';
import {
  Upload,
  FileText,
  Play,
  X,
  Zap,
  AlertCircle,
  FileCode,
  CheckCircle2,
  Edit3,
  ChevronDown,
  ChevronUp,
  FileCheck
} from 'lucide-react';
import { SAMPLE_CONFIGS } from '../data/sampleConfigs';

export default function AuditWorkspace({
  selectedVendor,
  file,
  fileContent,
  onFileSelected,
  onClearFile,
  onRunAudit,
  isAuditing,
  error
}) {
  const [isDragging, setIsDragging] = useState(false);
  const [inputMode, setInputMode] = useState('upload'); // 'upload' | 'editor'
  const [customText, setCustomText] = useState('');
  const [previewCollapsed, setPreviewCollapsed] = useState(false);
  const [clientValidationWarning, setClientValidationWarning] = useState(null);
  const fileInputRef = useRef(null);

  // Filter sample presets for current selected vendor
  const vendorSamples = SAMPLE_CONFIGS.filter(
    (s) => s.vendor.toLowerCase() === selectedVendor.toLowerCase()
  );

  const getValidExtensions = (vendor) => {
    const v = vendor.toLowerCase();
    if (v === 'juniper' || v === 'fortinet') return ['.conf', '.txt'];
    return ['.cfg', '.txt'];
  };

  const validateFileExtension = (filename, vendor) => {
    const allowed = getValidExtensions(vendor);
    const lowerName = filename.toLowerCase();
    const isValid = allowed.some((ext) => lowerName.endsWith(ext));
    if (!isValid) {
      return `${vendor.toUpperCase()} requires file extension ${allowed.join(' or ')}.`;
    }
    return null;
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const droppedFile = e.dataTransfer.files[0];
      processFile(droppedFile);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      processFile(e.target.files[0]);
    }
  };

  const processFile = (uploadedFile) => {
    const warning = validateFileExtension(uploadedFile.name, selectedVendor);
    setClientValidationWarning(warning);

    const reader = new FileReader();
    reader.onload = (event) => {
      onFileSelected(uploadedFile, event.target.result);
      setCustomText(event.target.result);
    };
    reader.readAsText(uploadedFile);
  };

  const handleLoadSample = (sample) => {
    setClientValidationWarning(null);
    const sampleBlob = new Blob([sample.content], { type: 'text/plain' });
    const sampleFile = new File([sampleBlob], sample.filename, { type: 'text/plain' });
    onFileSelected(sampleFile, sample.content);
    setCustomText(sample.content);
  };

  const handleCustomTextAudit = () => {
    if (!customText.trim()) return;
    const ext = getValidExtensions(selectedVendor)[0];
    const dummyName = `custom_${selectedVendor}_config${ext}`;
    const blob = new Blob([customText], { type: 'text/plain' });
    const customFile = new File([blob], dummyName, { type: 'text/plain' });
    onFileSelected(customFile, customText);
    onRunAudit();
  };

  const linesCount = (fileContent || customText || '').split('\n').length;

  return (
    <section style={{ marginBottom: '32px' }}>
      {/* Step Header */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        marginBottom: '14px',
        flexWrap: 'wrap',
        gap: '12px'
      }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className="step-number">02</span>
            <h2 style={{ fontSize: '1.05rem', fontWeight: '700', color: 'var(--text-main)' }}>
              Provide configuration
            </h2>
          </div>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginTop: '2px', marginLeft: '32px' }}>
            Upload raw device configurations, paste running configs, or select pre-loaded hackathon benchmark samples
          </p>
        </div>

        {/* Input Mode Selector Tabs */}
        <div className="input-mode-switch" style={{
          display: 'flex',
          background: 'var(--bg-app)',
          padding: '3px',
          borderRadius: 'var(--radius-sm)',
          border: '1px solid var(--border-subtle)'
        }}>
          <button
            type="button"
            className={`input-mode-option ${inputMode === 'upload' ? 'is-active' : ''}`}
            onClick={() => setInputMode('upload')}
            style={{
              padding: '5px 12px',
              borderRadius: 'var(--radius-xs)',
              fontSize: '0.78rem',
              fontWeight: '600',
              border: 'none',
              background: inputMode === 'upload' ? 'var(--bg-surface-elevated)' : 'transparent',
              color: inputMode === 'upload' ? 'var(--text-main)' : 'var(--text-muted)',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px'
            }}
          >
            <Upload size={13} />
            Upload config
          </button>
          <button
            type="button"
            className={`input-mode-option ${inputMode === 'editor' ? 'is-active' : ''}`}
            onClick={() => setInputMode('editor')}
            style={{
              padding: '5px 12px',
              borderRadius: 'var(--radius-xs)',
              fontSize: '0.78rem',
              fontWeight: '600',
              border: 'none',
              background: inputMode === 'editor' ? 'var(--bg-surface-elevated)' : 'transparent',
              color: inputMode === 'editor' ? 'var(--text-main)' : 'var(--text-muted)',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px'
            }}
          >
            <Edit3 size={13} />
            Paste config
          </button>
        </div>
      </div>

      {/* Preset Hackathon Sample Loader Bar */}
      <div className="sec-card preset-strip" style={{
        background: 'rgba(14, 165, 233, 0.04)',
        borderColor: 'rgba(14, 165, 233, 0.2)',
        padding: '12px 16px',
        marginBottom: '16px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '12px'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Zap size={16} style={{ color: 'var(--cyan-primary)' }} />
          <span style={{ fontSize: '0.8rem', fontWeight: '700', color: 'var(--text-main)' }}>
            DEMO PRESETS ({selectedVendor.toUpperCase()}):
          </span>
          <span style={{ fontSize: '0.74rem', color: 'var(--text-subtle)' }}>
            Click to load test configuration instantly for evaluation
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {vendorSamples.map((sample) => {
            const isCurrentlyLoaded = file?.name === sample.filename;
            const isSecure = sample.badgeType === 'pass';

            return (
              <button
                key={sample.id}
                onClick={() => handleLoadSample(sample)}
                className="btn btn-secondary"
                style={{
                  fontSize: '0.76rem',
                  padding: '5px 12px',
                  background: isCurrentlyLoaded ? 'rgba(14, 165, 233, 0.15)' : 'var(--bg-app)',
                  borderColor: isCurrentlyLoaded ? 'var(--cyan-primary)' : 'var(--border-subtle)',
                  color: isCurrentlyLoaded ? 'var(--cyan-hover)' : 'var(--text-secondary)'
                }}
              >
                <FileCode size={13} style={{ color: isSecure ? 'var(--status-pass)' : 'var(--status-fail)' }} />
                <span>{sample.title}</span>
                <span className={`badge ${isSecure ? 'badge-pass' : 'badge-fail'}`} style={{ fontSize: '0.62rem', padding: '1px 5px' }}>
                  {sample.badge}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Client Validation Warning */}
      {clientValidationWarning && (
        <div style={{
          marginBottom: '16px',
          padding: '10px 14px',
          borderRadius: 'var(--radius-sm)',
          background: 'var(--status-unknown-bg)',
          border: '1px solid var(--status-unknown-border)',
          color: '#fef08a',
          fontSize: '0.8rem',
          display: 'flex',
          alignItems: 'center',
          gap: '8px'
        }}>
          <AlertCircle size={16} style={{ flexShrink: 0 }} />
          <span>{clientValidationWarning}</span>
        </div>
      )}

      {/* Main Workspace Area */}
      {inputMode === 'upload' ? (
        <div style={{
          display: 'grid',
          gridTemplateColumns: fileContent ? '1fr 1.3fr' : '1fr',
          gap: '16px',
          alignItems: 'stretch'
        }}>
          {/* Drag & Drop Upload Zone */}
          <div
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            onClick={() => !file && fileInputRef.current?.click()}
            onKeyDown={(event) => {
              if (!file && (event.key === 'Enter' || event.key === ' ')) {
                event.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            role={!file ? 'button' : undefined}
            tabIndex={!file ? 0 : undefined}
            aria-label={!file ? `Upload ${selectedVendor} configuration file` : undefined}
            className="sec-card upload-dropzone"
            style={{
              padding: file ? '20px' : '36px 20px',
              textAlign: 'center',
              cursor: file ? 'default' : 'pointer',
              borderStyle: isDragging ? 'dashed' : 'solid',
              borderColor: isDragging
                ? 'var(--cyan-primary)'
                : file
                ? 'var(--status-pass-border)'
                : 'var(--border-subtle)',
              background: isDragging
                ? 'rgba(14, 165, 233, 0.08)'
                : file
                ? 'var(--bg-surface-card)'
                : 'var(--bg-surface-alt)',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              minHeight: '230px'
            }}
          >
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              accept=".cfg,.conf,.txt"
              style={{ display: 'none' }}
            />

            {!file ? (
              <>
                <div style={{
                  width: '50px',
                  height: '50px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'rgba(14, 165, 233, 0.1)',
                  border: '1px solid rgba(14, 165, 233, 0.25)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: 'var(--cyan-primary)',
                  marginBottom: '14px'
                }}>
                  <Upload size={24} />
                </div>

                <h3 style={{ fontSize: '0.95rem', fontWeight: '700', color: 'var(--text-main)', marginBottom: '4px' }}>
                  Upload Device Running Configuration
                </h3>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '16px' }}>
                  Drag & drop file here or click to browse system ({getValidExtensions(selectedVendor).join(', ')})
                </p>

                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span className="badge" style={{ background: 'var(--bg-app)', color: 'var(--text-subtle)', border: '1px solid var(--border-subtle)' }}>
                    UTF-8 ENCODED
                  </span>
                  <span className="badge" style={{ background: 'var(--bg-app)', color: 'var(--text-subtle)', border: '1px solid var(--border-subtle)' }}>
                    MAX 5 MB
                  </span>
                </div>
              </>
            ) : (
              <div style={{ width: '100%', textAlign: 'left' }}>
                <div style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  paddingBottom: '14px',
                  borderBottom: '1px solid var(--border-subtle)',
                  marginBottom: '14px'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                    <div style={{
                      width: '36px',
                      height: '36px',
                      borderRadius: 'var(--radius-xs)',
                      background: 'var(--status-pass-bg)',
                      border: '1px solid var(--status-pass-border)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: 'var(--status-pass)'
                    }}>
                      <FileCheck size={20} />
                    </div>
                    <div>
                      <h4 style={{ fontSize: '0.92rem', fontWeight: '700', color: 'var(--text-main)' }}>
                        {file.name}
                      </h4>
                      <p style={{ fontSize: '0.74rem', color: 'var(--text-subtle)' }}>
                        {(file.size / 1024).toFixed(2)} KB • {linesCount} Lines • Target: {selectedVendor.toUpperCase()}
                      </p>
                    </div>
                  </div>

                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onClearFile();
                      setClientValidationWarning(null);
                    }}
                    className="btn btn-secondary"
                    style={{ padding: '5px 10px', fontSize: '0.74rem', color: '#fca5a5' }}
                    title="Remove file"
                  >
                    <X size={13} /> Clear
                  </button>
                </div>

                {/* Run Audit CTA */}
                <button
                  onClick={onRunAudit}
                  disabled={isAuditing}
                  className="btn btn-primary"
                  style={{ width: '100%', padding: '12px', fontSize: '0.92rem' }}
                >
                  {isAuditing ? (
                    <>
                      <div className="animate-spin" style={{
                        width: '16px',
                        height: '16px',
                        border: '2px solid rgba(255,255,255,0.3)',
                        borderTopColor: '#ffffff',
                        borderRadius: '50%'
                      }} />
                      <span>Auditing Security Controls...</span>
                    </>
                  ) : (
                    <>
                      <Play size={16} fill="currentColor" />
                      <span>Run Security Audit</span>
                    </>
                  )}
                </button>
              </div>
            )}
          </div>

          {/* Configuration Code Preview Panel */}
          {fileContent && (
            <div className="sec-card" style={{ padding: '16px', display: 'flex', flexDirection: 'column' }}>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                marginBottom: '10px',
                paddingBottom: '8px',
                borderBottom: '1px solid var(--border-subtle)'
              }}>
                <span style={{ fontSize: '0.8rem', fontWeight: '700', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <FileText size={14} style={{ color: 'var(--cyan-primary)' }} />
                  Configuration Code Preview
                </span>

                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-subtle)', fontFamily: 'var(--font-mono)' }}>
                    {linesCount} lines
                  </span>
                  <button
                    onClick={() => setPreviewCollapsed(!previewCollapsed)}
                    style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}
                    title={previewCollapsed ? 'Expand preview' : 'Collapse preview'}
                  >
                    {previewCollapsed ? <ChevronDown size={16} /> : <ChevronUp size={16} />}
                  </button>
                </div>
              </div>

              {!previewCollapsed && (
                <div className="terminal-block" style={{ flex: 1, maxHeight: '200px', overflowY: 'auto' }}>
                  {fileContent.split('\n').map((line, idx) => (
                    <div key={idx} style={{ display: 'flex', gap: '10px' }}>
                      <span style={{ color: 'var(--text-subtle)', userSelect: 'none', minWidth: '28px', textAlign: 'right' }}>
                        {idx + 1}
                      </span>
                      <span style={{ color: line.trim().startsWith('!') || line.trim().startsWith('#') ? 'var(--text-subtle)' : '#e2e8f0' }}>
                        {line || ' '}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        /* Direct Editor / Paste Mode */
        <div className="sec-card" style={{ padding: '20px' }}>
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: '12px'
          }}>
            <div>
              <h3 style={{ fontSize: '0.92rem', fontWeight: '700', color: 'var(--text-main)' }}>
                Direct Running Configuration Editor ({selectedVendor.toUpperCase()})
              </h3>
              <p style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                Paste raw CLI configuration text directly to audit without creating local files
              </p>
            </div>

            <button
              onClick={handleCustomTextAudit}
              disabled={isAuditing || !customText.trim()}
              className="btn btn-primary"
              style={{ padding: '8px 16px', fontSize: '0.84rem' }}
            >
              {isAuditing ? (
                <>
                  <div className="animate-spin" style={{
                    width: '14px',
                    height: '14px',
                    border: '2px solid rgba(255,255,255,0.3)',
                    borderTopColor: '#ffffff',
                    borderRadius: '50%'
                  }} />
                  <span>Auditing...</span>
                </>
              ) : (
                <>
                  <Play size={14} fill="currentColor" />
                  <span>Run Security Audit</span>
                </>
              )}
            </button>
          </div>

          <textarea
            value={customText}
            onChange={(e) => setCustomText(e.target.value)}
            placeholder={`Paste ${selectedVendor.toUpperCase()} device configuration here...\n\nExample:\nhostname CORE-RTR-01\nip ssh version 2\nline vty 0 4\n transport input ssh`}
            rows={10}
            style={{
              width: '100%',
              background: 'var(--bg-terminal)',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-sm)',
              padding: '12px',
              fontFamily: 'var(--font-mono)',
              fontSize: '0.82rem',
              color: '#e2e8f0',
              outline: 'none',
              resize: 'vertical'
            }}
          />
        </div>
      )}

      {/* Audit Progress Bar / State */}
      {isAuditing && (
        <div className="sec-card" style={{
          marginTop: '16px',
          padding: '18px 22px',
          borderLeft: '4px solid var(--cyan-primary)',
          background: 'linear-gradient(90deg, rgba(14, 165, 233, 0.08) 0%, transparent 100%)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <div className="animate-spin" style={{
                width: '16px',
                height: '16px',
                border: '2px solid var(--cyan-primary)',
                borderTopColor: 'transparent',
                borderRadius: '50%'
              }} />
              <span style={{ fontSize: '0.88rem', fontWeight: '700', color: 'var(--cyan-hover)' }}>
                Parsing Network AST & Benchmarking Against CIS Baseline...
              </span>
            </div>
            <span style={{ fontSize: '0.74rem', color: 'var(--text-subtle)', fontFamily: 'var(--font-mono)' }}>
              TARGET: {selectedVendor.toUpperCase()}
            </span>
          </div>
          <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
            Evaluating SSH protocol version, Telnet disablement, line vty access controls, AAA authentication, syslog targets, SNMP security, and unused legacy services.
          </p>
        </div>
      )}

      {/* Error Alert Display */}
      {error && (
        <div style={{
          marginTop: '16px',
          padding: '14px 18px',
          borderRadius: 'var(--radius-sm)',
          background: 'var(--status-fail-bg)',
          border: '1px solid var(--status-fail-border)',
          color: '#fca5a5',
          display: 'flex',
          alignItems: 'flex-start',
          gap: '12px',
          fontSize: '0.85rem'
        }}>
          <AlertCircle size={20} style={{ flexShrink: 0, marginTop: '2px' }} />
          <div>
            <strong style={{ display: 'block', fontWeight: '700', marginBottom: '2px' }}>
              Audit Execution Error:
            </strong>
            <span>{error}</span>
          </div>
        </div>
      )}
    </section>
  );
}
