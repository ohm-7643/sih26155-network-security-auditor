# NetSure — Multi-Vendor Network Security Compliance Auditor (SIH26155)

**NetSure** is an enterprise-grade cybersecurity compliance platform developed for Smart India Hackathon (Problem ID: **SIH26155**). It provides automated, deterministic AST parsing and security benchmark auditing for multi-vendor network device configurations (Cisco IOS, Juniper Junos, Arista EOS, and Fortinet FortiOS).

---

## Key Features

1. **Multi-Vendor Configuration Parsing**:
   - **Cisco IOS**: Line vty transport restrictions, SSHv2, AAA authentication, remote logging, ACLs, SNMP hardening.
   - **Juniper Junos**: System services (SSH/Telnet), remote syslog host targets, management access controls.
   - **Arista EOS**: EOS management SSH directives, transport input restrictions, centralized logging.
   - **Fortinet FortiOS**: System global admin ports, HTTPS management, SNMP communities, and firewall policies.

2. **CIS Network Security Baseline Compliance Engine**:
   - 15 comprehensive security baseline controls evaluated per configuration.
   - API rule statuses: `PASS` (compliant), `FAIL` (non-compliant gap), and `UNKNOWN` (manual review required). The API keeps `UNKNOWN` for compatibility; the UI and PDF display this state as `NOT CHECKED`.
   - Compliance scoring: `(Passed Rules / Applicable Rules) * 100`; `UNKNOWN` findings are excluded from the score denominator.
   - Severity categorization: `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW`.

3. **Vendor-Specific CLI Remediation Guidance**:
   - Vendor-aware copyable CLI command blocks for immediate remediation of failed controls.

4. **Official PDF Compliance Report Generation**:
   - Automated server-side generation of executive PDF compliance reports via ReportLab.

5. **AI-Assisted Syntax Interpretation & Active Learning**:
   - Local explainable classifier identifying security signals across 6 categories (`SSH`, `Authentication`, `Logging`, `ACL`, `Session Timeout`, `Other`).
   - Active learning capability allowing security administrators to confirm or correct syntax categories, persisting mappings into `learned_mappings.json` for 100% confidence future recognition.

6. **Audit Session History**:
   - Client-side session tracking and fast restoration of previously executed audits.

---

## Architecture & API Contract

### Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Backend health check |
| `POST` | `/audit/cisco` | Audit Cisco IOS `.cfg` / `.txt` configuration |
| `POST` | `/audit/juniper` | Audit Juniper Junos `.conf` / `.txt` configuration |
| `POST` | `/audit/arista` | Audit Arista EOS `.cfg` / `.txt` configuration |
| `POST` | `/audit/fortinet` | Audit Fortinet FortiOS `.conf` / `.txt` configuration |
| `POST` | `/audit/{vendor}/pdf` | Generate and download official PDF Compliance Report |
| `POST` | `/ai/interpret` | Explainable AI classification of unknown configuration syntax |
| `POST` | `/ai/learn` | Administrator active learning to persist confirmed category mappings |
| `GET` | `/app` | Embedded production static frontend distribution |

---

## Quick Start Guide

### 1. Backend Server Setup

```bash
# Navigate to repository root
cd /path/to/sih26155-network-security-auditor

# Activate Python virtual environment
source backend/venv/bin/activate

# Install dependencies (if not already installed)
pip install -r backend/requirements.txt

# Run backend API server
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000
```

### 2. Frontend Development Server

```bash
# In a separate terminal, navigate to frontend directory
cd frontend

# Install npm dependencies
npm install

# Start Vite development server
npm run dev
```

Open **`http://localhost:3000`** in your browser to access the NetSure dashboard.

---

## Live Demo Workflow for SIH Judges

1. **Select Vendor**: Choose from **Cisco IOS**, **Juniper Junos**, **Arista EOS**, or **Fortinet**.
2. **Ingest Configuration**:
   - Click one of the quick **Demo Presets** (e.g. *Cisco IOS Hardened Core* or *Cisco IOS Vulnerable Router*).
   - Alternatively, drag & drop your own `.cfg` / `.conf` file or paste into the **Direct Config Editor**.
3. **Execute Audit**: Click **Run Security Compliance Audit**.
4. **Inspect Executive Posture**:
   - Review overall compliance score, total checks (15), passed, failed, and review counts.
   - Review failed controls severity distribution (Critical, High, Medium, Low).
5. **Download PDF Report**: Click **Download PDF Report** to export an official audit document.
6. **Detailed Findings & Remediation**:
   - Filter findings by severity or status tabs.
   - Use the live search bar to search for specific rules like `NET-SSH-001`.
   - Click **Copy CLI** on any failed finding to copy the vendor-specific remediation commands.
7. **AI Configuration Assistant**:
   - Click **AI Assistant** in the header.
   - Click a sample prompt (e.g., `no service finger` or `set system services ssh`).
   - View explainable signals, reasoning, and confidence.
   - Select a confirmed category and click **Confirm & Save Mapping** to showcase active learning.
8. **Audit Session History**:
   - Click **History** in the top navigation bar to review or restore previous audit snapshots from this session.

---

## Test Suite Execution

To run the backend test suite:

```bash
./backend/venv/bin/pytest tests/
```
All 15 automated test cases validate input file extensions, UTF-8 encoding, JSON response contracts, vendor audit logic, and PDF generation.
