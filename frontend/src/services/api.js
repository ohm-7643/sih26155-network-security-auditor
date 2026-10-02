/**
 * NetSure Backend API Client
 * Interacts with FastAPI compliance auditor backend (SIH26155)
 */

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

/**
 * Check backend connection status
 */
export async function checkBackendHealth() {
  try {
    const response = await fetch(`${API_BASE_URL}/`, {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
    });
    if (response.ok) {
      const data = await response.json();
      return { online: true, message: data.message || 'SIH26155 Backend Running' };
    }
    return { online: false, message: `Server error: ${response.status}` };
  } catch (err) {
    return {
      online: false,
      message: 'Backend unreachable on port 8000. Start backend server with uvicorn main:app --reload.',
    };
  }
}

/**
 * Audit network configuration for a given vendor
 * @param {string} vendor - 'cisco', 'juniper', 'arista', or 'fortinet'
 * @param {File|Blob} file - The configuration file blob/file
 * @param {string} filename - Filename with extension
 */
export async function auditVendor(vendor, file, filename) {
  const v = vendor.toLowerCase();
  const defaultExt = (v === 'juniper' || v === 'fortinet') ? '.conf' : '.cfg';
  let safeFilename = filename || `config${defaultExt}`;
  
  // Ensure the filename has a valid extension for the backend
  if (!safeFilename.includes('.')) {
    safeFilename += defaultExt;
  }

  const formData = new FormData();
  const fileToUpload = file instanceof File
    ? file
    : new File([file], safeFilename, { type: 'text/plain' });

  formData.append('file', fileToUpload);

  const endpoint = `${API_BASE_URL}/audit/${v}`;
  
  const response = await fetch(endpoint, {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    let errorDetail = 'Audit execution failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}: ${response.statusText}`;
    }
    throw new Error(errorDetail);
  }

  return await response.json();
}

/**
 * Generate PDF Compliance Report
 * @param {string} vendor - 'cisco', 'juniper', 'arista', or 'fortinet'
 * @param {File|Blob} file - The configuration file blob/file
 * @param {string} filename - Filename with extension
 */
export async function generatePdfReport(vendor, file, filename) {
  const v = vendor.toLowerCase();
  const defaultExt = (v === 'juniper' || v === 'fortinet') ? '.conf' : '.cfg';
  let safeFilename = filename || `config${defaultExt}`;

  if (!safeFilename.includes('.')) {
    safeFilename += defaultExt;
  }

  const formData = new FormData();
  const fileToUpload = file instanceof File
    ? file
    : new File([file], safeFilename, { type: 'text/plain' });

  formData.append('file', fileToUpload);

  const endpoint = `${API_BASE_URL}/audit/${v}/pdf`;

  const response = await fetch(endpoint, {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    let errorDetail = 'PDF generation failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}`;
    }
    throw new Error(errorDetail);
  }

  return await response.blob();
}

/**
 * AI-assisted unknown configuration line interpretation
 * @param {string} configLine 
 */
export async function interpretUnknownConfig(configLine) {
  const response = await fetch(`${API_BASE_URL}/ai/interpret`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ config_line: configLine }),
  });

  if (!response.ok) {
    let errorDetail = 'Interpretation failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}`;
    }
    throw new Error(errorDetail);
  }

  return await response.json();
}

/**
 * AI-assisted interpretation of a full uploaded configuration
 * @param {string} configText
 */
export async function interpretConfigText(vendor, configText) {
  const response = await fetch(`${API_BASE_URL}/ai/interpret-config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vendor, config_text: configText }),
  });

  if (!response.ok) {
    let errorDetail = 'Configuration interpretation failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}`;
    }
    throw new Error(errorDetail);
  }

  return await response.json();
}

/**
 * Re-audit a configuration copy with server-allowlisted text transformations.
 * @param {string} vendor
 * @param {string} configText
 * @param {string[]} ruleIds
 */
export async function simulateRemediation(vendor, configText, ruleIds) {
  const response = await fetch(`${API_BASE_URL}/simulate-remediation`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vendor, config_text: configText, rule_ids: ruleIds }),
  });

  if (!response.ok) {
    let errorDetail = 'Remediation simulation failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}`;
    }
    throw new Error(errorDetail);
  }

  return await response.json();
}

/**
 * Save administrator-confirmed learning mapping
 * @param {string} configLine 
 * @param {string} category 
 */
export async function learnConfigMapping(configLine, category) {
  const response = await fetch(`${API_BASE_URL}/ai/learn`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ config_line: configLine, category }),
  });

  if (!response.ok) {
    let errorDetail = 'Learning submission failed.';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorDetail;
    } catch (e) {
      errorDetail = `Server error ${response.status}`;
    }
    throw new Error(errorDetail);
  }

  return await response.json();
}
