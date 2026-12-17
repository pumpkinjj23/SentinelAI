import {
  AuditLog,
  DashboardSummary,
  SecurityAlert,
  WorkspaceInfo,
} from '../types';
import {
  buildLocalDashboardSummary,
  getLocalWorkspaces,
  loadLocalAlerts,
  loadLocalAuditLogs,
  localClearTemporary,
  localIngestPayloads,
  localSeedDemo,
  localSubmitDecision,
} from './browserFallbackEngine';

const API_BASE = '/api';
const SESSION_TOKEN_KEY = 'sentinelai_session_token';
const SESSION_WORKSPACE_KEY = 'sentinelai_session_workspace_id';
const SESSION_CLEARED_KEY = 'sentinelai_session_cleared';

let activeStartPromise: Promise<{ token: string; workspace_id: string } | null> | null = null;

// --- Internal Request & Session Helpers ---

function buildScopedQuery(
  workspaceId?: string,
  userEmail?: string,
  extra?: Record<string, string | undefined>
): string {
  const qs = new URLSearchParams();
  const scopedWs = getStoredSessionWorkspaceId() || workspaceId;
  if (scopedWs) qs.set('workspace_id', scopedWs);
  if (userEmail) qs.set('user_email', userEmail);
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v && v !== 'ALL') qs.set(k, v);
    }
  }
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : '';
}

function clearSessionClearedFlag(): void {
  try {
    window.sessionStorage.removeItem(SESSION_CLEARED_KEY);
  } catch {
    // ignore storage access restrictions
  }
}

async function throwApiError(res: Response, fallbackMessage: string): Promise<never> {
  const err = await res.json().catch(() => ({}));
  throw new Error(err.detail || fallbackMessage);
}

// --- Temporary Session Management ---

export function getStoredSessionToken(): string | null {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage.getItem(SESSION_TOKEN_KEY) : null;
  } catch {
    return null;
  }
}

export function getStoredSessionWorkspaceId(): string | null {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage.getItem(SESSION_WORKSPACE_KEY) : null;
  } catch {
    return null;
  }
}

export function clearStoredSessionState(markCleared = false): void {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      if (markCleared) {
        window.sessionStorage.setItem(SESSION_CLEARED_KEY, '1');
      } else {
        window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
        window.sessionStorage.removeItem(SESSION_WORKSPACE_KEY);
      }
    }
  } catch {
    // ignore
  }
}

/**
 * Ensures this browser tab holds a backend-issued cryptographic X-Session-Token.
 * If the Backend is unreachable (e.g. GitHub Pages static mode), returns null so
 * callers cleanly fall back to browserFallbackEngine (sessionStorage).
 */
export async function ensureBackendSession(
  forceNew = false
): Promise<{ token: string; workspace_id: string } | null> {
  const existingToken = getStoredSessionToken();
  const existingWs = getStoredSessionWorkspaceId();
  if (!forceNew && existingToken && existingWs) {
    return { token: existingToken, workspace_id: existingWs };
  }
  if (activeStartPromise) return activeStartPromise;

  activeStartPromise = (async () => {
    try {
      let wasCleared = false;
      try {
        wasCleared =
          typeof window !== 'undefined' &&
          window.sessionStorage.getItem(SESSION_CLEARED_KEY) === '1';
      } catch {
        wasCleared = false;
      }
      const res = await fetch(
        `${API_BASE}/session/start?seed_demo=${wasCleared ? 'false' : 'true'}`,
        { method: 'POST' }
      );
      if (!res.ok) return null;
      const data = await res.json();
      if (data?.session_token && data?.workspace_id) {
        try {
          window.sessionStorage.setItem(SESSION_TOKEN_KEY, data.session_token);
          window.sessionStorage.setItem(SESSION_WORKSPACE_KEY, data.workspace_id);
        } catch {
          // ignore
        }
        return { token: data.session_token, workspace_id: data.workspace_id };
      }
      return null;
    } catch {
      return null;
    } finally {
      activeStartPromise = null;
    }
  })();

  return activeStartPromise;
}

async function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  let session = await ensureBackendSession();
  const buildHeaders = (tok: string | null) => {
    const hdrs = new Headers(init.headers || {});
    if (tok) hdrs.set('X-Session-Token', tok);
    return hdrs;
  };

  let res = await fetch(input, { ...init, headers: buildHeaders(session?.token ?? null) });
  if (res.status === 401) {
    // Token missing/expired/revoked (e.g. backend restart): obtain a clean session once and retry
    clearStoredSessionState(false);
    session = await ensureBackendSession(true);
    if (session?.token) {
      res = await fetch(input, { ...init, headers: buildHeaders(session.token) });
    }
  }
  return res;
}

// --- Workspaces & Dashboard ---

export async function fetchWorkspaces(userEmail?: string): Promise<WorkspaceInfo[]> {
  try {
    const qs = userEmail ? `?user_email=${encodeURIComponent(userEmail)}` : '';
    const res = await apiFetch(`${API_BASE}/workspaces${qs}`);
    if (!res.ok) throw new Error('Failed to load workspaces');
    return await res.json();
  } catch {
    return getLocalWorkspaces();
  }
}

export async function fetchDashboardSummary(
  workspaceId?: string,
  userEmail?: string
): Promise<DashboardSummary> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail);
    const res = await apiFetch(`${API_BASE}/dashboard/summary${query}`);
    if (!res.ok) throw new Error('Failed to load dashboard summary');
    return await res.json();
  } catch {
    return buildLocalDashboardSummary(loadLocalAlerts());
  }
}

// --- Alerts, Analysis & Analyst Decisions ---

export async function fetchAlerts(params?: {
  workspace_id?: string;
  user_email?: string;
  severity?: string;
  status?: string;
  search?: string;
}): Promise<SecurityAlert[]> {
  try {
    const query = buildScopedQuery(params?.workspace_id, params?.user_email, {
      severity: params?.severity,
      status: params?.status,
      search: params?.search,
    });
    const res = await apiFetch(`${API_BASE}/alerts${query}`);
    if (!res.ok) throw new Error('Failed to fetch alerts');
    return await res.json();
  } catch {
    let list = loadLocalAlerts();
    if (params?.severity && params.severity !== 'ALL') {
      list = list.filter((a) => a.analysis?.severity === params.severity);
    }
    if (params?.status && params.status !== 'ALL') {
      list = list.filter((a) => a.status === params.status);
    }
    if (params?.search && params.search.trim()) {
      const q = params.search.toLowerCase();
      list = list.filter(
        (a) =>
          a.alert_code.toLowerCase().includes(q) ||
          a.description.toLowerCase().includes(q) ||
          (a.hostname || '').toLowerCase().includes(q) ||
          (a.src_ip || '').toLowerCase().includes(q)
      );
    }
    return list;
  }
}

export async function submitAnalystDecision(
  alertId: number,
  payload: {
    analyst_name: string;
    action: string;
    comment: string;
    adjusted_severity?: string;
    adjusted_risk_score?: number;
    evidence_image_data?: string;
    evidence_image_title?: string;
  },
  userEmail?: string
): Promise<SecurityAlert> {
  try {
    const qs = userEmail ? `?user_email=${encodeURIComponent(userEmail)}` : '';
    const res = await apiFetch(`${API_BASE}/alerts/${alertId}/decision${qs}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) await throwApiError(res, 'Failed to submit analyst decision');
    return await res.json();
  } catch {
    return localSubmitDecision(alertId, payload);
  }
}

export async function reanalyzeAlert(
  alertId: number,
  userEmail?: string
): Promise<SecurityAlert> {
  try {
    const qs = userEmail ? `?user_email=${encodeURIComponent(userEmail)}` : '';
    const res = await apiFetch(`${API_BASE}/alerts/${alertId}/reanalyze${qs}`, {
      method: 'POST',
    });
    if (!res.ok) await throwApiError(res, 'Failed to re-analyze alert');
    return await res.json();
  } catch {
    const list = loadLocalAlerts();
    const found = list.find((a) => a.id === alertId) || list[0];
    if (!found) throw new Error('Alert not found');
    return found;
  }
}

export async function clearTemporaryAlerts(
  workspaceId?: string,
  userEmail?: string
): Promise<{
  status: string;
  deleted_count: number;
  deleted_audit_logs?: number;
  deleted_reviews?: number;
  deleted_analyses?: number;
  deleted_imports?: number;
}> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail);
    const res = await apiFetch(`${API_BASE}/alerts/clear-temporary${query}`, {
      method: 'DELETE',
    });
    if (!res.ok) throw new Error('ไม่สามารถล้างข้อมูลชั่วคราวได้');
    clearStoredSessionState(true);
    return await res.json();
  } catch {
    clearStoredSessionState(true);
    return localClearTemporary();
  }
}

// --- Ingestion & Public Dataset Seeding ---

export async function ingestJsonAlerts(
  payload: unknown,
  workspaceId?: string,
  filename?: string,
  userEmail?: string
): Promise<{
  ingested_count: number;
  deduplicated_count: number;
  alerts: SecurityAlert[];
}> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail, { filename });
    const res = await apiFetch(`${API_BASE}/alerts/ingest/json${query}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) await throwApiError(res, 'Failed to ingest JSON alert');
    clearSessionClearedFlag();
    return await res.json();
  } catch (err) {
    if (
      err instanceof Error &&
      (err.message.includes('เกินขีดจำกัด') || err.message.includes('cannot be empty'))
    ) {
      throw err;
    }
    const items = Array.isArray(payload)
      ? (payload as Record<string, unknown>[])
      : [payload as Record<string, unknown>];
    return localIngestPayloads(items);
  }
}

export async function ingestCsvAlerts(
  file: File,
  workspaceId?: string,
  userEmail?: string
): Promise<{
  ingested_count: number;
  deduplicated_count: number;
  alerts: SecurityAlert[];
}> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail);
    const formData = new FormData();
    formData.append('file', file);
    const res = await apiFetch(`${API_BASE}/alerts/ingest/csv${query}`, {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) await throwApiError(res, 'Failed to ingest CSV file');
    clearSessionClearedFlag();
    return await res.json();
  } catch (err) {
    if (
      err instanceof Error &&
      (err.message.includes('เกินขีดจำกัด') || err.message.includes('รองรับเฉพาะไฟล์'))
    ) {
      throw err;
    }
    const text = await file.text();
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (lines.length < 2) throw new Error('Uploaded CSV file contains no rows.');
    const headers = lines[0].split(',').map((h) => h.trim());
    const rows: Record<string, unknown>[] = [];
    for (let i = 1; i < lines.length; i++) {
      const cols = lines[i].split(',');
      const obj: Record<string, unknown> = {};
      headers.forEach((h, idx) => {
        obj[h] = (cols[idx] || '').replace(/^"|"$/g, '').trim();
      });
      rows.push(obj);
    }
    return localIngestPayloads(rows);
  }
}

export async function seedDemoDatasets(
  workspaceId?: string,
  userEmail?: string
): Promise<{
  ingested_count: number;
  deduplicated_count: number;
  alerts: SecurityAlert[];
}> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail);
    const res = await apiFetch(`${API_BASE}/alerts/seed-demo${query}`, { method: 'POST' });
    if (!res.ok) await throwApiError(res, 'Failed to seed demo datasets');
    clearSessionClearedFlag();
    return await res.json();
  } catch {
    return localSeedDemo();
  }
}

// --- Session Audit Logs ---

export async function fetchAuditLogs(
  workspaceId?: string,
  userEmail?: string
): Promise<AuditLog[]> {
  try {
    const query = buildScopedQuery(workspaceId, userEmail);
    const res = await apiFetch(`${API_BASE}/audit-logs${query}`);
    if (!res.ok) throw new Error('Failed to load audit logs');
    return await res.json();
  } catch {
    return loadLocalAuditLogs();
  }
}
