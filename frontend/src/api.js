const FIREWALL_URL =
  import.meta.env.VITE_FIREWALL_URL || 'http://127.0.0.1:8000';
const AGENT_URL =
  import.meta.env.VITE_AGENT_URL || 'http://127.0.0.1:8001';

function buildWsUrl(httpUrl, path) {
  const normalized = httpUrl.replace(/\/$/, '');
  const wsBase = normalized.startsWith('https://')
    ? normalized.replace(/^https:\/\//, 'wss://')
    : normalized.replace(/^http:\/\//, 'ws://');
  return `${wsBase}${path}`;
}

async function requestJSON(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    let msg = text || res.statusText;
    try {
      const parsed = JSON.parse(text);
      if (parsed?.detail) msg = parsed.detail;
    } catch {
      // keep raw text
    }
    throw new Error(`HTTP ${res.status}: ${msg}`);
  }
  return res.json();
}

export const firewallApi = {
  baseUrl: FIREWALL_URL,
  wsAlertsUrl: buildWsUrl(FIREWALL_URL, '/ws/alerts'),
  health: () => requestJSON(`${FIREWALL_URL}/health`),
  stats: () => requestJSON(`${FIREWALL_URL}/api/stats`),
  logs: ({ action = 'ALL', search = '', sessionId = '', limit = 60 } = {}) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (action && action !== 'ALL') params.set('action', action);
    if (search.trim()) params.set('search', search.trim());
    if (sessionId.trim()) params.set('session_id', sessionId.trim());
    return requestJSON(`${FIREWALL_URL}/api/logs?${params.toString()}`);
  },
  exportLogsUrl: (format = 'csv') =>
    `${FIREWALL_URL}/api/logs/export?format=${encodeURIComponent(format)}`,
  logDetail: (id) => requestJSON(`${FIREWALL_URL}/api/logs/${id}`),
  clearLogs: () => requestJSON(`${FIREWALL_URL}/api/logs`, { method: 'DELETE' }),

  // Policy management + Dry-run Simulator
  policies: () => requestJSON(`${FIREWALL_URL}/api/policies`),
  updatePolicies: (yamlContent) =>
    requestJSON(`${FIREWALL_URL}/api/policies`, {
      method: 'PUT',
      body: JSON.stringify({ yaml_content: yamlContent }),
    }),
  reloadPolicies: () =>
    requestJSON(`${FIREWALL_URL}/api/policies/reload`, { method: 'POST' }),
  simulatePolicies: (yamlContent, limit = 100) =>
    requestJSON(`${FIREWALL_URL}/api/policies/simulate`, {
      method: 'POST',
      body: JSON.stringify({ yaml_content: yamlContent, limit }),
    }),

  // Rate limiting config, bans, live risk & forensic timeline
  getRateLimitConfig: () =>
    requestJSON(`${FIREWALL_URL}/api/security/rate-limit-config`),
  updateRateLimitConfig: (config) =>
    requestJSON(`${FIREWALL_URL}/api/security/rate-limit-config`, {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
  bannedSessions: (activeOnly = false) =>
    requestJSON(
      `${FIREWALL_URL}/api/sessions/banned?active_only=${activeOnly ? 'true' : 'false'}`
    ),
  sessionRisks: () => requestJSON(`${FIREWALL_URL}/api/sessions/risk`),
  sessionTimeline: (identifier) =>
    requestJSON(
      `${FIREWALL_URL}/api/sessions/${encodeURIComponent(identifier)}/timeline`
    ),
  banSession: ({ identifier, identifierType = 'session_id', reason, durationSeconds = 900 }) =>
    requestJSON(`${FIREWALL_URL}/api/sessions/ban`, {
      method: 'POST',
      body: JSON.stringify({
        identifier,
        identifier_type: identifierType,
        reason,
        duration_seconds: Number(durationSeconds),
      }),
    }),
  unbanSession: (identifier, unbannedBy = 'dashboard-admin') =>
    requestJSON(`${FIREWALL_URL}/api/sessions/unban`, {
      method: 'POST',
      body: JSON.stringify({ identifier, unbanned_by: unbannedBy }),
    }),

  // Alerts, webhook configuration & delivery history
  recentAlerts: () => requestJSON(`${FIREWALL_URL}/api/alerts/recent`),
  getAlertConfig: () => requestJSON(`${FIREWALL_URL}/api/alerts/config`),
  updateAlertConfig: (config) =>
    requestJSON(`${FIREWALL_URL}/api/alerts/config`, {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
  getAlertHistory: (limit = 40) =>
    requestJSON(`${FIREWALL_URL}/api/alerts/history?limit=${limit}`),
  sendTestAlert: () =>
    requestJSON(`${FIREWALL_URL}/api/alerts/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  // Attack payloads simulator
  payloads: () => requestJSON(`${FIREWALL_URL}/api/tests/payloads`),
  runTests: (payloadIds = null) =>
    requestJSON(`${FIREWALL_URL}/api/tests/run`, {
      method: 'POST',
      body: JSON.stringify({ payload_ids: payloadIds }),
    }),
};

export const agentApi = {
  baseUrl: AGENT_URL,
  health: () => requestJSON(`${AGENT_URL}/health`),
  state: () => requestJSON(`${AGENT_URL}/api/demo/state`),
  reset: () => requestJSON(`${AGENT_URL}/api/demo/reset`, { method: 'POST' }),
  chat: ({ message, firewallEnabled, sessionId = 'demo-user-1', history = [] }) =>
    requestJSON(`${AGENT_URL}/api/chat`, {
      method: 'POST',
      body: JSON.stringify({
        message,
        firewall_enabled: firewallEnabled,
        session_id: sessionId,
        history,
      }),
    }),
};
