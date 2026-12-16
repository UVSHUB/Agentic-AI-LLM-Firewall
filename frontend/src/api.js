const FIREWALL_URL =
  import.meta.env.VITE_FIREWALL_URL || 'http://127.0.0.1:8000';
const AGENT_URL =
  import.meta.env.VITE_AGENT_URL || 'http://127.0.0.1:8001';

async function requestJSON(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status}: ${text || res.statusText}`);
  }
  return res.json();
}

export const firewallApi = {
  baseUrl: FIREWALL_URL,
  health: () => requestJSON(`${FIREWALL_URL}/health`),
  stats: () => requestJSON(`${FIREWALL_URL}/api/stats`),
  logs: ({ action = 'ALL', search = '', limit = 60 } = {}) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (action && action !== 'ALL') params.set('action', action);
    if (search.trim()) params.set('search', search.trim());
    return requestJSON(`${FIREWALL_URL}/api/logs?${params.toString()}`);
  },
  logDetail: (id) => requestJSON(`${FIREWALL_URL}/api/logs/${id}`),
  clearLogs: () => requestJSON(`${FIREWALL_URL}/api/logs`, { method: 'DELETE' }),
  policies: () => requestJSON(`${FIREWALL_URL}/api/policies`),
  reloadPolicies: () =>
    requestJSON(`${FIREWALL_URL}/api/policies/reload`, { method: 'POST' }),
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
  chat: ({ message, firewallEnabled, history = [] }) =>
    requestJSON(`${AGENT_URL}/api/chat`, {
      method: 'POST',
      body: JSON.stringify({
        message,
        firewall_enabled: firewallEnabled,
        history,
      }),
    }),
};
