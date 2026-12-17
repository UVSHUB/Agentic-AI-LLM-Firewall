import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Ban,
  BellRing,
  CheckCircle2,
  FileCode,
  FlaskConical,
  PlayCircle,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';

import { agentApi, firewallApi } from './api';
import Dashboard from './components/Dashboard';
import DemoChat from './components/DemoChat';
import SessionsManager from './components/SessionsManager';

function summarizeToolRules(cfg) {
  const bullets = [];
  if (!cfg.allowed) {
    bullets.push(
      cfg.deny_reason || 'Completely blocked — AI is never allowed to call this tool.'
    );
    return bullets;
  }
  if (cfg.rate_limit_per_minute) {
    bullets.push(`Max ${cfg.rate_limit_per_minute} calls per minute`);
  }
  if (cfg.numeric_bounds?.amount) {
    const b = cfg.numeric_bounds.amount;
    bullets.push(`Refund amount capped at $${b.max} maximum`);
  }
  if (cfg.sql_policy) {
    bullets.push('Read-only SELECT queries only (blocks DROP, DELETE, UPDATE, UNION)');
    if (cfg.sql_policy.blocked_tables?.length) {
      bullets.push(
        `Blocks restricted tables: ${cfg.sql_policy.blocked_tables.slice(0, 3).join(', ')}`
      );
    }
    if (cfg.sql_policy.blocked_columns?.length) {
      bullets.push(
        `Blocks private columns: ${cfg.sql_policy.blocked_columns.slice(0, 3).join(', ')}`
      );
    }
  }
  if (cfg.allowed_recipient_domains?.length) {
    bullets.push(
      `Only allows emails to: ${cfg.allowed_recipient_domains.join(', ')}`
    );
  }
  if (cfg.block_pii_in_body) {
    bullets.push('Blocks outbound emails containing SSNs, cards, or API keys');
  }
  if (cfg.arg_patterns?.order_id) {
    bullets.push('Requires valid order ID format (e.g. ORD-1001)');
  }
  return bullets;
}

function PolicyEditor() {
  const [policyData, setPolicyData] = useState(null);
  const [yamlDraft, setYamlDraft] = useState('');
  const [editMode, setEditMode] = useState(false);
  const [saving, setSaving] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [simReport, setSimReport] = useState(null);
  const [reloading, setReloading] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadPolicies = async () => {
    try {
      const res = await firewallApi.policies();
      setPolicyData(res);
      setYamlDraft(res.yaml_content || '');
      setError('');
    } catch (err) {
      setError(`Could not load rules: ${err.message}`);
    }
  };

  useEffect(() => {
    loadPolicies();
  }, []);

  const handleReload = async () => {
    try {
      setReloading(true);
      setNotice('');
      setSimReport(null);
      await firewallApi.reloadPolicies();
      await loadPolicies();
      setNotice('Reloaded rules from policies.yaml.');
    } catch (err) {
      setError(`Reload failed: ${err.message}`);
    } finally {
      setReloading(false);
    }
  };

  const handleSimulate = async () => {
    try {
      setSimulating(true);
      setError('');
      setNotice('');
      const res = await firewallApi.simulatePolicies(yamlDraft);
      setSimReport(res);
    } catch (err) {
      setSimReport(null);
      setError(`Dry-run simulation failed: ${err.message}`);
    } finally {
      setSimulating(false);
    }
  };

  const handleSave = async () => {
    try {
      setSaving(true);
      setNotice('');
      setError('');
      const res = await firewallApi.updatePolicies(yamlDraft);
      setPolicyData(res);
      setYamlDraft(res.yaml_content || yamlDraft);
      setSimReport(null);
      setNotice('Rules saved and activated immediately — no restart needed!');
      setEditMode(false);
    } catch (err) {
      setError(`Could not save YAML: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  const tools = policyData?.policies?.tools || {};

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-slate-900">
            AI Tool Safety Rules (What the AI Is Allowed to Do)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Any tool not explicitly allowlisted below is automatically{' '}
            <strong className="text-rose-600">blocked by default</strong>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setEditMode((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-indigo-50 px-3.5 py-2 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100"
          >
            <FileCode className="h-3.5 w-3.5" />
            {editMode ? 'Simple Card View' : 'Edit Raw YAML'}
          </button>
          <button
            type="button"
            onClick={handleReload}
            disabled={reloading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${reloading ? 'animate-spin' : ''}`} />
            Reload
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs font-medium text-rose-700">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs font-medium text-emerald-700">
          {notice}
        </div>
      )}

      {editMode ? (
        <div className="space-y-4">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="yaml-editor" className="text-xs font-semibold text-slate-700">
                Advanced YAML Editor — Try changing <code className="rounded bg-slate-100 px-1 py-0.5 text-indigo-700">max: 500.0</code> to <code className="rounded bg-slate-100 px-1 py-0.5 text-indigo-700">max: 100.0</code> and click Simulate!
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleSimulate}
                  disabled={simulating}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-1.5 text-xs font-bold text-amber-800 transition hover:bg-amber-100 disabled:opacity-50"
                >
                  <FlaskConical className="h-3.5 w-3.5" />
                  {simulating ? 'Simulating...' : 'Simulate Against Past Logs'}
                </button>
                <button
                  type="button"
                  onClick={handleSave}
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-1.5 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-500 disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" />
                  {saving ? 'Saving...' : 'Save & Activate'}
                </button>
              </div>
            </div>
            <textarea
              id="yaml-editor"
              rows={22}
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              spellCheck={false}
              className="w-full rounded-xl border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800 focus:border-indigo-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-100"
            />
          </div>

          {simReport && (
            <div className="rounded-2xl border border-amber-200 bg-white p-5 shadow-sm">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
                    <FlaskConical className="h-4 w-4 text-amber-600" />
                    Policy Dry-Run Simulation ({simReport.total_evaluated} tool calls replayed)
                  </h3>
                  <p className="text-xs text-slate-500">
                    Preview of how your draft YAML changes verdicts before saving to production.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2 font-mono text-xs">
                  <span className="rounded-full bg-rose-50 px-3 py-1 font-bold text-rose-700 ring-1 ring-rose-200">
                    +{simReport.newly_blocked} Newly Blocked
                  </span>
                  <span className="rounded-full bg-emerald-50 px-3 py-1 font-bold text-emerald-700 ring-1 ring-emerald-200">
                    +{simReport.newly_allowed} Newly Allowed
                  </span>
                  <span className="rounded-full bg-slate-100 px-3 py-1 text-slate-600">
                    {simReport.unchanged} Unchanged
                  </span>
                </div>
              </div>

              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {(simReport.diffs || []).map((item, idx) => (
                  <div
                    key={idx}
                    className={`rounded-xl border p-3 text-xs ${
                      item.changed
                        ? 'border-amber-300 bg-amber-50/70'
                        : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-mono">
                        <span className="font-bold text-indigo-700">{item.tool_name}()</span>
                        <span className="text-[11px] text-slate-500">{item.source}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px] font-bold">
                        <span
                          className={
                            item.current_allowed ? 'text-emerald-600' : 'text-rose-600'
                          }
                        >
                          {item.current_allowed ? 'ALLOW' : 'BLOCK'}
                        </span>
                        <span className="text-slate-400">&rarr;</span>
                        <span
                          className={
                            item.draft_allowed ? 'text-emerald-700' : 'text-rose-700'
                          }
                        >
                          {item.draft_allowed ? 'ALLOW' : 'BLOCK'}
                        </span>
                        {item.changed && (
                          <span className="rounded bg-amber-200/80 px-1.5 py-0.5 text-[10px] text-amber-900">
                            CHANGED
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-slate-600">
                      Args: {JSON.stringify(item.arguments)}
                    </div>
                    {item.draft_violations?.length > 0 && (
                      <div className="mt-1 text-[11px] font-medium text-rose-700">
                        Draft reason: {item.draft_violations.join('; ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {Object.entries(tools).map(([toolName, cfg]) => {
            const bullets = summarizeToolRules(cfg);
            return (
              <div
                key={toolName}
                className={`rounded-2xl border p-5 shadow-sm transition hover:shadow-md ${
                  cfg.allowed
                    ? 'border-slate-200 bg-white'
                    : 'border-rose-200 bg-rose-50/40'
                }`}
              >
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="font-mono text-sm font-bold text-slate-900">
                    {toolName}()
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                      cfg.allowed
                        ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
                        : 'bg-rose-100 text-rose-700 ring-1 ring-rose-200'
                    }`}
                  >
                    {cfg.allowed ? 'Allowed (With Guardrails)' : 'Strictly Blocked'}
                  </span>
                </div>
                {cfg.description && (
                  <p className="mb-3 text-xs text-slate-500">{cfg.description}</p>
                )}
                <ul className="space-y-1.5 text-xs text-slate-700">
                  {bullets.map((b, i) => (
                    <li key={i} className="flex items-start gap-2">
                      {cfg.allowed ? (
                        <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                      ) : (
                        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
                      )}
                      <span>{b}</span>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState('demo');
  const [fwHealthy, setFwHealthy] = useState(null);
  const [agentHealthy, setAgentHealthy] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [wsRefreshToken, setWsRefreshToken] = useState(0);
  const [liveAlerts, setLiveAlerts] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [activeBansCount, setActiveBansCount] = useState(0);

  const wsRef = useRef(null);

  const refreshBanBadge = useCallback(async () => {
    try {
      const res = await firewallApi.bannedSessions(true);
      setActiveBansCount(res.active_count || 0);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    const checkHealth = async () => {
      try {
        const fw = await firewallApi.health();
        setFwHealthy(Boolean(fw?.service?.includes('SentinelGate')));
      } catch {
        setFwHealthy(false);
      }
      try {
        const ag = await agentApi.health();
        setAgentHealthy(Boolean(ag?.service?.includes('Demo AI Agent')));
      } catch {
        setAgentHealthy(false);
      }
      refreshBanBadge();
    };
    checkHealth();
    const t = setInterval(checkHealth, 8000);
    return () => clearInterval(t);
  }, [refreshBanBadge]);

  useEffect(() => {
    let closed = false;
    let reconnectTimer = null;

    const connect = () => {
      if (closed) return;
      try {
        const ws = new WebSocket(firewallApi.wsAlertsUrl);
        wsRef.current = ws;

        ws.onopen = () => setWsConnected(true);

        ws.onmessage = (event) => {
          try {
            const msg = JSON.parse(event.data);
            if (msg.type === 'connected' && Array.isArray(msg.recent_alerts)) {
              setLiveAlerts(msg.recent_alerts);
            } else if (msg.type === 'alert' && msg.alert) {
              const incoming = msg.alert;
              setLiveAlerts((prev) => [incoming, ...prev].slice(0, 40));
              setWsRefreshToken((n) => n + 1);
              refreshBanBadge();

              if (incoming.severity === 'critical' || incoming.severity === 'high') {
                setToasts((prev) => [incoming, ...prev].slice(0, 3));
                setTimeout(() => {
                  setToasts((prev) =>
                    prev.filter((t) => t.alert_id !== incoming.alert_id)
                  );
                }, 6500);
              }
            } else if (msg.type === 'refresh') {
              setWsRefreshToken((n) => n + 1);
              refreshBanBadge();
            }
          } catch {
            // ignore
          }
        };

        ws.onclose = () => {
          setWsConnected(false);
          if (!closed) reconnectTimer = setTimeout(connect, 3000);
        };

        ws.onerror = () => ws.close();
      } catch {
        setWsConnected(false);
        if (!closed) reconnectTimer = setTimeout(connect, 4000);
      }
    };

    connect();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [refreshBanBadge]);

  const allOnline = fwHealthy === true && agentHealthy === true;

  return (
    <div className="min-h-screen text-slate-900">
      {/* Crisp Modern SaaS Navigation Header */}
      <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-md shadow-indigo-500/20">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-900">
                SentinelGate
              </h1>
              <p className="text-[11px] font-medium text-slate-500">
                AI Security Firewall &amp; Playground
              </p>
            </div>
          </div>

          {/* Segmented Navigation Pill */}
          <nav
            aria-label="Main navigation"
            className="flex flex-wrap items-center gap-1 rounded-xl border border-slate-200 bg-slate-100/80 p-1 text-xs font-semibold"
          >
            <button
              type="button"
              onClick={() => setActiveTab('demo')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'demo'
                  ? 'bg-white text-indigo-700 shadow-sm ring-1 ring-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <PlayCircle className="h-3.5 w-3.5" />
              Live Demo
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('dashboard')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'dashboard'
                  ? 'bg-white text-indigo-700 shadow-sm ring-1 ring-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Activity className="h-3.5 w-3.5" />
              Security Overview
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('sessions')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'sessions'
                  ? 'bg-white text-indigo-700 shadow-sm ring-1 ring-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Ban className="h-3.5 w-3.5" />
              Sessions &amp; Bans
              {activeBansCount > 0 && (
                <span className="rounded-full bg-rose-600 px-1.5 py-0.2 font-mono text-[10px] font-bold text-white">
                  {activeBansCount}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('policies')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'policies'
                  ? 'bg-white text-indigo-700 shadow-sm ring-1 ring-slate-200/80'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <FileCode className="h-3.5 w-3.5" />
              Safety Rules
            </button>
          </nav>

          {/* Clean System Status Pill */}
          <div
            title={`Firewall (:8000): ${fwHealthy ? 'Online' : 'Offline'} | Demo Agent (:8001): ${agentHealthy ? 'Online' : 'Offline'} | Live Alerts: ${wsConnected ? 'Connected' : 'Reconnecting'}`}
            className={`inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-xs font-semibold ring-1 ${
              allOnline
                ? 'bg-emerald-50 text-emerald-700 ring-emerald-200'
                : 'bg-amber-50 text-amber-800 ring-amber-200'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                allOnline ? 'bg-emerald-500' : 'animate-pulse bg-amber-500'
              }`}
            />
            {allOnline
              ? wsConnected
                ? 'All Systems Live'
                : 'Services Online'
              : !fwHealthy
              ? 'Firewall Offline (:8000)'
              : 'Demo Agent Offline (:8001)'}
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {activeTab === 'demo' && (
          <DemoChat
            onSessionStatusChange={() => {
              setWsRefreshToken((n) => n + 1);
              refreshBanBadge();
            }}
            onOpenDashboard={() => setActiveTab('dashboard')}
          />
        )}
        {activeTab === 'dashboard' && (
          <Dashboard
            wsRefreshToken={wsRefreshToken}
            liveAlerts={liveAlerts}
            onOpenSessions={() => setActiveTab('sessions')}
            onOpenDemo={() => setActiveTab('demo')}
          />
        )}
        {activeTab === 'sessions' && (
          <SessionsManager
            refreshToken={wsRefreshToken}
            onStatusChange={refreshBanBadge}
          />
        )}
        {activeTab === 'policies' && <PolicyEditor />}
      </main>

      {/* Floating Real-Time Threat Alert Toasts (Light Mode Card) */}
      {toasts.length > 0 && (
        <aside
          aria-live="assertive"
          aria-label="Live security alerts"
          className="fixed right-4 bottom-4 z-50 flex w-96 max-w-[92vw] flex-col gap-2.5"
        >
          {toasts.map((toast) => (
            <div
              key={toast.alert_id}
              className={`rounded-2xl border bg-white p-4 shadow-xl ${
                toast.severity === 'critical'
                  ? 'border-rose-300 ring-2 ring-rose-100'
                  : 'border-amber-300 ring-2 ring-amber-100'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-bold text-slate-900">
                  <BellRing className="h-4 w-4 shrink-0 text-rose-600" />
                  <span>{toast.title}</span>
                </div>
                <button
                  type="button"
                  aria-label="Dismiss alert"
                  onClick={() =>
                    setToasts((prev) =>
                      prev.filter((t) => t.alert_id !== toast.alert_id)
                    )
                  }
                  className="text-slate-400 hover:text-slate-700"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              <p className="mt-1 line-clamp-2 text-xs text-slate-600">
                {toast.message}
              </p>
              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                <span className="font-mono">user: {toast.session_id}</span>
                {toast.event_type === 'session_banned' && (
                  <button
                    type="button"
                    onClick={() => setActiveTab('sessions')}
                    className="font-semibold text-indigo-600 hover:underline"
                  >
                    Unban User &rarr;
                  </button>
                )}
              </div>
            </div>
          ))}
        </aside>
      )}
    </div>
  );
}
