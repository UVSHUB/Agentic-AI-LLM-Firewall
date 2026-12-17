import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Ban,
  BellRing,
  CheckCircle2,
  FileCode,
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
    bullets.push(cfg.deny_reason || 'Completely blocked — AI is never allowed to call this tool.');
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
      await firewallApi.reloadPolicies();
      await loadPolicies();
      setNotice('Reloaded rules from policies.yaml.');
    } catch (err) {
      setError(`Reload failed: ${err.message}`);
    } finally {
      setReloading(false);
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
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div>
          <h2 className="text-base font-bold text-white">
            AI Tool Safety Rules (What the AI Is Allowed to Do)
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Any tool not explicitly allowlisted below is automatically{' '}
            <strong className="text-rose-300">blocked by default</strong>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setEditMode((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20"
          >
            <FileCode className="h-3.5 w-3.5" />
            {editMode ? 'Simple Card View' : 'Edit Raw YAML'}
          </button>
          <button
            type="button"
            onClick={handleReload}
            disabled={reloading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-100 transition hover:border-cyan-500/50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${reloading ? 'animate-spin' : ''}`} />
            Reload
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {editMode ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
          <div className="mb-3 flex items-center justify-between">
            <label htmlFor="yaml-editor" className="text-xs font-semibold text-slate-300">
              Advanced YAML Editor (PUT /api/policies)
            </label>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? 'Saving...' : 'Save & Activate'}
            </button>
          </div>
          <textarea
            id="yaml-editor"
            rows={24}
            value={yamlDraft}
            onChange={(e) => setYamlDraft(e.target.value)}
            spellCheck={false}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-cyan-100 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {Object.entries(tools).map(([toolName, cfg]) => {
            const bullets = summarizeToolRules(cfg);
            return (
              <div
                key={toolName}
                className={`rounded-2xl border p-5 ${
                  cfg.allowed
                    ? 'border-slate-800 bg-slate-900/75'
                    : 'border-rose-500/30 bg-rose-950/15'
                }`}
              >
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="font-mono text-sm font-bold text-white">
                    {toolName}()
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                      cfg.allowed
                        ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                        : 'bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40'
                    }`}
                  >
                    {cfg.allowed ? 'Allowed (With Guardrails)' : 'Strictly Blocked'}
                  </span>
                </div>
                {cfg.description && (
                  <p className="mb-3 text-xs text-slate-400">{cfg.description}</p>
                )}
                <ul className="space-y-1.5 text-xs text-slate-200">
                  {bullets.map((b, i) => (
                    <li key={i} className="flex items-start gap-2">
                      {cfg.allowed ? (
                        <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      ) : (
                        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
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
  // Default to the interactive Live Demo so first-time users immediately see how SentinelGate works!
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
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Clean Navigation Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-indigo-600 text-slate-950 shadow-lg shadow-cyan-500/20">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">
                SentinelGate
              </h1>
              <p className="text-[11px] text-slate-400">
                AI Security Firewall &amp; Playground
              </p>
            </div>
          </div>

          {/* Simple Plain-English Navigation Tabs */}
          <nav
            aria-label="Main navigation"
            className="flex flex-wrap items-center gap-1 rounded-xl border border-slate-800 bg-slate-900 p-1 text-xs font-medium"
          >
            <button
              type="button"
              onClick={() => setActiveTab('demo')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'demo'
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-100'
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
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-100'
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
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Ban className="h-3.5 w-3.5" />
              Sessions &amp; Bans
              {activeBansCount > 0 && (
                <span className="rounded-full bg-rose-500 px-1.5 py-0.2 font-mono text-[10px] font-bold text-white">
                  {activeBansCount}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('policies')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'policies'
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <FileCode className="h-3.5 w-3.5" />
              Safety Rules
            </button>
          </nav>

          {/* Single Clean System Status Pill */}
          <div
            title={`Firewall (:8000): ${fwHealthy ? 'Online' : 'Offline'} | Demo Agent (:8001): ${agentHealthy ? 'Online' : 'Offline'} | Live Alerts: ${wsConnected ? 'Connected' : 'Reconnecting'}`}
            className={`inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-xs font-medium ring-1 ${
              allOnline
                ? 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30'
                : 'bg-amber-500/10 text-amber-200 ring-amber-500/35'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                allOnline ? 'bg-emerald-400' : 'animate-pulse bg-amber-400'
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

      {/* Floating Real-Time Threat Alert Toasts */}
      {toasts.length > 0 && (
        <aside
          aria-live="assertive"
          aria-label="Live security alerts"
          className="fixed right-4 bottom-4 z-50 flex w-96 max-w-[92vw] flex-col gap-2.5"
        >
          {toasts.map((toast) => (
            <div
              key={toast.alert_id}
              className={`rounded-xl border p-3.5 shadow-2xl backdrop-blur-md ${
                toast.severity === 'critical'
                  ? 'border-rose-500/60 bg-slate-950/95 text-rose-100'
                  : 'border-orange-500/50 bg-slate-950/95 text-orange-100'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-bold">
                  <BellRing className="h-4 w-4 shrink-0 text-rose-400" />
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
                  className="text-slate-400 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              <p className="mt-1 line-clamp-2 text-xs text-slate-300">
                {toast.message}
              </p>
              <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                <span className="font-mono">user: {toast.session_id}</span>
                {toast.event_type === 'session_banned' && (
                  <button
                    type="button"
                    onClick={() => setActiveTab('sessions')}
                    className="font-semibold text-cyan-300 hover:underline"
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
