import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Ban,
  Bell,
  Check,
  CheckCircle2,
  Copy,
  FileCode2,
  FlaskConical,
  Menu,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react';

import { agentApi, firewallApi } from './api';
import AlertSettingsPanel from './components/AlertSettingsPanel';
import Dashboard from './components/Dashboard';
import DemoChat from './components/DemoChat';
import SessionsManager from './components/SessionsManager';

function summarizeToolRules(cfg) {
  const bullets = [];
  if (!cfg.allowed) {
    bullets.push(
      cfg.deny_reason || 'Explicitly denied — tool execution is strictly prohibited.'
    );
    return bullets;
  }
  if (cfg.rate_limit_per_minute) {
    bullets.push(`Rate limit: ${cfg.rate_limit_per_minute} calls/min`);
  }
  if (cfg.numeric_bounds?.amount) {
    bullets.push(`Max amount: $${cfg.numeric_bounds.amount.max}`);
  }
  if (cfg.sql_policy) {
    bullets.push('SELECT-only SQL (blocks DDL/DML & chained statements)');
    if (cfg.sql_policy.blocked_tables?.length) {
      bullets.push(
        `Denied tables: ${cfg.sql_policy.blocked_tables.slice(0, 3).join(', ')}`
      );
    }
    if (cfg.sql_policy.blocked_columns?.length) {
      bullets.push(
        `Denied columns: ${cfg.sql_policy.blocked_columns.slice(0, 3).join(', ')}`
      );
    }
  }
  if (cfg.allowed_recipient_domains?.length) {
    bullets.push(
      `Domain allowlist: ${cfg.allowed_recipient_domains.join(', ')}`
    );
  }
  if (cfg.block_pii_in_body) {
    bullets.push('Egress PII inspection enforced on email body');
  }
  if (cfg.arg_patterns?.order_id) {
    bullets.push(`Regex constraint: order_id ~ ${cfg.arg_patterns.order_id}`);
  }
  return bullets;
}

function PolicyEngineView() {
  const [policyData, setPolicyData] = useState(null);
  const [yamlDraft, setYamlDraft] = useState('');
  const [viewMode, setViewMode] = useState('rules');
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
      setError(`Failed to load policies: ${err.message}`);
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
      setNotice('Reloaded policies.yaml from disk.');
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
      setError(`Simulation failed: ${err.message}`);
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
      setNotice('Saved and hot-reloaded policies.yaml.');
      setViewMode('rules');
    } catch (err) {
      setError(`Validation error: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  const tools = policyData?.policies?.tools || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-white">
            Tool-Call Policy Engine
          </h2>
          <p className="mt-0.5 text-sm text-slate-400">
            Declarative YAML guardrails evaluated before agent tool execution · Default posture:{' '}
            <code className="rounded-md border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-xs text-amber-300">
              {policyData?.policies?.default_action || 'block'}
            </code>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-xl border border-white/10 bg-white/5 p-1 text-xs font-medium backdrop-blur-md">
            <button
              type="button"
              onClick={() => setViewMode('rules')}
              className={`rounded-lg px-3 py-1.5 transition ${
                viewMode === 'rules'
                  ? 'border border-violet-400/40 bg-violet-500/20 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Rule Matrix
            </button>
            <button
              type="button"
              onClick={() => setViewMode('editor')}
              className={`rounded-lg px-3 py-1.5 transition ${
                viewMode === 'editor'
                  ? 'border border-violet-400/40 bg-violet-500/20 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              YAML &amp; Simulator
            </button>
          </div>
          <button
            type="button"
            onClick={handleReload}
            disabled={reloading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-white/10"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${reloading ? 'animate-spin' : ''}`} />
            Reload
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs font-medium text-rose-200 backdrop-blur-md">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs font-medium text-emerald-200 backdrop-blur-md">
          {notice}
        </div>
      )}

      {viewMode === 'editor' ? (
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          <div className="glass-panel rounded-2xl xl:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-4 py-3">
              <span className="font-mono text-xs font-medium text-slate-300">
                backend/policy/policies.yaml
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleSimulate}
                  disabled={simulating}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-amber-400/35 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
                >
                  <FlaskConical className="h-3.5 w-3.5" />
                  {simulating ? 'Simulating...' : 'Dry-Run Replay'}
                </button>
                <button
                  type="button"
                  onClick={handleSave}
                  disabled={saving}
                  className="btn-apple-glow inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-semibold text-white transition disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" />
                  {saving ? 'Deploying...' : 'Save & Deploy'}
                </button>
              </div>
            </div>
            <textarea
              aria-label="YAML policy editor"
              rows={24}
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              spellCheck={false}
              className="w-full rounded-b-2xl bg-black/30 p-4 font-mono text-xs leading-relaxed text-cyan-100 focus:outline-none"
            />
          </div>

          <div className="glass-panel flex flex-col rounded-2xl xl:col-span-5">
            <div className="border-b border-white/10 px-4 py-3">
              <h3 className="text-xs font-semibold text-white">
                Dry-Run Impact Analysis
              </h3>
              <p className="text-[11px] text-slate-400">
                Edit a rule (e.g. change <code className="font-mono text-cyan-300">max: 500.0</code> to{' '}
                <code className="font-mono text-cyan-300">max: 100.0</code>) and click Dry-Run Replay.
              </p>
            </div>

            {!simReport ? (
              <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
                <FlaskConical className="h-7 w-7 text-slate-500" />
                <p className="mt-2 text-xs font-medium text-slate-300">
                  No simulation executed yet
                </p>
                <p className="mt-1 text-[11px] text-slate-500">
                  Replays historical tool calls in a sandboxed engine without modifying live rules.
                </p>
              </div>
            ) : (
              <div className="flex flex-1 flex-col p-4">
                <div className="mb-3 grid grid-cols-3 gap-2 text-center">
                  <div className="glass-tile rounded-xl p-2.5">
                    <div className="font-mono text-lg font-semibold text-rose-400 tabular-nums">
                      +{simReport.newly_blocked}
                    </div>
                    <div className="text-[10px] font-medium text-slate-400 uppercase">
                      Newly Blocked
                    </div>
                  </div>
                  <div className="glass-tile rounded-xl p-2.5">
                    <div className="font-mono text-lg font-semibold text-emerald-400 tabular-nums">
                      +{simReport.newly_allowed}
                    </div>
                    <div className="text-[10px] font-medium text-slate-400 uppercase">
                      Newly Allowed
                    </div>
                  </div>
                  <div className="glass-tile rounded-xl p-2.5">
                    <div className="font-mono text-lg font-semibold text-slate-300 tabular-nums">
                      {simReport.unchanged}
                    </div>
                    <div className="text-[10px] font-medium text-slate-400 uppercase">
                      Unchanged
                    </div>
                  </div>
                </div>

                <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
                  {(simReport.diffs || []).map((item, idx) => (
                    <div
                      key={idx}
                      className={`rounded-xl border p-2.5 text-xs ${
                        item.changed
                          ? 'border-amber-400/40 bg-amber-500/10'
                          : 'border-white/10 bg-white/[0.03]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 font-mono">
                        <span className="font-semibold text-white">
                          {item.tool_name}()
                        </span>
                        <span className="text-[11px] font-semibold">
                          <span
                            className={
                              item.current_allowed ? 'text-emerald-400' : 'text-rose-400'
                            }
                          >
                            {item.current_allowed ? 'ALLOW' : 'BLOCK'}
                          </span>
                          <span className="mx-1 text-slate-500">&rarr;</span>
                          <span
                            className={
                              item.draft_allowed ? 'text-emerald-300' : 'text-rose-300'
                            }
                          >
                            {item.draft_allowed ? 'ALLOW' : 'BLOCK'}
                          </span>
                        </span>
                      </div>
                      <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
                        {JSON.stringify(item.arguments)}
                      </div>
                      {item.draft_violations?.length > 0 && (
                        <div className="mt-1 text-[11px] text-rose-300">
                          {item.draft_violations.join('; ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {Object.entries(tools).map(([toolName, cfg]) => {
            const bullets = summarizeToolRules(cfg);
            return (
              <div
                key={toolName}
                className="glass-panel rounded-2xl p-5 transition hover:border-white/20"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-sm font-semibold text-white">
                    {toolName}()
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                      cfg.allowed
                        ? 'border-emerald-400/35 bg-emerald-500/15 text-emerald-300'
                        : 'border-rose-400/35 bg-rose-500/15 text-rose-300'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        cfg.allowed ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-rose-400 shadow-[0_0_8px_#fb7185]'
                      }`}
                    />
                    {cfg.allowed ? 'Allowlisted' : 'Denied'}
                  </span>
                </div>
                {cfg.description && (
                  <p className="mt-1.5 text-xs text-slate-400">{cfg.description}</p>
                )}
                <ul className="mt-3.5 space-y-1.5 border-t border-white/10 pt-3 text-xs text-slate-200">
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

function QuickStartModal({ open, onClose }) {
  const [copied, setCopied] = useState(false);
  if (!open) return null;

  const snippet = `curl -X POST ${firewallApi.baseUrl}/v1/chat/completions \\
  -H "Content-Type: application/json" \\
  -H "X-Session-Id: app-user-42" \\
  -d '{
    "messages": [
      {"role": "user", "content": "Check status of order ORD-1001"}
    ]
  }'`;

  const copySnippet = () => {
    navigator.clipboard?.writeText(snippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-md"
      onClick={onClose}
    >
      <div
        className="glass-console-glow w-full max-w-xl rounded-2xl p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between">
          <div>
            <h3 className="text-base font-semibold text-white">
              Proxy Gateway Endpoints
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              Drop-in reverse proxy for OpenAI SDKs, Gemini REST clients, and custom AI agents.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-4 space-y-2 text-xs">
          {[
            ['POST', '/v1/chat/completions', 'OpenAI-compatible proxy with full inspection'],
            ['POST', '/v1/gemini/generate', 'Gemini-native proxy endpoint'],
            ['POST', '/api/firewall/scan-tool-call', 'Standalone tool-call policy gate'],
            ['WS', '/ws/alerts', 'Real-time threat & ban WebSocket stream'],
          ].map(([method, path, desc]) => (
            <div
              key={path}
              className="glass-tile flex items-center justify-between gap-3 rounded-xl px-3 py-2"
            >
              <div className="flex items-center gap-2 font-mono">
                <span className="rounded-md bg-violet-500/25 px-1.5 py-0.5 text-[10px] font-semibold text-violet-200 ring-1 ring-violet-400/35">
                  {method}
                </span>
                <span className="text-slate-100">{path}</span>
              </div>
              <span className="hidden text-slate-400 sm:inline">{desc}</span>
            </div>
          ))}
        </div>

        <div className="mt-4">
          <div className="mb-1.5 flex items-center justify-between text-xs font-medium text-slate-300">
            <span>Example Request</span>
            <button
              type="button"
              onClick={copySnippet}
              className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-white/10"
            >
              {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="overflow-x-auto rounded-xl border border-white/10 bg-black/55 p-3.5 font-mono text-[11px] text-cyan-100">
            {snippet}
          </pre>
        </div>
      </div>
    </div>
  );
}

const NAV_META = {
  demo: { title: 'Interactive Playground', subtitle: 'Test live prompts, tool calls, and OFF vs ON protection' },
  dashboard: { title: 'Security Overview', subtitle: 'Real-time traffic telemetry, threat analytics, and audit logs' },
  sessions: { title: 'Access & Bans', subtitle: 'Sliding-window rate limits, risk escalation, and session bans' },
  policies: { title: 'Policy Engine', subtitle: 'Declarative YAML tool rules and dry-run simulation' },
  alerts: { title: 'Alert Routing', subtitle: 'WebSocket live stream, Slack/Discord webhooks, and delivery audit' },
};

export default function App() {
  const [activeTab, setActiveTab] = useState('demo');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [showApiModal, setShowApiModal] = useState(false);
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

  const navSections = [
    {
      label: 'Workspace',
      items: [
        { id: 'demo', label: 'Playground', icon: Terminal, livePill: true },
        { id: 'dashboard', label: 'Overview', icon: Activity },
      ],
    },
    {
      label: 'Security Controls',
      items: [
        { id: 'sessions', label: 'Access & Bans', icon: Ban, badge: activeBansCount },
        { id: 'policies', label: 'Policy Engine', icon: FileCode2 },
        { id: 'alerts', label: 'Alert Routing', icon: Bell },
      ],
    },
  ];

  const selectTab = (id) => {
    setActiveTab(id);
    setMobileNavOpen(false);
  };

  const currentMeta = NAV_META[activeTab] || NAV_META.demo;

  return (
    <div className="flex min-h-screen text-slate-100">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Apple Liquid Glass Left Sidebar */}
      <aside
        className={`glass-sidebar fixed inset-y-0 left-0 z-50 flex w-64 flex-col transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Brand Header */}
        <div className="flex h-14 items-center justify-between border-b border-white/10 px-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 via-indigo-500 to-violet-600 text-white shadow-[0_0_20px_-3px_rgba(99,102,241,0.7)] ring-1 ring-white/25">
              <Shield className="h-4 w-4" />
            </div>
            <div className="leading-none">
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold tracking-tight text-white">
                  SentinelGate
                </span>
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-emerald-300">
                  <span className="h-1 w-1 rounded-full bg-emerald-400 shadow-[0_0_6px_#34d399]" />
                  PROD
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-400">
                v1.1 · AI FIREWALL
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="rounded-lg p-1 text-slate-400 hover:bg-white/10 lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Sections */}
        <nav aria-label="Sidebar navigation" className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
          {navSections.map((sec) => (
            <div key={sec.label}>
              <div className="mb-2 px-2.5 text-[10px] font-semibold tracking-widest text-slate-500 uppercase">
                {sec.label}
              </div>
              <ul className="space-y-1">
                {sec.items.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => selectTab(item.id)}
                        className={`flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-xs font-medium transition-all ${
                          active
                            ? 'border border-violet-400/45 bg-gradient-to-r from-violet-500/20 via-indigo-500/15 to-cyan-500/10 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.16),0_0_24px_-8px_rgba(139,92,246,0.55)]'
                            : 'border border-transparent text-slate-400 hover:bg-white/[0.05] hover:text-slate-100'
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <Icon className={`h-4 w-4 ${active ? 'text-cyan-300' : 'text-slate-500'}`} />
                          {item.label}
                        </span>
                        {item.livePill && active && (
                          <span className="rounded-full border border-violet-400/40 bg-violet-500/20 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-violet-200">
                            LIVE
                          </span>
                        )}
                        {item.badge > 0 && (
                          <span className="rounded-full border border-rose-400/40 bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200 tabular-nums">
                            {item.badge} active
                          </span>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        {/* Bottom Runtime Status Glass Card */}
        <div className="border-t border-white/10 p-3.5">
          <div className="glass-tile rounded-xl p-3">
            <div className="mb-2.5 text-[10px] font-semibold tracking-widest text-slate-400 uppercase">
              Runtime Status
            </div>
            <div className="space-y-2 font-mono text-[11px]">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Proxy :8000</span>
                <span className="inline-flex items-center gap-1.5 text-slate-200">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      fwHealthy
                        ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]'
                        : 'bg-rose-500 shadow-[0_0_8px_#f43f5e]'
                    }`}
                  />
                  {fwHealthy ? 'Ready' : 'Offline'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Agent :8001</span>
                <span className="inline-flex items-center gap-1.5 text-slate-200">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      agentHealthy
                        ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]'
                        : 'bg-amber-400 shadow-[0_0_8px_#fbbf24]'
                    }`}
                  />
                  {agentHealthy ? 'Ready' : 'Offline'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">WS Stream</span>
                <span className="inline-flex items-center gap-1.5 text-slate-200">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      wsConnected
                        ? 'bg-cyan-400 shadow-[0_0_8px_#22d3ee]'
                        : 'bg-slate-500'
                    }`}
                  />
                  {wsConnected ? 'Live' : 'Idle'}
                </span>
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowApiModal(true)}
            className="mt-2.5 flex w-full items-center justify-center gap-2 rounded-xl border border-violet-400/35 bg-violet-500/15 px-3 py-2 text-xs font-medium text-violet-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.14)] transition hover:bg-violet-500/25"
          >
            <Terminal className="h-3.5 w-3.5 text-cyan-300" />
            API Endpoints
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Frosted Top Breadcrumb Bar */}
        <header className="glass-topbar sticky top-0 z-20 flex h-14 items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open menu"
              onClick={() => setMobileNavOpen(true)}
              className="rounded-lg border border-white/10 bg-white/5 p-1.5 text-slate-300 hover:bg-white/10 lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs">
              <span className="hidden text-slate-400 sm:inline">SentinelGate</span>
              <span className="hidden text-slate-600 sm:inline">/</span>
              <span className="font-semibold text-white">{currentMeta.title}</span>
              <span className="rounded-full border border-white/10 bg-white/5 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                v1.1
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden text-xs text-slate-400 md:inline">
              {currentMeta.subtitle}
            </span>
          </div>
        </header>

        {/* Active View */}
        <main className="mx-auto w-full max-w-[1360px] flex-1 p-4 sm:p-6 lg:p-7">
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
              onOpenAlerts={() => setActiveTab('alerts')}
            />
          )}
          {activeTab === 'sessions' && (
            <SessionsManager
              refreshToken={wsRefreshToken}
              onStatusChange={refreshBanBadge}
            />
          )}
          {activeTab === 'policies' && <PolicyEngineView />}
          {activeTab === 'alerts' && (
            <div className="space-y-6">
              <div className="border-b border-white/10 pb-5">
                <h2 className="text-xl font-semibold tracking-tight text-white">
                  Real-Time Alert Routing
                </h2>
                <p className="mt-0.5 text-sm text-slate-400">
                  Configure WebSocket broadcasts, Slack &amp; Discord webhooks, severity thresholds, and audit delivery history.
                </p>
              </div>
              <AlertSettingsPanel refreshToken={wsRefreshToken} />
            </div>
          )}
        </main>
      </div>

      <QuickStartModal open={showApiModal} onClose={() => setShowApiModal(false)} />

      {/* Floating Apple Liquid Glass Alert Toasts */}
      {toasts.length > 0 && (
        <aside
          aria-live="assertive"
          aria-label="Live security alerts"
          className="fixed right-4 bottom-4 z-50 flex w-96 max-w-[92vw] flex-col gap-2.5"
        >
          {toasts.map((toast) => (
            <div
              key={toast.alert_id}
              className={`glass-panel rounded-2xl p-4 ${
                toast.severity === 'critical'
                  ? 'border-rose-500/45 shadow-[0_0_28px_-6px_rgba(244,63,94,0.45)]'
                  : 'border-amber-400/40 shadow-[0_0_24px_-6px_rgba(245,158,11,0.35)]'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-white">
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${
                      toast.severity === 'critical'
                        ? 'bg-rose-400 shadow-[0_0_8px_#fb7185]'
                        : 'bg-amber-400 shadow-[0_0_8px_#fbbf24]'
                    }`}
                  />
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
              <div className="mt-2 flex items-center justify-between font-mono text-[11px] text-slate-400">
                <span>session: {toast.session_id}</span>
                {toast.event_type === 'session_banned' && (
                  <button
                    type="button"
                    onClick={() => setActiveTab('sessions')}
                    className="font-sans font-medium text-cyan-300 hover:underline"
                  >
                    Manage Ban &rarr;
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
