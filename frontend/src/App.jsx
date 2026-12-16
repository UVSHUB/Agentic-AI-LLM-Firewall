import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  FileCode,
  RefreshCw,
  Shield,
} from 'lucide-react';

import { agentApi, firewallApi } from './api';
import Dashboard from './components/Dashboard';
import DemoChat from './components/DemoChat';

function PolicyViewer() {
  const [policyData, setPolicyData] = useState(null);
  const [reloading, setReloading] = useState(false);
  const [error, setError] = useState('');

  const loadPolicies = async () => {
    try {
      const res = await firewallApi.policies();
      setPolicyData(res);
      setError('');
    } catch (err) {
      setError(`Could not load policies: ${err.message}`);
    }
  };

  useEffect(() => {
    loadPolicies();
  }, []);

  const handleReload = async () => {
    try {
      setReloading(true);
      await firewallApi.reloadPolicies();
      await loadPolicies();
    } catch (err) {
      setError(`Reload failed: ${err.message}`);
    } finally {
      setReloading(false);
    }
  };

  const tools = policyData?.policies?.tools || {};

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div>
          <h2 className="text-base font-semibold text-white">
            Active Tool-Call Policy Engine (policies.yaml)
          </h2>
          <p className="mt-0.5 font-mono text-xs text-slate-400">
            Default action:{' '}
            <span className="text-rose-300">
              {policyData?.policies?.default_action || 'block'}
            </span>{' '}
            · Global rate limit:{' '}
            <span className="text-cyan-300">
              {policyData?.policies?.global_rate_limit_per_minute || 120}/min
            </span>
          </p>
        </div>
        <button
          type="button"
          onClick={handleReload}
          disabled={reloading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-100 transition hover:border-cyan-500/50 hover:text-cyan-300"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${reloading ? 'animate-spin' : ''}`} />
          Reload policies.yaml
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {Object.entries(tools).map(([toolName, cfg]) => (
          <div
            key={toolName}
            className="rounded-2xl border border-slate-800 bg-slate-900/75 p-4"
          >
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="font-mono text-sm font-bold text-cyan-300">
                {toolName}()
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 font-mono text-[11px] font-bold ${
                  cfg.allowed
                    ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/35'
                    : 'bg-rose-500/15 text-rose-300 ring-1 ring-rose-500/35'
                }`}
              >
                {cfg.allowed ? 'ALLOWLISTED' : 'BLOCKED'}
              </span>
            </div>
            {cfg.description && (
              <p className="mb-3 text-xs text-slate-400">{cfg.description}</p>
            )}
            <pre className="max-h-56 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
              {JSON.stringify(cfg, null, 2)}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [fwHealthy, setFwHealthy] = useState(null);
  const [agentHealthy, setAgentHealthy] = useState(null);

  useEffect(() => {
    const checkHealth = async () => {
      try {
        await firewallApi.health();
        setFwHealthy(true);
      } catch {
        setFwHealthy(false);
      }
      try {
        await agentApi.health();
        setAgentHealthy(true);
      } catch {
        setAgentHealthy(false);
      }
    };
    checkHealth();
    const t = setInterval(checkHealth, 8000);
    return () => clearInterval(t);
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top Navigation Bar */}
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
                Agentic AI &amp; LLM Security Firewall
              </p>
            </div>
          </div>

          {/* Tabs */}
          <nav aria-label="Main navigation" className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900 p-1 text-xs font-medium">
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
              Security Dashboard
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('demo')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 transition ${
                activeTab === 'demo'
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/35'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Bot className="h-3.5 w-3.5" />
              Vulnerable Agent Demo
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
              Tool Policies
            </button>
          </nav>

          {/* Service Health Pills */}
          <div className="flex items-center gap-2 text-[11px] font-mono">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 ring-1 ${
                fwHealthy
                  ? 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30'
                  : 'bg-rose-500/10 text-rose-300 ring-rose-500/30'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  fwHealthy ? 'bg-emerald-400' : 'bg-rose-400'
                }`}
              />
              Proxy :8000
            </span>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 ring-1 ${
                agentHealthy
                  ? 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30'
                  : 'bg-amber-500/10 text-amber-300 ring-amber-500/30'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  agentHealthy ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              Agent :8001
            </span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {activeTab === 'dashboard' && <Dashboard />}
        {activeTab === 'demo' && <DemoChat />}
        {activeTab === 'policies' && <PolicyViewer />}
      </main>
    </div>
  );
}
