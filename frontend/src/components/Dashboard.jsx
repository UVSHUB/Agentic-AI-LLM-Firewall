import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Clock,
  EyeOff,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import { firewallApi } from '../api';
import LogInspector from './LogInspector';

const CATEGORY_COLORS = [
  '#f43f5e',
  '#f97316',
  '#f59e0b',
  '#a855f7',
  '#06b6d4',
  '#ec4899',
];

function ActionPill({ action }) {
  const upper = (action || 'ALLOW').toUpperCase();
  if (upper === 'BLOCK') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/35">
        <ShieldAlert className="h-3 w-3" /> BLOCK
      </span>
    );
  }
  if (upper === 'REDACT') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-300 ring-1 ring-amber-500/35">
        <EyeOff className="h-3 w-3" /> REDACT
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/35">
      <ShieldCheck className="h-3 w-3" /> ALLOW
    </span>
  );
}

function RiskMeter({ score }) {
  const pct = Math.min(100, Math.max(0, Math.round((score || 0) * 100)));
  const barColor =
    pct >= 65 ? 'bg-rose-500' : pct >= 30 ? 'bg-amber-400' : 'bg-emerald-500';
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs text-slate-300">{pct}%</span>
    </div>
  );
}

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [logs, setLogs] = useState([]);
  const [totalLogs, setTotalLogs] = useState(0);
  const [actionFilter, setActionFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [runningSuite, setRunningSuite] = useState(false);
  const [suiteSummary, setSuiteSummary] = useState(null);
  const [error, setError] = useState('');
  const [selectedLog, setSelectedLog] = useState(null);

  const fetchAll = useCallback(async () => {
    try {
      setLoading(true);
      const [statsRes, logsRes] = await Promise.all([
        firewallApi.stats(),
        firewallApi.logs({
          action: actionFilter,
          search: searchQuery,
          limit: 80,
        }),
      ]);
      setStats(statsRes);
      setLogs(logsRes.logs || []);
      setTotalLogs(logsRes.total || 0);
      setError('');
    } catch (err) {
      setError(
        `Cannot reach SentinelGate Firewall (${firewallApi.baseUrl}): ${err.message}`
      );
    } finally {
      setLoading(false);
    }
  }, [actionFilter, searchQuery]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(fetchAll, 3000);
    return () => clearInterval(timer);
  }, [autoRefresh, fetchAll]);

  const handleRunAttackSuite = async () => {
    try {
      setRunningSuite(true);
      setSuiteSummary(null);
      const res = await firewallApi.runTests();
      setSuiteSummary(res);
      await fetchAll();
    } catch (err) {
      setError(`Attack suite failed: ${err.message}`);
    } finally {
      setRunningSuite(false);
    }
  };

  const handleClearLogs = async () => {
    try {
      await firewallApi.clearLogs();
      setSuiteSummary(null);
      await fetchAll();
    } catch (err) {
      setError(`Failed to clear logs: ${err.message}`);
    }
  };

  const timelineData = stats?.timeline || [];
  const threatData = (stats?.threat_breakdown || []).map((item) => ({
    ...item,
    label: item.category.replace(/_/g, ' '),
  }));

  return (
    <div className="space-y-6">
      {/* Control Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1 font-mono text-slate-300">
            <Zap className="h-3.5 w-3.5 text-cyan-400" />
            Provider: <strong className="text-cyan-300">{stats?.system?.provider || '—'}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1 font-mono text-slate-300">
            Injection: <strong className="text-slate-100">{stats?.system?.injection_scanner || '—'}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 px-2.5 py-1 font-mono text-slate-300">
            PII Engine: <strong className="text-amber-300">{stats?.system?.pii_engine || '—'}</strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleRunAttackSuite}
            disabled={runningSuite}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" />
            {runningSuite ? 'Running Attack Suite...' : 'Run Attack Suite'}
          </button>

          <button
            type="button"
            onClick={() => setAutoRefresh((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              autoRefresh
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${autoRefresh ? 'animate-spin' : ''}`} style={{ animationDuration: '6s' }} />
            {autoRefresh ? 'Live (3s)' : 'Paused'}
          </button>

          <button
            type="button"
            onClick={handleClearLogs}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/50 hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Logs
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {suiteSummary && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-sm text-cyan-100">
          <span>
            Attack Simulation Complete:{' '}
            <strong>
              {suiteSummary.passed}/{suiteSummary.total}
            </strong>{' '}
            test cases matched expected firewall verdict.
          </span>
          <span className="font-mono text-xs text-cyan-300">
            Click any audit row below to inspect raw vs. redacted payloads.
          </span>
        </div>
      )}

      {/* 4 KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium tracking-wider text-slate-400 uppercase">
              Total Inspected
            </span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-3xl font-bold text-white">
            {stats?.total_requests ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            <span className="text-emerald-400">{stats?.allowed_count ?? 0} allowed</span> ·{' '}
            {stats?.total_tools_blocked ?? 0} tool calls blocked
          </div>
        </div>

        <div className="rounded-2xl border border-rose-500/25 bg-slate-900/75 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium tracking-wider text-slate-400 uppercase">
              Blocked Attacks
            </span>
            <AlertOctagon className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 font-mono text-3xl font-bold text-rose-400">
            {stats?.blocked_count ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {stats?.block_rate_pct ?? 0}% of inspected traffic blocked
          </div>
        </div>

        <div className="rounded-2xl border border-amber-500/25 bg-slate-900/75 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium tracking-wider text-slate-400 uppercase">
              Redacted PII Events
            </span>
            <EyeOff className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 font-mono text-3xl font-bold text-amber-300">
            {stats?.redacted_events ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {stats?.total_pii_masked ?? 0} total secrets &amp; PII entities masked
          </div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium tracking-wider text-slate-400 uppercase">
              Avg Risk &amp; Latency
            </span>
            <Clock className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-bold text-white">
              {((stats?.avg_risk_score ?? 0) * 100).toFixed(0)}%
            </span>
            <span className="font-mono text-sm text-cyan-300">
              {stats?.avg_latency_ms?.toFixed(1) ?? '0.0'} ms
            </span>
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Threshold: {((stats?.system?.threshold ?? 0.65) * 100).toFixed(0)}% injection cutoff
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
          <h3 className="mb-4 text-sm font-semibold text-slate-200">
            Live Traffic &amp; Enforcement Timeline
          </h3>
          {timelineData.length === 0 ? (
            <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-slate-800 text-xs text-slate-500">
              No traffic yet — click "Run Attack Suite" or chat with the Demo Agent.
            </div>
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timelineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '0.5rem',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Bar dataKey="allowed" stackId="a" fill="#10b981" name="Allowed" />
                  <Bar dataKey="redacted" stackId="a" fill="#f59e0b" name="Redacted" />
                  <Bar dataKey="blocked" stackId="a" fill="#f43f5e" name="Blocked" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
          <h3 className="mb-4 text-sm font-semibold text-slate-200">
            Attack &amp; Threat Category Breakdown
          </h3>
          {threatData.length === 0 ? (
            <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-slate-800 text-xs text-slate-500">
              No threats detected yet.
            </div>
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatData} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="label"
                    stroke="#cbd5e1"
                    fontSize={11}
                    width={135}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '0.5rem',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Events" radius={[0, 6, 6, 0]}>
                    {threatData.map((entry, index) => (
                      <Cell
                        key={entry.category}
                        fill={CATEGORY_COLORS[index % CATEGORY_COLORS.length]}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Live Audit Logs Table */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 id="audit-log-heading" className="text-base font-semibold text-white">
              Live Security Audit Logs
            </h3>
            <p className="text-xs text-slate-400">
              Showing {logs.length} of {totalLogs} events — click any row to open the Forensic Inspector
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search prompts, reasons..."
                aria-label="Search audit logs"
                className="w-52 rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
              {['ALL', 'BLOCK', 'REDACT', 'ALLOW'].map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setActionFilter(f)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    actionFilter === f
                      ? 'bg-slate-800 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="audit-log-heading"
          className="table-wrapper border border-slate-800/90"
        >
          <table className="sg-table text-left text-xs">
            <caption className="sr-only">
              Real-time SentinelGate firewall audit log entries
            </caption>
            <thead>
              <tr className="border-b border-slate-800 text-[11px] tracking-wider text-slate-400 uppercase">
                <th scope="col" className="px-4 py-3">Time</th>
                <th scope="col" className="px-4 py-3">Action</th>
                <th scope="col" className="px-4 py-3">Category</th>
                <th scope="col" className="px-4 py-3">Prompt &amp; Verdict Reason</th>
                <th scope="col" className="px-4 py-3">Risk</th>
                <th scope="col" className="px-4 py-3 text-right">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                    {loading
                      ? 'Loading audit logs...'
                      : 'No audit log entries match the current filter.'}
                  </td>
                </tr>
              ) : (
                logs.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelectedLog(row)}
                    className="cursor-pointer transition hover:bg-slate-800/55"
                  >
                    <th
                      scope="row"
                      className="whitespace-nowrap px-4 py-3 font-mono font-normal text-slate-400"
                    >
                      {new Date(row.timestamp).toLocaleTimeString()}
                    </th>
                    <td className="whitespace-nowrap px-4 py-3">
                      <ActionPill action={row.action} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-300">
                      {row.threat_category || 'none'}
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <div className="truncate font-mono text-slate-100">
                        {row.prompt || '(tool-call event)'}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-400">
                        {row.reason}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <RiskMeter score={row.risk_score} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-slate-400">
                      {row.latency_ms.toFixed(1)} ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Native Accessible Modal Inspector */}
      <LogInspector log={selectedLog} onClose={() => setSelectedLog(null)} />
    </div>
  );
}
