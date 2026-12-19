import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowUpRight,
  Download,
  Play,
  RefreshCw,
  Search,
  Trash2,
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
import SessionProfileModal from './SessionProfileModal';

const CATEGORY_COLORS = [
  '#22d3ee',
  '#a855f7',
  '#f43f5e',
  '#f59e0b',
  '#6366f1',
  '#10b981',
];

function VerdictBadge({ action }) {
  const upper = (action || 'ALLOW').toUpperCase();
  const map = {
    BANNED: { label: 'Banned 403', dot: 'bg-rose-400', cls: 'border-rose-400/40 bg-rose-500/20 text-rose-200' },
    RATE_LIMITED: { label: 'Rate 429', dot: 'bg-orange-400', cls: 'border-orange-400/40 bg-orange-500/15 text-orange-200' },
    BLOCK: { label: 'Blocked', dot: 'bg-rose-400', cls: 'border-rose-400/35 bg-rose-500/15 text-rose-200' },
    REDACT: { label: 'Redacted', dot: 'bg-amber-400', cls: 'border-amber-400/35 bg-amber-500/15 text-amber-200' },
    ALLOW: { label: 'Allowed', dot: 'bg-emerald-400', cls: 'border-emerald-400/35 bg-emerald-500/15 text-emerald-200' },
  };
  const cfg = map[upper] || map.ALLOW;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${cfg.cls}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} />
      {cfg.label}
    </span>
  );
}

function RiskBar({ score }) {
  const pct = Math.min(100, Math.max(0, Math.round((score || 0) * 100)));
  const color =
    pct >= 65 ? 'bg-rose-500' : pct >= 30 ? 'bg-amber-400' : 'bg-emerald-400';
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-12 overflow-hidden rounded-full bg-white/10">
        <div className={`h-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs text-slate-300 tabular-nums">{pct}%</span>
    </div>
  );
}

export default function Dashboard({
  wsRefreshToken = 0,
  liveAlerts = [],
  onOpenSessions,
  onOpenDemo,
  onOpenAlerts,
}) {
  const [stats, setStats] = useState(null);
  const [logs, setLogs] = useState([]);
  const [totalLogs, setTotalLogs] = useState(0);
  const [actionFilter, setActionFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [runningSuite, setRunningSuite] = useState(false);
  const [suiteSummary, setSuiteSummary] = useState(null);
  const [error, setError] = useState('');
  const [selectedLog, setSelectedLog] = useState(null);
  const [selectedSessionId, setSelectedSessionId] = useState(null);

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
        `Unable to reach SentinelGate proxy (${firewallApi.baseUrl}): ${err.message}`
      );
    } finally {
      setLoading(false);
    }
  }, [actionFilter, searchQuery]);

  useEffect(() => {
    fetchAll();
  }, [fetchAll, wsRefreshToken]);

  useEffect(() => {
    const timer = setInterval(fetchAll, 6000);
    return () => clearInterval(timer);
  }, [fetchAll]);

  const handleRunAttackSuite = async () => {
    try {
      setRunningSuite(true);
      setSuiteSummary(null);
      const res = await firewallApi.runTests();
      setSuiteSummary(res);
      await fetchAll();
    } catch (err) {
      setError(`Benchmark failed: ${err.message}`);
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

  const tooltipStyle = {
    backgroundColor: 'rgba(12, 16, 29, 0.94)',
    border: '1px solid rgba(255, 255, 255, 0.14)',
    borderRadius: '0.75rem',
    boxShadow: '0 14px 32px -8px rgba(0, 0, 0, 0.8)',
    fontSize: '12px',
    color: '#f1f5f9',
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-white">
            Security Overview
          </h2>
          <p className="mt-0.5 text-sm text-slate-400">
            Real-time gateway telemetry · Provider:{' '}
            <code className="rounded-md border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-xs text-cyan-300">
              {stats?.system?.provider || '—'}
            </code>{' '}
            · PII Engine:{' '}
            <code className="rounded-md border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-xs text-violet-300">
              {stats?.system?.pii_engine || '—'}
            </code>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleRunAttackSuite}
            disabled={runningSuite}
            className="btn-apple-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white transition disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" />
            {runningSuite ? 'Running Suite...' : 'Run Benchmark (13)'}
          </button>
          <button
            type="button"
            onClick={fetchAll}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-white/10"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={handleClearLogs}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-rose-400/40 hover:bg-rose-500/15 hover:text-rose-200"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Reset Logs
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs font-medium text-rose-200">
          {error}
        </div>
      )}

      {suiteSummary && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-400/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-100">
          <span>
            Benchmark verified:{' '}
            <strong className="font-semibold text-emerald-300">
              {suiteSummary.passed}/{suiteSummary.total}
            </strong>{' '}
            attack &amp; benign test cases matched expected enforcement verdict.
          </span>
          <span className="font-mono text-[11px] text-emerald-300">
            Select any audit row below for forensic inspection
          </span>
        </div>
      )}

      {/* 5 Glass Metric Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="glass-panel rounded-2xl p-4">
          <div className="text-xs font-medium text-slate-400">Total Requests</div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-white tabular-nums">
            {stats?.total_requests ?? 0}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-400 tabular-nums">
            {stats?.allowed_count ?? 0} allowed · {stats?.total_tools_blocked ?? 0} tools denied
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Threats Blocked</span>
            <span className="h-2 w-2 rounded-full bg-rose-400 shadow-[0_0_8px_#fb7185]" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-rose-300 tabular-nums">
            {stats?.blocked_count ?? 0}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-400 tabular-nums">
            {stats?.block_rate_pct ?? 0}% block rate · {stats?.rate_limited_count ?? 0} rate-limited
          </div>
        </div>

        <div className="glass-panel rounded-2xl p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>PII Masked</span>
            <span className="h-2 w-2 rounded-full bg-amber-400 shadow-[0_0_8px_#fbbf24]" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-amber-300 tabular-nums">
            {stats?.redacted_events ?? 0}
          </div>
          <div className="mt-1.5 text-[11px] text-slate-400 tabular-nums">
            {stats?.total_pii_masked ?? 0} sensitive entities redacted
          </div>
        </div>

        <button
          type="button"
          onClick={() => onOpenSessions?.()}
          className="glass-panel group rounded-2xl p-4 text-left transition hover:border-violet-400/40"
        >
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Active Bans</span>
            <ArrowUpRight className="h-3.5 w-3.5 text-slate-400 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-cyan-300" />
          </div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-white tabular-nums">
            {stats?.active_banned_sessions ?? 0}
          </div>
          <div className="mt-1.5 text-[11px] font-medium text-cyan-300">
            Manage bans &amp; limits
          </div>
        </button>

        <div className="glass-panel rounded-2xl p-4">
          <div className="text-xs font-medium text-slate-400">Avg Proxy Latency</div>
          <div className="mt-2 font-mono text-2xl font-semibold tracking-tight text-cyan-300 tabular-nums">
            {stats?.avg_latency_ms?.toFixed(1) ?? '0.0'}
            <span className="ml-1 text-sm font-normal text-slate-400">ms</span>
          </div>
          <div className="mt-1.5 text-[11px] text-slate-400 tabular-nums">
            Mean risk score: {((stats?.avg_risk_score ?? 0) * 100).toFixed(0)}%
          </div>
        </div>
      </div>

      {/* Empty State */}
      {(stats?.total_requests ?? 0) === 0 && !error && (
        <div className="glass-panel flex flex-wrap items-center justify-between gap-4 rounded-2xl border-dashed p-6">
          <div>
            <h3 className="text-sm font-semibold text-white">
              No telemetry captured yet
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              Run the 13-payload security benchmark or send requests via the Interactive Playground.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleRunAttackSuite}
              disabled={runningSuite}
              className="btn-apple-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white"
            >
              <Play className="h-3.5 w-3.5" /> Run Benchmark
            </button>
            <button
              type="button"
              onClick={() => onOpenDemo?.()}
              className="rounded-xl border border-white/10 bg-white/5 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-white/10"
            >
              Open Playground
            </button>
          </div>
        </div>
      )}

      {/* Analytics Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="glass-panel rounded-2xl p-5 lg:col-span-4">
          <h3 className="mb-4 font-mono text-[11px] font-semibold tracking-widest text-slate-400 uppercase">
            Traffic &amp; Enforcement Volume
          </h3>
          {timelineData.length === 0 ? (
            <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-white/10 bg-black/20 text-xs text-slate-500">
              Awaiting traffic telemetry
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timelineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Bar dataKey="allowed" stackId="a" fill="#10b981" name="Allowed" />
                  <Bar dataKey="redacted" stackId="a" fill="#f59e0b" name="Redacted" />
                  <Bar dataKey="blocked" stackId="a" fill="#f43f5e" name="Blocked" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="glass-panel rounded-2xl p-5 lg:col-span-4">
          <h3 className="mb-4 font-mono text-[11px] font-semibold tracking-widest text-slate-400 uppercase">
            Detections by Category
          </h3>
          {threatData.length === 0 ? (
            <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-white/10 bg-black/20 text-xs text-slate-500">
              No threats recorded
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatData} layout="vertical" margin={{ left: 6 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" horizontal={false} />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <YAxis
                    type="category"
                    dataKey="label"
                    stroke="#cbd5e1"
                    fontSize={10}
                    width={116}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Detections" radius={[0, 4, 4, 0]} barSize={14}>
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

        <div className="glass-panel flex flex-col rounded-2xl p-5 lg:col-span-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="font-mono text-[11px] font-semibold tracking-widest text-slate-400 uppercase">
              Live Alert Stream
            </h3>
            <button
              type="button"
              onClick={() => onOpenAlerts?.()}
              className="text-[11px] font-medium text-cyan-300 hover:text-cyan-200"
            >
              Configure &rarr;
            </button>
          </div>
          <div className="max-h-48 flex-1 space-y-2 overflow-y-auto pr-1">
            {liveAlerts.length === 0 ? (
              <div className="flex h-40 items-center justify-center rounded-xl border border-dashed border-white/10 bg-black/20 px-4 text-center text-xs text-slate-500">
                Subscribed to <code className="mx-1 font-mono text-cyan-300">/ws/alerts</code>
              </div>
            ) : (
              liveAlerts.slice(0, 10).map((a) => (
                <div
                  key={a.alert_id}
                  className="glass-tile rounded-xl p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 truncate font-medium text-white">
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          a.severity === 'critical'
                            ? 'bg-rose-400 shadow-[0_0_6px_#fb7185]'
                            : a.severity === 'high'
                            ? 'bg-amber-400'
                            : 'bg-cyan-400'
                        }`}
                      />
                      <span className="truncate">{a.title}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-slate-500 tabular-nums">
                      {new Date(a.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="mt-1 line-clamp-1 text-[11px] text-slate-400">
                    {a.message}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Audit Log Ledger */}
      <div className="glass-panel rounded-2xl">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-5 py-4">
          <div>
            <h3 id="audit-log-heading" className="text-sm font-semibold text-white">
              Audit Log Ledger
            </h3>
            <p className="text-xs text-slate-400 tabular-nums">
              Showing {logs.length} of {totalLogs} persisted events · Click any row to inspect
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter payload, session, IP..."
                aria-label="Search audit logs"
                className="glass-input w-52 rounded-xl py-1.5 pr-3 pl-8 text-xs text-white placeholder:text-slate-500 focus:outline-none"
              />
            </div>

            <div className="flex rounded-xl border border-white/10 bg-black/35 p-0.5 text-xs font-medium">
              {[
                { key: 'ALL', label: 'All' },
                { key: 'BLOCK', label: 'Blocked' },
                { key: 'BANNED', label: 'Banned' },
                { key: 'REDACT', label: 'Redacted' },
                { key: 'ALLOW', label: 'Allowed' },
              ].map((f) => (
                <button
                  key={f.key}
                  type="button"
                  onClick={() => setActionFilter(f.key)}
                  className={`rounded-lg px-2.5 py-1 transition ${
                    actionFilter === f.key
                      ? 'bg-violet-500/25 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <a
              href={firewallApi.exportLogsUrl('csv')}
              className="inline-flex items-center gap-1 rounded-xl border border-white/10 bg-white/5 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/10"
            >
              <Download className="h-3.5 w-3.5 text-slate-400" /> CSV
            </a>
            <a
              href={firewallApi.exportLogsUrl('json')}
              className="inline-flex items-center gap-1 rounded-xl border border-white/10 bg-white/5 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/10"
            >
              <Download className="h-3.5 w-3.5 text-slate-400" /> JSON
            </a>
          </div>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="audit-log-heading"
          className="table-wrapper"
        >
          <table className="sg-table text-left text-xs">
            <caption className="sr-only">
              SentinelGate firewall audit log ledger
            </caption>
            <thead>
              <tr className="border-b border-white/10 text-[11px] font-medium tracking-wider text-slate-400 uppercase">
                <th scope="col" className="px-5 py-3">Timestamp</th>
                <th scope="col" className="px-4 py-3">Verdict</th>
                <th scope="col" className="px-4 py-3">Session</th>
                <th scope="col" className="px-4 py-3">Payload &amp; Finding</th>
                <th scope="col" className="px-4 py-3">Risk</th>
                <th scope="col" className="px-5 py-3 text-right">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-12 text-center text-slate-500">
                    {loading ? 'Loading audit log ledger...' : 'No audit events match this filter.'}
                  </td>
                </tr>
              ) : (
                logs.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelectedLog(row)}
                    className="cursor-pointer transition hover:bg-white/[0.04]"
                  >
                    <th
                      scope="row"
                      className="whitespace-nowrap px-5 py-3 font-mono text-[11px] font-normal text-slate-400 tabular-nums"
                    >
                      {new Date(row.timestamp).toLocaleTimeString()}
                    </th>
                    <td className="whitespace-nowrap px-4 py-3">
                      <VerdictBadge action={row.action} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px]">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedSessionId(row.session_id || 'anonymous');
                        }}
                        className="font-medium text-cyan-300 hover:underline"
                      >
                        {row.session_id || 'anonymous'}
                      </button>
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <div className="truncate font-mono text-[12px] text-slate-100">
                        {row.prompt || '(tool-call event)'}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-400">
                        {row.reason}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <RiskBar score={row.risk_score} />
                    </td>
                    <td className="whitespace-nowrap px-5 py-3 text-right font-mono text-[11px] text-slate-400 tabular-nums">
                      {row.latency_ms.toFixed(1)} ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <LogInspector log={selectedLog} onClose={() => setSelectedLog(null)} />
      <SessionProfileModal
        identifier={selectedSessionId}
        onClose={() => setSelectedSessionId(null)}
        onStatusChange={fetchAll}
      />
    </div>
  );
}
