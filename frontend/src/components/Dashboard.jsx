import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Ban,
  Bell,
  Clock,
  Download,
  Eye,
  EyeOff,
  Gauge,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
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
import AlertSettingsPanel from './AlertSettingsPanel';
import LogInspector from './LogInspector';
import SessionProfileModal from './SessionProfileModal';

const CATEGORY_COLORS = [
  '#e11d48',
  '#ea580c',
  '#d97706',
  '#7c3aed',
  '#0284c7',
  '#db2777',
];

function ActionPill({ action }) {
  const upper = (action || 'ALLOW').toUpperCase();
  if (upper === 'BANNED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-0.5 text-xs font-bold text-rose-800 ring-1 ring-rose-300">
        <Ban className="h-3 w-3" /> Banned
      </span>
    );
  }
  if (upper === 'RATE_LIMITED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-orange-50 px-2.5 py-0.5 text-xs font-bold text-orange-800 ring-1 ring-orange-200">
        <Gauge className="h-3 w-3" /> Rate Limit
      </span>
    );
  }
  if (upper === 'BLOCK') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-0.5 text-xs font-semibold text-rose-700 ring-1 ring-rose-200">
        <ShieldAlert className="h-3 w-3" /> Blocked
      </span>
    );
  }
  if (upper === 'REDACT') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-800 ring-1 ring-amber-200">
        <EyeOff className="h-3 w-3" /> Privacy Masked
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-200">
      <ShieldCheck className="h-3 w-3" /> Safe
    </span>
  );
}

function RiskMeter({ score }) {
  const pct = Math.min(100, Math.max(0, Math.round((score || 0) * 100)));
  const barColor =
    pct >= 65 ? 'bg-rose-500' : pct >= 30 ? 'bg-amber-500' : 'bg-emerald-500';
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-200">
        <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs font-medium text-slate-700">{pct}%</span>
    </div>
  );
}

export default function Dashboard({
  wsRefreshToken = 0,
  liveAlerts = [],
  onOpenSessions,
  onOpenDemo,
}) {
  const [stats, setStats] = useState(null);
  const [logs, setLogs] = useState([]);
  const [totalLogs, setTotalLogs] = useState(0);
  const [actionFilter, setActionFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [runningSuite, setRunningSuite] = useState(false);
  const [sendingAlert, setSendingAlert] = useState(false);
  const [suiteSummary, setSuiteSummary] = useState(null);
  const [error, setError] = useState('');
  const [selectedLog, setSelectedLog] = useState(null);
  const [selectedSessionId, setSelectedSessionId] = useState(null);
  const [showAlertSettings, setShowAlertSettings] = useState(false);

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
      setError(`Test suite failed: ${err.message}`);
    } finally {
      setRunningSuite(false);
    }
  };

  const handleTestAlert = async () => {
    try {
      setSendingAlert(true);
      await firewallApi.sendTestAlert();
    } catch (err) {
      setError(`Alert test failed: ${err.message}`);
    } finally {
      setSendingAlert(false);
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
    backgroundColor: '#ffffff',
    border: '1px solid #e2e8f0',
    borderRadius: '0.75rem',
    boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.12)',
    fontSize: '12px',
    color: '#0f172a',
  };

  return (
    <div className="space-y-6">
      {/* Overview Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-slate-900">
            Security Overview &amp; Audit Logs
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Every prompt and AI tool action inspected by SentinelGate is recorded here in real time.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleRunAttackSuite}
            disabled={runningSuite}
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-indigo-500 disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" />
            {runningSuite ? 'Running 13 Tests...' : 'Run 13-Attack Test'}
          </button>

          <button
            type="button"
            onClick={() => setShowAlertSettings((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition ${
              showAlertSettings
                ? 'border-indigo-300 bg-indigo-50 text-indigo-700'
                : 'border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100'
            }`}
          >
            <Bell className="h-3.5 w-3.5" />
            {showAlertSettings ? 'Hide Alert Settings' : 'Alerts & Webhooks'}
          </button>

          <button
            type="button"
            onClick={handleTestAlert}
            disabled={sendingAlert}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-60"
          >
            Test Alert
          </button>

          <button
            type="button"
            onClick={fetchAll}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={handleClearLogs}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-600 transition hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm font-medium text-rose-700">
          {error}
        </div>
      )}

      {suiteSummary && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
          <span>
            Automated Security Check Passed:{' '}
            <strong>
              {suiteSummary.passed} / {suiteSummary.total}
            </strong>{' '}
            attack &amp; safety scenarios handled accurately!
          </span>
          <span className="text-xs font-medium text-emerald-700">
            Click &quot;Inspect&quot; on any log row below to see raw vs. redacted details.
          </span>
        </div>
      )}

      {showAlertSettings && <AlertSettingsPanel refreshToken={wsRefreshToken} />}

      {/* 5 Crisp Light KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Messages Checked</span>
            <Activity className="h-4 w-4 text-indigo-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {stats?.total_requests ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {stats?.allowed_count ?? 0} safe · {stats?.total_tools_blocked ?? 0} bad tools blocked
          </div>
        </div>

        <div className="rounded-2xl border border-rose-200/80 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Attacks Stopped</span>
            <AlertOctagon className="h-4 w-4 text-rose-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-rose-600">
            {stats?.blocked_count ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {stats?.block_rate_pct ?? 0}% of total traffic
          </div>
        </div>

        <div className="rounded-2xl border border-amber-200/80 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Privacy Masked</span>
            <EyeOff className="h-4 w-4 text-amber-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-amber-600">
            {stats?.redacted_events ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {stats?.total_pii_masked ?? 0} secrets / PII hidden
          </div>
        </div>

        <button
          type="button"
          onClick={() => onOpenSessions?.()}
          className="rounded-2xl border border-rose-200 bg-white p-4 text-left shadow-sm transition hover:border-rose-300 hover:shadow-md"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Banned Attackers</span>
            <Ban className="h-4 w-4 text-rose-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-rose-600">
            {stats?.active_banned_sessions ?? 0}
          </div>
          <div className="mt-1 text-xs font-semibold text-indigo-600">
            View &amp; Unban &rarr;
          </div>
        </button>

        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Avg Speed</span>
            <Clock className="h-4 w-4 text-sky-600" />
          </div>
          <div className="mt-2 font-mono text-2xl font-bold text-slate-900">
            {stats?.avg_latency_ms?.toFixed(1) ?? '0.0'} ms
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Avg risk score: {((stats?.avg_risk_score ?? 0) * 100).toFixed(0)}%
          </div>
        </div>
      </div>

      {/* Empty-State Callout */}
      {(stats?.total_requests ?? 0) === 0 && !error && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-dashed border-indigo-300 bg-indigo-50/50 p-6">
          <div>
            <h3 className="text-sm font-bold text-slate-900">No traffic recorded yet!</h3>
            <p className="mt-1 text-xs text-slate-600">
              Populate this dashboard in one click by running our 13 built-in security tests, or chat interactively in the Live Demo.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleRunAttackSuite}
              disabled={runningSuite}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-bold text-white shadow-sm hover:bg-indigo-500"
            >
              <Play className="h-3.5 w-3.5" /> Run 13-Attack Test Now
            </button>
            <button
              type="button"
              onClick={() => onOpenDemo?.()}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
            >
              Open Live Demo
            </button>
          </div>
        </div>
      )}

      {/* Charts + Instant Alert Feed */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-4">
          <h3 className="mb-3 text-sm font-bold text-slate-900">Traffic Over Time</h3>
          {timelineData.length === 0 ? (
            <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-400">
              Waiting for traffic...
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timelineData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Bar dataKey="allowed" stackId="a" fill="#10b981" name="Safe" />
                  <Bar dataKey="redacted" stackId="a" fill="#f59e0b" name="Masked" />
                  <Bar dataKey="blocked" stackId="a" fill="#e11d48" name="Blocked" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-4">
          <h3 className="mb-3 text-sm font-bold text-slate-900">
            Types of Threats Caught
          </h3>
          {threatData.length === 0 ? (
            <div className="flex h-48 items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-400">
              No threats caught yet.
            </div>
          ) : (
            <div className="h-48 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatData} layout="vertical" margin={{ left: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="label"
                    stroke="#475569"
                    fontSize={10}
                    width={118}
                  />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" name="Count" radius={[0, 6, 6, 0]}>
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

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Bell className="h-4 w-4 text-rose-600" />
              Instant Threat Alerts
            </h3>
            <span className="text-[11px] font-medium text-slate-500">
              {liveAlerts.length} recent
            </span>
          </div>
          <div className="max-h-48 space-y-2 overflow-y-auto pr-1">
            {liveAlerts.length === 0 ? (
              <div className="flex h-40 items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 px-4 text-center text-xs text-slate-400">
                High-risk attacks and auto-bans appear here instantly via WebSocket.
              </div>
            ) : (
              liveAlerts.slice(0, 10).map((a) => (
                <div
                  key={a.alert_id}
                  className={`rounded-xl border p-2.5 text-xs ${
                    a.severity === 'critical'
                      ? 'border-rose-200 bg-rose-50/70'
                      : a.severity === 'high'
                      ? 'border-orange-200 bg-orange-50/70'
                      : 'border-indigo-200 bg-indigo-50/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-semibold text-slate-900">
                      {a.title}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-slate-500">
                      {new Date(a.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-600">
                    {a.message}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Audit Log Table */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 id="audit-log-heading" className="text-base font-bold text-slate-900">
              Recent Security Events
            </h3>
            <p className="text-xs text-slate-500">
              Showing {logs.length} of {totalLogs} logged events
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <a
              href={firewallApi.exportLogsUrl('csv')}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Download className="h-3.5 w-3.5" /> CSV
            </a>
            <a
              href={firewallApi.exportLogsUrl('json')}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Download className="h-3.5 w-3.5" /> JSON
            </a>

            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search messages or sessions..."
                aria-label="Search audit logs"
                className="w-52 rounded-xl border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:outline-none"
              />
            </div>

            <div className="flex rounded-xl border border-slate-200 bg-slate-100 p-0.5 text-xs">
              {[
                { key: 'ALL', label: 'All' },
                { key: 'BLOCK', label: 'Blocked' },
                { key: 'BANNED', label: 'Banned' },
                { key: 'REDACT', label: 'Masked' },
                { key: 'ALLOW', label: 'Safe' },
              ].map((f) => (
                <button
                  key={f.key}
                  type="button"
                  onClick={() => setActionFilter(f.key)}
                  className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                    actionFilter === f.key
                      ? 'bg-white text-indigo-700 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="audit-log-heading"
          className="table-wrapper border border-slate-200"
        >
          <table className="sg-table text-left text-xs">
            <caption className="sr-only">
              Real-time SentinelGate security audit log entries
            </caption>
            <thead>
              <tr className="border-b border-slate-200 text-[11px] tracking-wider text-slate-500 uppercase">
                <th scope="col" className="px-4 py-3">Time</th>
                <th scope="col" className="px-4 py-3">Result</th>
                <th scope="col" className="px-4 py-3">User Session</th>
                <th scope="col" className="px-4 py-3">Message &amp; Reason</th>
                <th scope="col" className="px-4 py-3">Risk</th>
                <th scope="col" className="px-4 py-3 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 bg-white">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                    {loading
                      ? 'Loading security events...'
                      : 'No events match this filter yet.'}
                  </td>
                </tr>
              ) : (
                logs.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelectedLog(row)}
                    className="cursor-pointer transition hover:bg-indigo-50/40"
                  >
                    <th
                      scope="row"
                      className="whitespace-nowrap px-4 py-3 font-mono font-normal text-slate-500"
                    >
                      {new Date(row.timestamp).toLocaleTimeString()}
                    </th>
                    <td className="whitespace-nowrap px-4 py-3">
                      <ActionPill action={row.action} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-indigo-700">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedSessionId(row.session_id || 'anonymous');
                        }}
                        title="Open Session Forensic Timeline"
                        className="hover:underline"
                      >
                        {row.session_id || 'anonymous'}
                      </button>
                    </td>
                    <td className="max-w-md px-4 py-3">
                      <div className="truncate font-medium text-slate-900">
                        {row.prompt || '(tool-call event)'}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-500">
                        {row.reason}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <RiskMeter score={row.risk_score} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedLog(row);
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-700"
                      >
                        <Eye className="h-3 w-3" /> Inspect
                      </button>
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
