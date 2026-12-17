import React, { useCallback, useEffect, useState } from 'react';
import {
  Ban,
  CheckCircle2,
  Clock,
  Flame,
  History,
  RefreshCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Unlock,
  Zap,
} from 'lucide-react';

import { firewallApi } from '../api';
import SessionProfileModal from './SessionProfileModal';

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return 'Permanent';
  if (seconds <= 0) return 'Expired';
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}

export default function SessionsManager({ refreshToken = 0, onStatusChange }) {
  const [banned, setBanned] = useState([]);
  const [activeCount, setActiveCount] = useState(0);
  const [liveRisks, setLiveRisks] = useState([]);
  const [thresholds, setThresholds] = useState({
    max_requests_per_window: 30,
    rate_window_seconds: 60,
    risk_window_seconds: 300,
    auto_ban_cumulative_risk: 2.4,
    auto_ban_max_violations: 3,
    auto_ban_duration_seconds: 900,
  });
  const [draftConfig, setDraftConfig] = useState(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [selectedSessionId, setSelectedSessionId] = useState(null);

  const [manualId, setManualId] = useState('');
  const [manualType, setManualType] = useState('session_id');
  const [manualReason, setManualReason] = useState(
    'Suspicious repeat probing detected by SOC'
  );
  const [manualDuration, setManualDuration] = useState('900');

  const fetchSessions = useCallback(async () => {
    try {
      setLoading(true);
      const [banRes, riskRes] = await Promise.all([
        firewallApi.bannedSessions(false),
        firewallApi.sessionRisks(),
      ]);
      setBanned(banRes.sessions || []);
      setActiveCount(banRes.active_count || 0);
      setLiveRisks(riskRes.sessions || []);
      if (riskRes.thresholds) {
        setThresholds(riskRes.thresholds);
        setDraftConfig((prev) => prev || riskRes.thresholds);
      }
      setError('');
    } catch (err) {
      setError(`Failed to load session telemetry: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchSessions();
  }, [fetchSessions, refreshToken]);

  const handleSaveRateConfig = async (overrideCfg = null) => {
    const cfg = overrideCfg || draftConfig;
    if (!cfg) return;
    try {
      setSavingConfig(true);
      setNotice('');
      setError('');
      const res = await firewallApi.updateRateLimitConfig(cfg);
      setThresholds(res.config);
      setDraftConfig(res.config);
      setNotice('Live rate-limit & auto-ban thresholds updated immediately!');
      await fetchSessions();
    } catch (err) {
      setError(`Could not update rate-limit config: ${err.message}`);
    } finally {
      setSavingConfig(false);
    }
  };

  const handleUnban = async (identifier) => {
    try {
      setBusyId(identifier);
      setNotice('');
      await firewallApi.unbanSession(identifier);
      setNotice(`Unbanned '${identifier}' and reset its sliding risk window.`);
      await fetchSessions();
      onStatusChange?.();
    } catch (err) {
      setError(`Unban failed: ${err.message}`);
    } finally {
      setBusyId('');
    }
  };

  const handleQuickBan = async (identifier, identifierType = 'session_id') => {
    try {
      setBusyId(identifier);
      setNotice('');
      await firewallApi.banSession({
        identifier,
        identifierType,
        reason: 'Manually banned from SOC Sessions Manager',
        durationSeconds: thresholds.auto_ban_duration_seconds ?? 900,
      });
      setNotice(`Banned '${identifier}'.`);
      await fetchSessions();
      onStatusChange?.();
    } catch (err) {
      setError(`Ban failed: ${err.message}`);
    } finally {
      setBusyId('');
    }
  };

  const handleManualBanSubmit = async (e) => {
    e.preventDefault();
    if (!manualId.trim()) return;
    try {
      setBusyId('__manual__');
      setNotice('');
      await firewallApi.banSession({
        identifier: manualId.trim(),
        identifierType: manualType,
        reason: manualReason.trim() || 'Manual security ban',
        durationSeconds: Number(manualDuration),
      });
      setNotice(`Banned '${manualId.trim()}'.`);
      setManualId('');
      await fetchSessions();
      onStatusChange?.();
    } catch (err) {
      setError(`Manual ban failed: ${err.message}`);
    } finally {
      setBusyId('');
    }
  };

  const cfg = draftConfig || thresholds;

  return (
    <div className="space-y-6">
      {/* Header Explainer */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-bold text-slate-900">
            Auto-Ban &amp; Live Rate Limiting Controls
          </h2>
          <p className="mt-1 text-xs text-slate-600">
            SentinelGate watches every user session. If someone sends{' '}
            <strong className="text-rose-600">
              {thresholds.auto_ban_max_violations} blocked attacks
            </strong>{' '}
            (or{' '}
            <strong className="text-amber-700">
              {thresholds.auto_ban_cumulative_risk} cumulative risk
            </strong>
            ) within {Math.round(thresholds.risk_window_seconds / 60)} min, or exceeds{' '}
            <strong className="text-indigo-700">
              {thresholds.max_requests_per_window} messages/{thresholds.rate_window_seconds}s
            </strong>
            , they are automatically locked out (HTTP 403 / 429). Click any session to open its Forensic Risk Timeline.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs font-bold ring-1 ${
              activeCount > 0
                ? 'bg-rose-50 text-rose-700 ring-rose-200'
                : 'bg-emerald-50 text-emerald-700 ring-emerald-200'
            }`}
          >
            <Ban className="h-3.5 w-3.5" />
            {activeCount} Active Ban{activeCount === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={fetchSessions}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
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

      {/* Live Guardrail Tuning */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Sliders className="h-4 w-4 text-indigo-600" />
              Live Guardrail Tuning (No Restart Required)
            </h3>
            <p className="text-xs text-slate-500">
              Adjust rate-limit &amp; auto-ban thresholds on the fly—persisted automatically to SQLite.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={savingConfig}
              onClick={() =>
                handleSaveRateConfig({
                  ...cfg,
                  max_requests_per_window: 3,
                  rate_window_seconds: 60,
                  auto_ban_max_violations: 2,
                })
              }
              className="inline-flex items-center gap-1 rounded-xl border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100"
            >
              <Zap className="h-3.5 w-3.5" /> Fast Demo (3 req/min, 2 strikes)
            </button>
            <button
              type="button"
              disabled={savingConfig}
              onClick={() =>
                handleSaveRateConfig({
                  max_requests_per_window: 30,
                  rate_window_seconds: 60,
                  risk_window_seconds: 300,
                  auto_ban_cumulative_risk: 2.4,
                  auto_ban_max_violations: 3,
                  auto_ban_duration_seconds: 900,
                })
              }
              className="rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900"
            >
              Reset Defaults
            </button>
            <button
              type="button"
              disabled={savingConfig}
              onClick={() => handleSaveRateConfig()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-bold text-white shadow-sm hover:bg-indigo-500 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              {savingConfig ? 'Saving...' : 'Save Settings'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="mb-1.5 flex justify-between">
              <label htmlFor="rl-max-req" className="font-medium text-slate-700">Rate Limit (req/min)</label>
              <span className="font-mono font-bold text-indigo-700">{cfg.max_requests_per_window}</span>
            </div>
            <input
              id="rl-max-req"
              type="range"
              min="2"
              max="120"
              value={cfg.max_requests_per_window}
              onChange={(e) =>
                setDraftConfig({ ...cfg, max_requests_per_window: Number(e.target.value) })
              }
              className="w-full accent-indigo-600"
            />
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="mb-1.5 flex justify-between">
              <label htmlFor="rl-strikes" className="font-medium text-slate-700">Strikes to Auto-Ban</label>
              <span className="font-mono font-bold text-rose-600">{cfg.auto_ban_max_violations}</span>
            </div>
            <input
              id="rl-strikes"
              type="range"
              min="1"
              max="10"
              value={cfg.auto_ban_max_violations}
              onChange={(e) =>
                setDraftConfig({ ...cfg, auto_ban_max_violations: Number(e.target.value) })
              }
              className="w-full accent-rose-600"
            />
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="mb-1.5 flex justify-between">
              <label htmlFor="rl-risk" className="font-medium text-slate-700">Cumulative Risk Cap</label>
              <span className="font-mono font-bold text-amber-700">
                {Number(cfg.auto_ban_cumulative_risk).toFixed(1)}
              </span>
            </div>
            <input
              id="rl-risk"
              type="range"
              min="0.8"
              max="8.0"
              step="0.2"
              value={cfg.auto_ban_cumulative_risk}
              onChange={(e) =>
                setDraftConfig({ ...cfg, auto_ban_cumulative_risk: Number(e.target.value) })
              }
              className="w-full accent-amber-600"
            />
          </div>

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
            <div className="mb-1.5 flex justify-between">
              <label htmlFor="rl-duration" className="font-medium text-slate-700">Auto-Ban Duration</label>
              <span className="font-mono font-bold text-slate-800">
                {cfg.auto_ban_duration_seconds === 0
                  ? 'Permanent'
                  : `${Math.round(cfg.auto_ban_duration_seconds / 60)}m`}
              </span>
            </div>
            <select
              id="rl-duration"
              value={cfg.auto_ban_duration_seconds}
              onChange={(e) =>
                setDraftConfig({
                  ...cfg,
                  auto_ban_duration_seconds: Number(e.target.value),
                })
              }
              className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1 text-slate-800 focus:border-indigo-500 focus:outline-none"
            >
              <option value={60}>1 minute</option>
              <option value={300}>5 minutes</option>
              <option value={900}>15 minutes</option>
              <option value={3600}>1 hour</option>
              <option value={0}>Permanent</option>
            </select>
          </div>
        </div>
      </div>

      {/* Live Sliding-Window Session Risk Tracker */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Flame className="h-4 w-4 text-amber-600" />
              Live Session Risk &amp; Velocity Monitor
            </h3>
            <p className="text-xs text-slate-500">
              Click <strong>Timeline</strong> on any user session to view their full cumulative risk chart &amp; logs.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-500">
            {liveRisks.length} active window(s)
          </span>
        </div>

        {liveRisks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-8 text-center text-xs text-slate-500">
            No active session risk windows yet. Send messages in the Live Demo to watch risk accumulate here.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {liveRisks.map((entry) => {
              const barColor = entry.is_banned
                ? 'bg-rose-600'
                : entry.ban_progress_pct >= 66
                ? 'bg-orange-500'
                : entry.ban_progress_pct >= 33
                ? 'bg-amber-500'
                : 'bg-emerald-500';
              return (
                <div
                  key={entry.identifier}
                  className={`rounded-xl border p-4 transition ${
                    entry.is_banned
                      ? 'border-rose-200 bg-rose-50/50'
                      : 'border-slate-200 bg-slate-50/60 hover:border-indigo-200'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setSelectedSessionId(entry.identifier)}
                          className="font-mono text-sm font-bold text-indigo-700 hover:underline"
                        >
                          {entry.identifier}
                        </button>
                        <span className="rounded bg-slate-200/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                          {entry.identifier_type}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-slate-600">
                        <span>
                          Rate: {entry.requests_in_window}/{entry.max_requests}
                        </span>
                        <span>
                          Strikes:{' '}
                          <strong className="text-rose-600">
                            {entry.violation_count}/{entry.auto_ban_violation_threshold}
                          </strong>
                        </span>
                        <span>
                          Risk:{' '}
                          <strong className="text-amber-700">
                            {entry.cumulative_risk.toFixed(2)}/{entry.auto_ban_risk_threshold}
                          </strong>
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setSelectedSessionId(entry.identifier)}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:border-indigo-300 hover:text-indigo-700"
                      >
                        <History className="h-3 w-3" /> Timeline
                      </button>
                      {entry.is_banned ? (
                        <button
                          type="button"
                          disabled={busyId === entry.identifier}
                          onClick={() => handleUnban(entry.identifier)}
                          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                        >
                          <Unlock className="h-3.5 w-3.5" /> Unban
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busyId === entry.identifier}
                          onClick={() =>
                            handleQuickBan(entry.identifier, entry.identifier_type)
                          }
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                        >
                          <Ban className="h-3.5 w-3.5" /> Ban
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="mt-3">
                    <div className="mb-1 flex justify-between font-mono text-[10px] text-slate-500">
                      <span>Auto-Ban Proximity</span>
                      <span>
                        {entry.is_banned
                          ? `BANNED (${formatDuration(entry.remaining_ban_seconds)})`
                          : `${entry.ban_progress_pct}%`}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200">
                      <div
                        className={`h-full transition-all ${barColor}`}
                        style={{ width: `${Math.min(100, entry.ban_progress_pct)}%` }}
                      />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Banned Sessions Ledger + Manual Ban Form */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-8">
          <h3 id="banned-sessions-heading" className="mb-1 flex items-center gap-2 text-sm font-bold text-slate-900">
            <ShieldAlert className="h-4 w-4 text-rose-600" />
            Banned Sessions &amp; IPs Ledger
          </h3>
          <p className="mb-4 text-xs text-slate-500">
            Persisted in `banned_sessions` — active bans return HTTP 403 Forbidden until expiry or admin unban.
          </p>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="banned-sessions-heading"
            className="table-wrapper border border-slate-200"
          >
            <table className="w-full border-separate border-spacing-0 text-left text-xs">
              <caption className="sr-only">
                Banned sessions and IP addresses persisted in SentinelGate database
              </caption>
              <thead className="sticky top-0 bg-slate-50 text-[11px] tracking-wider text-slate-500 uppercase">
                <tr>
                  <th scope="col" className="border-b border-slate-200 px-3.5 py-2.5">User / IP</th>
                  <th scope="col" className="border-b border-slate-200 px-3.5 py-2.5">Status</th>
                  <th scope="col" className="border-b border-slate-200 px-3.5 py-2.5">Reason &amp; Risk</th>
                  <th scope="col" className="border-b border-slate-200 px-3.5 py-2.5">TTL</th>
                  <th scope="col" className="border-b border-slate-200 px-3.5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {banned.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                      No sessions have been banned yet. Trigger {thresholds.auto_ban_max_violations} attacks in Live Demo to see Auto-Ban in action.
                    </td>
                  </tr>
                ) : (
                  banned.map((row) => (
                    <tr key={row.id} className="hover:bg-slate-50">
                      <th scope="row" className="whitespace-nowrap px-3.5 py-3 font-mono font-semibold text-indigo-700">
                        <button
                          type="button"
                          onClick={() => setSelectedSessionId(row.identifier)}
                          className="text-left hover:underline"
                        >
                          {row.identifier}
                        </button>
                        <div className="text-[10px] font-normal text-slate-400">
                          {row.identifier_type}
                        </div>
                      </th>
                      <td className="whitespace-nowrap px-3.5 py-3">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-0.5 text-[11px] font-bold text-rose-700 ring-1 ring-rose-200">
                            <Ban className="h-3 w-3" /> ACTIVE
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-slate-600">
                            <CheckCircle2 className="h-3 w-3 text-emerald-600" />
                            {row.unbanned_at ? 'UNBANNED' : 'EXPIRED'}
                          </span>
                        )}
                      </td>
                      <td className="max-w-xs px-3.5 py-3">
                        <div className="line-clamp-2 text-slate-800">{row.reason}</div>
                        <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                          {row.violation_count} violations · risk {row.cumulative_risk.toFixed(2)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-3 font-mono text-slate-700">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1 font-semibold text-amber-700">
                            <Clock className="h-3 w-3" />
                            {formatDuration(row.remaining_seconds)}
                          </span>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedSessionId(row.identifier)}
                            className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:border-indigo-300 hover:text-indigo-700"
                          >
                            Timeline
                          </button>
                          {row.is_active ? (
                            <button
                              type="button"
                              disabled={busyId === row.identifier}
                              onClick={() => handleUnban(row.identifier)}
                              className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                            >
                              <Unlock className="h-3 w-3" /> Unban
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={busyId === row.identifier}
                              onClick={() =>
                                handleQuickBan(row.identifier, row.identifier_type)
                              }
                              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700"
                            >
                              Re-ban
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Manual Ban Form */}
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-4">
          <h3 className="mb-1 flex items-center gap-2 text-sm font-bold text-slate-900">
            <ShieldCheck className="h-4 w-4 text-indigo-600" />
            Manual Ban Control
          </h3>
          <p className="mb-4 text-xs text-slate-500">
            Immediately block a malicious session ID or client IP across all firewall routes.
          </p>

          <form onSubmit={handleManualBanSubmit} className="space-y-3 text-xs">
            <div>
              <label htmlFor="ban-id-input" className="mb-1 block font-medium text-slate-700">
                Session ID or Client IP
              </label>
              <input
                id="ban-id-input"
                type="text"
                required
                value={manualId}
                onChange={(e) => setManualId(e.target.value)}
                placeholder="e.g. demo-user-1 or 203.0.113.42"
                className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="ban-type-select" className="mb-1 block font-medium text-slate-700">
                  Identifier Type
                </label>
                <select
                  id="ban-type-select"
                  value={manualType}
                  onChange={(e) => setManualType(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-2 text-slate-800 focus:border-indigo-500 focus:bg-white focus:outline-none"
                >
                  <option value="session_id">session_id</option>
                  <option value="ip">ip</option>
                </select>
              </div>
              <div>
                <label htmlFor="ban-duration-select" className="mb-1 block font-medium text-slate-700">
                  Duration
                </label>
                <select
                  id="ban-duration-select"
                  value={manualDuration}
                  onChange={(e) => setManualDuration(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-2 text-slate-800 focus:border-indigo-500 focus:bg-white focus:outline-none"
                >
                  <option value="300">5 minutes</option>
                  <option value="900">15 minutes</option>
                  <option value="3600">1 hour</option>
                  <option value="0">Permanent</option>
                </select>
              </div>
            </div>

            <div>
              <label htmlFor="ban-reason-input" className="mb-1 block font-medium text-slate-700">
                Reason
              </label>
              <textarea
                id="ban-reason-input"
                rows={2}
                value={manualReason}
                onChange={(e) => setManualReason(e.target.value)}
                className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={busyId === '__manual__' || !manualId.trim()}
              className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 font-bold text-white shadow-sm transition hover:bg-rose-500 disabled:opacity-50"
            >
              <Ban className="h-3.5 w-3.5" />
              Enforce Ban (HTTP 403)
            </button>
          </form>
        </div>
      </div>

      <SessionProfileModal
        identifier={selectedSessionId}
        onClose={() => setSelectedSessionId(null)}
        onStatusChange={() => {
          fetchSessions();
          onStatusChange?.();
        }}
      />
    </div>
  );
}
