import React, { useCallback, useEffect, useState } from 'react';
import {
  Ban,
  Clock,
  History,
  RefreshCw,
  Save,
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
    'Manual security enforcement from control plane'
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
      setNotice('Updated rate-limiting and auto-ban thresholds live.');
      await fetchSessions();
    } catch (err) {
      setError(`Update failed: ${err.message}`);
    } finally {
      setSavingConfig(false);
    }
  };

  const handleUnban = async (identifier) => {
    try {
      setBusyId(identifier);
      setNotice('');
      await firewallApi.unbanSession(identifier);
      setNotice(`Unbanned '${identifier}' and reset sliding risk window.`);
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
        reason: 'Manually banned from Access & Bans control plane',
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
        reason: manualReason.trim() || 'Manual ban',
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
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-white">
            Access Control &amp; Auto-Ban Engine
          </h2>
          <p className="mt-0.5 text-sm text-slate-400">
            Sliding-window rate limiter ({thresholds.max_requests_per_window} req/{thresholds.rate_window_seconds}s) and cumulative risk auto-ban ({thresholds.auto_ban_max_violations} strikes or {thresholds.auto_ban_cumulative_risk} risk).
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-medium tabular-nums ${
              activeCount > 0
                ? 'border-rose-400/40 bg-rose-500/15 text-rose-200'
                : 'border-emerald-400/35 bg-emerald-500/15 text-emerald-200'
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                activeCount > 0 ? 'bg-rose-400 shadow-[0_0_8px_#fb7185]' : 'bg-emerald-400 shadow-[0_0_8px_#34d399]'
              }`}
            />
            {activeCount} Active Ban{activeCount === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={fetchSessions}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/10"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs font-medium text-rose-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-400/35 bg-emerald-500/10 px-4 py-3 text-xs font-medium text-emerald-200">
          {notice}
        </div>
      )}

      {/* Runtime Guardrail Thresholds */}
      <div className="glass-panel rounded-2xl p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Runtime Rate-Limit &amp; Auto-Ban Thresholds
            </h3>
            <p className="text-xs text-slate-400">
              Applied immediately via <code className="font-mono text-cyan-300">PUT /api/security/rate-limit-config</code> and persisted to SQLite.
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
              className="inline-flex items-center gap-1 rounded-xl border border-amber-400/35 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
            >
              <Zap className="h-3.5 w-3.5" />
              Strict Test (3 req/min, 2 strikes)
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
              className="rounded-xl border border-white/10 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-white/10"
            >
              Reset Defaults
            </button>
            <button
              type="button"
              disabled={savingConfig}
              onClick={() => handleSaveRateConfig()}
              className="btn-apple-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-1.5 text-xs font-semibold text-white transition disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              {savingConfig ? 'Saving...' : 'Save Thresholds'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div className="glass-tile rounded-xl p-3.5">
            <div className="mb-2 flex justify-between">
              <label htmlFor="rl-max-req" className="font-medium text-slate-300">
                Rate Limit (req/min)
              </label>
              <span className="font-mono font-semibold text-cyan-300 tabular-nums">
                {cfg.max_requests_per_window}
              </span>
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
              className="w-full accent-cyan-400"
            />
          </div>

          <div className="glass-tile rounded-xl p-3.5">
            <div className="mb-2 flex justify-between">
              <label htmlFor="rl-strikes" className="font-medium text-slate-300">
                Max Violations
              </label>
              <span className="font-mono font-semibold text-rose-300 tabular-nums">
                {cfg.auto_ban_max_violations}
              </span>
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
              className="w-full accent-rose-400"
            />
          </div>

          <div className="glass-tile rounded-xl p-3.5">
            <div className="mb-2 flex justify-between">
              <label htmlFor="rl-risk" className="font-medium text-slate-300">
                Cumulative Risk Cap
              </label>
              <span className="font-mono font-semibold text-amber-300 tabular-nums">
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
              className="w-full accent-amber-400"
            />
          </div>

          <div className="glass-tile rounded-xl p-3.5">
            <div className="mb-2 flex justify-between">
              <label htmlFor="rl-duration" className="font-medium text-slate-300">
                Ban TTL
              </label>
              <span className="font-mono font-semibold text-violet-300 tabular-nums">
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
              className="glass-input w-full rounded-lg px-2 py-1 text-slate-100 focus:outline-none"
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

      {/* Active Session Risk Windows */}
      <div className="glass-panel rounded-2xl p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Active Session Risk Windows
            </h3>
            <p className="text-xs text-slate-400">
              Click any session identifier to open its forensic risk escalation timeline.
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {liveRisks.length} active
          </span>
        </div>

        {liveRisks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/10 bg-black/20 p-8 text-center text-xs text-slate-500">
            No active session windows yet. Send requests in the Playground to monitor real-time velocity and risk.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {liveRisks.map((entry) => {
              const barColor = entry.is_banned
                ? 'bg-gradient-to-r from-rose-500 to-pink-500'
                : entry.ban_progress_pct >= 66
                ? 'bg-gradient-to-r from-amber-400 to-orange-500'
                : 'bg-gradient-to-r from-cyan-400 to-violet-500';
              return (
                <div
                  key={entry.identifier}
                  className={`rounded-xl border p-4 transition ${
                    entry.is_banned
                      ? 'border-rose-500/40 bg-rose-500/10'
                      : 'glass-tile'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setSelectedSessionId(entry.identifier)}
                          className="font-mono text-xs font-semibold text-cyan-300 hover:underline"
                        >
                          {entry.identifier}
                        </button>
                        <span className="rounded-md border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          {entry.identifier_type}
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-3 font-mono text-[11px] text-slate-400 tabular-nums">
                        <span>
                          req {entry.requests_in_window}/{entry.max_requests}
                        </span>
                        <span>
                          strikes{' '}
                          <strong className="text-rose-300">
                            {entry.violation_count}/{entry.auto_ban_violation_threshold}
                          </strong>
                        </span>
                        <span>
                          risk{' '}
                          <strong className="text-amber-300">
                            {entry.cumulative_risk.toFixed(2)}/{entry.auto_ban_risk_threshold}
                          </strong>
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setSelectedSessionId(entry.identifier)}
                        className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-white/10"
                      >
                        <History className="h-3 w-3 text-cyan-300" /> Timeline
                      </button>
                      {entry.is_banned ? (
                        <button
                          type="button"
                          disabled={busyId === entry.identifier}
                          onClick={() => handleUnban(entry.identifier)}
                          className="btn-emerald-glow inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
                        >
                          <Unlock className="h-3 w-3" /> Unban
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busyId === entry.identifier}
                          onClick={() =>
                            handleQuickBan(entry.identifier, entry.identifier_type)
                          }
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-400/35 bg-rose-500/15 px-2.5 py-1 text-[11px] font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                        >
                          <Ban className="h-3 w-3" /> Ban
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="mt-3">
                    <div className="mb-1 flex justify-between font-mono text-[10px] text-slate-400 tabular-nums">
                      <span>Auto-ban threshold</span>
                      <span className={entry.is_banned ? 'font-semibold text-rose-300' : ''}>
                        {entry.is_banned
                          ? `BANNED (${formatDuration(entry.remaining_ban_seconds)})`
                          : `${entry.ban_progress_pct}%`}
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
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

      {/* Banned Sessions Ledger + Manual Ban */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="glass-panel rounded-2xl lg:col-span-8">
          <div className="border-b border-white/10 px-5 py-4">
            <h3 id="banned-sessions-heading" className="text-sm font-semibold text-white">
              Banned Sessions Ledger
            </h3>
            <p className="text-xs text-slate-400">
              Persisted in <code className="font-mono text-cyan-300">banned_sessions</code> · Active records return HTTP 403 Forbidden.
            </p>
          </div>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="banned-sessions-heading"
            className="table-wrapper"
          >
            <table className="w-full border-separate border-spacing-0 text-left text-xs">
              <caption className="sr-only">
                Persisted banned sessions and IP addresses
              </caption>
              <thead className="sticky top-0 bg-[#0d111e]/95 text-[11px] font-medium tracking-wider text-slate-400 uppercase backdrop-blur-md">
                <tr>
                  <th scope="col" className="border-b border-white/10 px-4 py-2.5">Identifier</th>
                  <th scope="col" className="border-b border-white/10 px-3 py-2.5">Status</th>
                  <th scope="col" className="border-b border-white/10 px-3 py-2.5">Reason</th>
                  <th scope="col" className="border-b border-white/10 px-3 py-2.5">TTL</th>
                  <th scope="col" className="border-b border-white/10 px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {banned.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-10 text-center text-slate-500">
                      No banned sessions recorded.
                    </td>
                  </tr>
                ) : (
                  banned.map((row) => (
                    <tr key={row.id} className="hover:bg-white/[0.04]">
                      <th scope="row" className="whitespace-nowrap px-4 py-3 font-mono font-medium text-cyan-300">
                        <button
                          type="button"
                          onClick={() => setSelectedSessionId(row.identifier)}
                          className="hover:underline"
                        >
                          {row.identifier}
                        </button>
                        <div className="text-[10px] font-normal text-slate-500">
                          {row.identifier_type}
                        </div>
                      </th>
                      <td className="whitespace-nowrap px-3 py-3">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-400/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-medium text-rose-200">
                            <span className="h-1.5 w-1.5 rounded-full bg-rose-400 shadow-[0_0_6px_#fb7185]" />
                            Active
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-white/10 bg-white/5 px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                            <span className="h-1.5 w-1.5 rounded-full bg-slate-500" />
                            {row.unbanned_at ? 'Unbanned' : 'Expired'}
                          </span>
                        )}
                      </td>
                      <td className="max-w-xs px-3 py-3">
                        <div className="line-clamp-2 text-slate-200">{row.reason}</div>
                        <div className="mt-0.5 font-mono text-[10px] text-slate-500 tabular-nums">
                          {row.violation_count} violations · risk {row.cumulative_risk.toFixed(2)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-amber-300 tabular-nums">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            {formatDuration(row.remaining_seconds)}
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedSessionId(row.identifier)}
                            className="rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-white/10"
                          >
                            Timeline
                          </button>
                          {row.is_active ? (
                            <button
                              type="button"
                              disabled={busyId === row.identifier}
                              onClick={() => handleUnban(row.identifier)}
                              className="btn-emerald-glow inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold text-white disabled:opacity-50"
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
                              className="rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-[11px] font-medium text-slate-300 hover:border-rose-400/35 hover:bg-rose-500/15 hover:text-rose-200"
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

        {/* Manual Ban Panel */}
        <div className="glass-panel rounded-2xl p-5 lg:col-span-4">
          <h3 className="text-sm font-semibold text-white">Manual Ban Entry</h3>
          <p className="mt-0.5 mb-4 text-xs text-slate-400">
            Explicitly block a session ID or client IP across all proxy endpoints.
          </p>

          <form onSubmit={handleManualBanSubmit} className="space-y-3 text-xs">
            <div>
              <label htmlFor="ban-id-input" className="mb-1 block font-medium text-slate-300">
                Identifier
              </label>
              <input
                id="ban-id-input"
                type="text"
                required
                value={manualId}
                onChange={(e) => setManualId(e.target.value)}
                placeholder="dev-session-01 or 203.0.113.42"
                className="glass-input w-full rounded-xl px-3 py-2 font-mono text-white placeholder:text-slate-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="ban-type-select" className="mb-1 block font-medium text-slate-300">
                  Type
                </label>
                <select
                  id="ban-type-select"
                  value={manualType}
                  onChange={(e) => setManualType(e.target.value)}
                  className="glass-input w-full rounded-xl px-2.5 py-2 text-slate-100 focus:outline-none"
                >
                  <option value="session_id">session_id</option>
                  <option value="ip">ip</option>
                </select>
              </div>
              <div>
                <label htmlFor="ban-duration-select" className="mb-1 block font-medium text-slate-300">
                  TTL
                </label>
                <select
                  id="ban-duration-select"
                  value={manualDuration}
                  onChange={(e) => setManualDuration(e.target.value)}
                  className="glass-input w-full rounded-xl px-2.5 py-2 text-slate-100 focus:outline-none"
                >
                  <option value="300">5 minutes</option>
                  <option value="900">15 minutes</option>
                  <option value="3600">1 hour</option>
                  <option value="0">Permanent</option>
                </select>
              </div>
            </div>

            <div>
              <label htmlFor="ban-reason-input" className="mb-1 block font-medium text-slate-300">
                Reason
              </label>
              <textarea
                id="ban-reason-input"
                rows={2}
                value={manualReason}
                onChange={(e) => setManualReason(e.target.value)}
                className="glass-input w-full rounded-xl px-3 py-2 text-white focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={busyId === '__manual__' || !manualId.trim()}
              className="btn-rose-glow flex w-full items-center justify-center gap-1.5 rounded-xl px-4 py-2 font-semibold text-white transition disabled:opacity-50"
            >
              <Ban className="h-3.5 w-3.5" />
              Enforce Ban (403)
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
