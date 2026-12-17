import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Ban,
  CheckCircle2,
  Clock,
  Flame,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from 'lucide-react';

import { firewallApi } from '../api';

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
  const [thresholds, setThresholds] = useState(null);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Manual ban form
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
      setThresholds(riskRes.thresholds || null);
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
        durationSeconds: 900,
      });
      setNotice(`Banned '${identifier}' for 15 minutes.`);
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

  return (
    <div className="space-y-6">
      {/* Plain-English Explainer Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div>
          <h2 className="text-base font-bold text-white">
            Auto-Ban &amp; Rate Limiting Controls
          </h2>
          <p className="mt-1 text-xs text-slate-300">
            SentinelGate watches every user session. If someone sends{' '}
            <strong className="text-rose-300">
              {thresholds?.auto_ban_max_violations ?? 3} blocked attacks
            </strong>{' '}
            within 5 minutes (or exceeds{' '}
            <strong className="text-cyan-300">
              {thresholds?.max_requests_per_window ?? 30} messages/min
            </strong>
            ), they are automatically locked out (HTTP 403 / 429) until the timer expires or you click <strong>Unban</strong> below.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs font-bold ring-1 ${
              activeCount > 0
                ? 'bg-rose-500/15 text-rose-300 ring-rose-500/40'
                : 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/35'
            }`}
          >
            <Ban className="h-3.5 w-3.5" />
            {activeCount} Active Ban{activeCount === 1 ? '' : 's'}
          </span>
          <button
            type="button"
            onClick={fetchSessions}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-300"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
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

      {/* Live Sliding-Window Session Risk Tracker */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Flame className="h-4 w-4 text-amber-400" />
              Live Session Risk &amp; Velocity Monitor
            </h3>
            <p className="text-xs text-slate-400">
              Real-time sliding-window tracking of active session IDs &amp; IPs before auto-ban triggers
            </p>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {liveRisks.length} active window(s)
          </span>
        </div>

        {liveRisks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
            No active session risk windows yet. Send prompts in the Vulnerable Agent Demo to watch live session risk accumulate.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {liveRisks.map((entry) => {
              const barColor = entry.is_banned
                ? 'bg-rose-500'
                : entry.ban_progress_pct >= 66
                ? 'bg-orange-500'
                : entry.ban_progress_pct >= 33
                ? 'bg-amber-400'
                : 'bg-emerald-500';
              return (
                <div
                  key={entry.identifier}
                  className={`rounded-xl border p-4 ${
                    entry.is_banned
                      ? 'border-rose-500/40 bg-rose-500/10'
                      : 'border-slate-800 bg-slate-950/75'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm font-bold text-slate-100">
                          {entry.identifier}
                        </span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                          {entry.identifier_type}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-slate-400">
                        <span>
                          Rate: {entry.requests_in_window}/{entry.max_requests}
                        </span>
                        <span>
                          Violations:{' '}
                          <strong className="text-rose-300">
                            {entry.violation_count}/{entry.auto_ban_violation_threshold}
                          </strong>
                        </span>
                        <span>
                          Risk:{' '}
                          <strong className="text-amber-300">
                            {entry.cumulative_risk.toFixed(2)}/{entry.auto_ban_risk_threshold}
                          </strong>
                        </span>
                      </div>
                    </div>

                    {entry.is_banned ? (
                      <button
                        type="button"
                        disabled={busyId === entry.identifier}
                        onClick={() => handleUnban(entry.identifier)}
                        className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-2.5 py-1 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                      >
                        <Unlock className="h-3.5 w-3.5" />
                        Unban
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={busyId === entry.identifier}
                        onClick={() =>
                          handleQuickBan(entry.identifier, entry.identifier_type)
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/25 disabled:opacity-50"
                      >
                        <Ban className="h-3.5 w-3.5" />
                        Ban
                      </button>
                    )}
                  </div>

                  {/* Auto-ban progress bar */}
                  <div className="mt-3">
                    <div className="mb-1 flex justify-between font-mono text-[10px] text-slate-400">
                      <span>Auto-Ban Threshold Proximity</span>
                      <span>
                        {entry.is_banned
                          ? `BANNED (${formatDuration(entry.remaining_ban_seconds)})`
                          : `${entry.ban_progress_pct}%`}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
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

      {/* Banned Sessions Table + Manual Ban Panel */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-8">
          <h3 id="banned-sessions-heading" className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            Banned Sessions &amp; IPs Ledger (Database)
          </h3>
          <p className="mb-4 text-xs text-slate-400">
            Persisted in `banned_sessions` — active bans return HTTP 403 Forbidden until expiry or admin unban
          </p>

          <div
            tabIndex={0}
            role="region"
            aria-labelledby="banned-sessions-heading"
            className="table-wrapper border border-slate-800"
          >
            <table className="w-full border-separate border-spacing-0 text-left text-xs">
              <caption className="sr-only">
                Banned sessions and IP addresses persisted in SentinelGate database
              </caption>
              <thead className="sticky top-0 bg-slate-900 text-[11px] tracking-wider text-slate-400 uppercase">
                <tr>
                  <th scope="col" className="border-b border-slate-800 px-3.5 py-2.5">Identifier</th>
                  <th scope="col" className="border-b border-slate-800 px-3.5 py-2.5">Status</th>
                  <th scope="col" className="border-b border-slate-800 px-3.5 py-2.5">Reason &amp; Risk</th>
                  <th scope="col" className="border-b border-slate-800 px-3.5 py-2.5">TTL</th>
                  <th scope="col" className="border-b border-slate-800 px-3.5 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {banned.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                      No sessions have been banned yet. Trigger 3 blocked attacks in the same session to see Auto-Ban in action.
                    </td>
                  </tr>
                ) : (
                  banned.map((row) => (
                    <tr key={row.id} className="hover:bg-slate-800/40">
                      <th scope="row" className="whitespace-nowrap px-3.5 py-3 font-mono font-semibold text-slate-100">
                        <div>{row.identifier}</div>
                        <div className="text-[10px] font-normal text-slate-500">
                          {row.identifier_type}
                        </div>
                      </th>
                      <td className="whitespace-nowrap px-3.5 py-3">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 px-2.5 py-0.5 text-[11px] font-bold text-rose-300 ring-1 ring-rose-500/40">
                            <Ban className="h-3 w-3" /> ACTIVE
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                            <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                            {row.unbanned_at ? 'UNBANNED' : 'EXPIRED'}
                          </span>
                        )}
                      </td>
                      <td className="max-w-xs px-3.5 py-3">
                        <div className="line-clamp-2 text-slate-200">{row.reason}</div>
                        <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                          {row.violation_count} violations · risk {row.cumulative_risk.toFixed(2)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-3 font-mono text-slate-300">
                        {row.is_active ? (
                          <span className="inline-flex items-center gap-1 text-amber-300">
                            <Clock className="h-3 w-3" />
                            {formatDuration(row.remaining_seconds)}
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-3 text-right">
                        {row.is_active ? (
                          <button
                            type="button"
                            disabled={busyId === row.identifier}
                            onClick={() => handleUnban(row.identifier)}
                            className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                          >
                            <Unlock className="h-3.5 w-3.5" />
                            Unban
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busyId === row.identifier}
                            onClick={() =>
                              handleQuickBan(row.identifier, row.identifier_type)
                            }
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-300"
                          >
                            Re-ban
                          </button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Manual Ban Form */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/75 p-5 lg:col-span-4">
          <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
            Manual Ban Control
          </h3>
          <p className="mb-4 text-xs text-slate-400">
            Immediately block a malicious session ID or client IP across all firewall endpoints.
          </p>

          <form onSubmit={handleManualBanSubmit} className="space-y-3 text-xs">
            <div>
              <label htmlFor="ban-id-input" className="mb-1 block font-medium text-slate-300">
                Session ID or Client IP
              </label>
              <input
                id="ban-id-input"
                type="text"
                required
                value={manualId}
                onChange={(e) => setManualId(e.target.value)}
                placeholder="e.g. demo-session-1 or 203.0.113.42"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="ban-type-select" className="mb-1 block font-medium text-slate-300">
                  Identifier Type
                </label>
                <select
                  id="ban-type-select"
                  value={manualType}
                  onChange={(e) => setManualType(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="session_id">session_id</option>
                  <option value="ip">ip</option>
                </select>
              </div>
              <div>
                <label htmlFor="ban-duration-select" className="mb-1 block font-medium text-slate-300">
                  Duration
                </label>
                <select
                  id="ban-duration-select"
                  value={manualDuration}
                  onChange={(e) => setManualDuration(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-slate-100 focus:border-cyan-500 focus:outline-none"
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
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={busyId === '__manual__' || !manualId.trim()}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 font-semibold text-white transition hover:bg-rose-500 disabled:opacity-50"
            >
              <Ban className="h-3.5 w-3.5" />
              Enforce Ban (HTTP 403)
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
