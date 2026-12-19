import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Ban,
  Download,
  Unlock,
  X,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import { firewallApi } from '../api';

export default function SessionProfileModal({
  identifier,
  onClose,
  onStatusChange,
}) {
  const dialogRef = useRef(null);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const loadTimeline = useCallback(async () => {
    if (!identifier) return;
    try {
      setLoading(true);
      const res = await firewallApi.sessionTimeline(identifier);
      setData(res);
      setError('');
    } catch (err) {
      setError(`Could not load session timeline: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [identifier]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (identifier) {
      if (!dialog.open) dialog.showModal();
      loadTimeline();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [identifier, loadTimeline]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if ('closedBy' in HTMLDialogElement.prototype) return;

    const onBackdropClick = (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dialog.close();
    };
    dialog.addEventListener('click', onBackdropClick);
    return () => dialog.removeEventListener('click', onBackdropClick);
  }, []);

  const handleToggleBan = async () => {
    if (!identifier) return;
    try {
      setBusy(true);
      if (data?.active_ban?.is_active) {
        await firewallApi.unbanSession(identifier, 'session-profile-admin');
      } else {
        await firewallApi.banSession({
          identifier,
          reason: 'Manually banned from Session Forensics modal',
          durationSeconds: 900,
        });
      }
      await loadTimeline();
      onStatusChange?.();
    } catch (err) {
      setError(`Action failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadReport = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelgate-session-${identifier}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const isBanned = Boolean(data?.active_ban?.is_active);
  const banThreshold = data?.thresholds?.auto_ban_cumulative_risk ?? 2.4;

  return (
    <dialog
      ref={dialogRef}
      closedby="any"
      aria-labelledby="session-profile-title"
      className="sg-dialog"
      onClose={() => onClose?.()}
    >
      {identifier && (
        <div className="flex max-h-[88dvh] flex-col">
          {/* Header */}
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 bg-white/[0.03] px-6 py-4">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 id="session-profile-title" className="text-base font-semibold text-white">
                  Session Forensics · <span className="font-mono text-cyan-300">{identifier}</span>
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                    isBanned
                      ? 'border-rose-400/40 bg-rose-500/20 text-rose-200'
                      : 'border-emerald-400/35 bg-emerald-500/15 text-emerald-200'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      isBanned ? 'bg-rose-400' : 'bg-emerald-400'
                    }`}
                  />
                  {isBanned ? 'Banned (403)' : 'Active'}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                Chronological request audit and cumulative risk trajectory
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleDownloadReport}
                disabled={!data}
                className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/10 disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5 text-cyan-300" /> JSON Report
              </button>
              <button
                type="button"
                onClick={handleToggleBan}
                disabled={busy}
                className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold text-white transition disabled:opacity-50 ${
                  isBanned ? 'btn-emerald-glow' : 'btn-rose-glow'
                }`}
              >
                {isBanned ? (
                  <>
                    <Unlock className="h-3.5 w-3.5" /> Unban
                  </>
                ) : (
                  <>
                    <Ban className="h-3.5 w-3.5" /> Ban Session
                  </>
                )}
              </button>
              <button
                type="button"
                aria-label="Close session forensics"
                onClick={() => dialogRef.current?.close()}
                className="rounded-lg border border-white/10 bg-white/5 p-1.5 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Body */}
          <div className="space-y-5 overflow-y-auto px-6 py-5">
            {error && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs font-medium text-rose-200">
                {error}
              </div>
            )}

            {loading && !data ? (
              <div className="py-12 text-center text-xs text-slate-400">
                Loading forensic timeline...
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="glass-tile rounded-xl p-3">
                    <div className="text-[11px] font-medium text-slate-400">Requests</div>
                    <div className="mt-1 font-mono text-xl font-semibold text-white tabular-nums">
                      {data?.total_events ?? 0}
                    </div>
                  </div>
                  <div className="glass-tile rounded-xl p-3">
                    <div className="text-[11px] font-medium text-slate-400">Violations</div>
                    <div className="mt-1 font-mono text-xl font-semibold text-rose-300 tabular-nums">
                      {data?.blocked_count ?? 0}
                    </div>
                  </div>
                  <div className="glass-tile rounded-xl p-3">
                    <div className="text-[11px] font-medium text-slate-400">Redacted</div>
                    <div className="mt-1 font-mono text-xl font-semibold text-amber-300 tabular-nums">
                      {data?.redacted_count ?? 0}
                    </div>
                  </div>
                  <div className="glass-tile rounded-xl p-3">
                    <div className="text-[11px] font-medium text-slate-400">Cumulative Risk</div>
                    <div className="mt-1 font-mono text-xl font-semibold text-cyan-300 tabular-nums">
                      {(data?.total_cumulative_risk ?? 0).toFixed(2)}
                    </div>
                  </div>
                </div>

                {/* Risk Escalation Curve */}
                <div className="glass-tile rounded-xl p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <h3 className="font-mono text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                      Cumulative Risk Escalation · Auto-Ban Line ({banThreshold})
                    </h3>
                  </div>

                  {data?.risk_curve?.length ? (
                    <div className="h-52 w-full rounded-lg border border-white/10 bg-black/35 p-2">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={data.risk_curve}>
                          <defs>
                            <linearGradient id="riskFillGlass" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#a855f7" stopOpacity={0.48} />
                              <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                          <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} tickLine={false} axisLine={false} />
                          <YAxis stroke="#94a3b8" fontSize={11} tickLine={false} axisLine={false} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: 'rgba(12, 16, 29, 0.95)',
                              border: '1px solid rgba(255,255,255,0.14)',
                              borderRadius: '0.75rem',
                              fontSize: '12px',
                              color: '#f1f5f9',
                            }}
                          />
                          <ReferenceLine
                            y={banThreshold}
                            stroke="#f43f5e"
                            strokeDasharray="4 4"
                            label={{
                              value: `Auto-Ban (${banThreshold})`,
                              fill: '#fda4af',
                              fontSize: 10,
                              position: 'insideTopRight',
                            }}
                          />
                          <Area
                            type="monotone"
                            dataKey="cumulative_risk"
                            stroke="#22d3ee"
                            strokeWidth={2}
                            fill="url(#riskFillGlass)"
                            name="Cumulative Risk"
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  ) : (
                    <div className="flex h-36 items-center justify-center text-xs text-slate-500">
                      No risk history recorded yet.
                    </div>
                  )}
                </div>

                {/* Event Timeline */}
                <div className="glass-tile rounded-xl p-4">
                  <h3 className="mb-3 font-mono text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                    Event Log ({data?.events?.length || 0})
                  </h3>
                  <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                    {(data?.events || []).length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-500">
                        No logged events for this session.
                      </div>
                    ) : (
                      data.events.map((ev) => (
                        <div
                          key={ev.id}
                          className="rounded-lg border border-white/10 bg-black/40 p-3 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 font-mono">
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${
                                  ev.action === 'BLOCK' || ev.action === 'BANNED'
                                    ? 'bg-rose-400'
                                    : ev.action === 'REDACT'
                                    ? 'bg-amber-400'
                                    : 'bg-emerald-400'
                                }`}
                              />
                              <span className="font-semibold text-white">{ev.action}</span>
                              <span className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 text-[10px] text-slate-300">
                                {ev.threat_category || 'safe'}
                              </span>
                            </div>
                            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                              risk {(ev.risk_score * 100).toFixed(0)}% ·{' '}
                              {new Date(ev.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                          <div className="mt-1.5 truncate font-mono text-slate-200">
                            {ev.prompt || '(no prompt)'}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-400">{ev.reason}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </dialog>
  );
}
