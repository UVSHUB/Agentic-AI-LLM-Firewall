import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Ban,
  Download,
  EyeOff,
  History,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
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
          reason: 'Manually banned from Session Forensic Profile',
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
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 bg-slate-50 px-6 py-4">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h2
                  id="session-profile-title"
                  className="text-lg font-bold text-slate-900"
                >
                  Session Forensics:{' '}
                  <span className="font-mono text-indigo-700">{identifier}</span>
                </h2>
                {isBanned ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-0.5 text-xs font-bold text-rose-800 ring-1 ring-rose-300">
                    <Ban className="h-3.5 w-3.5" /> ACTIVE BAN
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-200">
                    <ShieldCheck className="h-3.5 w-3.5" /> ACTIVE
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-slate-500">
                Complete chronological request history &amp; cumulative risk escalation curve
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleDownloadReport}
                disabled={!data}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" /> Export JSON
              </button>
              <button
                type="button"
                onClick={handleToggleBan}
                disabled={busy}
                className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-bold text-white shadow-sm transition disabled:opacity-50 ${
                  isBanned
                    ? 'bg-emerald-600 hover:bg-emerald-500'
                    : 'bg-rose-600 hover:bg-rose-500'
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
                className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Body */}
          <div className="space-y-5 overflow-y-auto bg-white px-6 py-5">
            {error && (
              <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs font-medium text-rose-700">
                {error}
              </div>
            )}

            {loading && !data ? (
              <div className="py-12 text-center text-xs text-slate-400">
                Loading forensic session timeline...
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                    <div className="text-[11px] font-medium text-slate-500">Total Requests</div>
                    <div className="mt-1 font-mono text-2xl font-bold text-slate-900">
                      {data?.total_events ?? 0}
                    </div>
                  </div>
                  <div className="rounded-xl border border-rose-200 bg-rose-50/50 p-3">
                    <div className="text-[11px] font-medium text-slate-600">Blocked / Violations</div>
                    <div className="mt-1 font-mono text-2xl font-bold text-rose-600">
                      {data?.blocked_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-3">
                    <div className="text-[11px] font-medium text-slate-600">Privacy Masked</div>
                    <div className="mt-1 font-mono text-2xl font-bold text-amber-700">
                      {data?.redacted_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-xl border border-indigo-200 bg-indigo-50/50 p-3">
                    <div className="text-[11px] font-medium text-slate-600">Cumulative Risk</div>
                    <div className="mt-1 font-mono text-2xl font-bold text-indigo-700">
                      {(data?.total_cumulative_risk ?? 0).toFixed(2)}
                    </div>
                  </div>
                </div>

                {/* Cumulative Risk Escalation Chart */}
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <h3 className="flex items-center gap-2 text-xs font-bold tracking-wider text-slate-700 uppercase">
                      <TrendingUp className="h-4 w-4 text-rose-600" />
                      Cumulative Risk Escalation vs. Auto-Ban Threshold ({banThreshold})
                    </h3>
                  </div>

                  {data?.risk_curve?.length ? (
                    <div className="h-52 w-full rounded-lg border border-slate-200 bg-white p-2">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={data.risk_curve}>
                          <defs>
                            <linearGradient id="riskFillLight" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="5%" stopColor="#e11d48" stopOpacity={0.28} />
                              <stop offset="95%" stopColor="#e11d48" stopOpacity={0.02} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                          <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                          <YAxis stroke="#64748b" fontSize={11} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#ffffff',
                              border: '1px solid #e2e8f0',
                              borderRadius: '0.75rem',
                              fontSize: '12px',
                              color: '#0f172a',
                            }}
                          />
                          <ReferenceLine
                            y={banThreshold}
                            stroke="#e11d48"
                            strokeDasharray="5 5"
                            label={{
                              value: `Auto-Ban (${banThreshold})`,
                              fill: '#be123c',
                              fontSize: 11,
                              position: 'insideTopRight',
                            }}
                          />
                          <Area
                            type="monotone"
                            dataKey="cumulative_risk"
                            stroke="#e11d48"
                            strokeWidth={2}
                            fill="url(#riskFillLight)"
                            name="Cumulative Risk"
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  ) : (
                    <div className="flex h-36 items-center justify-center text-xs text-slate-400">
                      No risk history recorded for this session yet.
                    </div>
                  )}
                </div>

                {/* Activity Timeline */}
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                  <h3 className="mb-3 flex items-center gap-2 text-xs font-bold tracking-wider text-slate-700 uppercase">
                    <History className="h-4 w-4 text-indigo-600" />
                    Activity Timeline ({data?.events?.length || 0} events)
                  </h3>
                  <div className="max-h-72 space-y-2.5 overflow-y-auto pr-1">
                    {(data?.events || []).length === 0 ? (
                      <div className="py-6 text-center text-xs text-slate-400">
                        No logged prompts for this session.
                      </div>
                    ) : (
                      data.events.map((ev) => (
                        <div
                          key={ev.id}
                          className="rounded-xl border border-slate-200 bg-white p-3 text-xs shadow-2xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              {ev.action === 'BLOCK' || ev.action === 'BANNED' ? (
                                <ShieldAlert className="h-3.5 w-3.5 text-rose-600" />
                              ) : ev.action === 'REDACT' ? (
                                <EyeOff className="h-3.5 w-3.5 text-amber-600" />
                              ) : (
                                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                              )}
                              <span className="font-mono font-bold text-slate-900">
                                {ev.action}
                              </span>
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                                {ev.threat_category || 'safe'}
                              </span>
                            </div>
                            <span className="font-mono text-[11px] text-slate-500">
                              risk {(ev.risk_score * 100).toFixed(0)}% ·{' '}
                              {new Date(ev.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                          <div className="mt-1.5 truncate font-mono text-slate-800">
                            {ev.prompt || '(no prompt)'}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-500">
                            {ev.reason}
                          </div>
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
