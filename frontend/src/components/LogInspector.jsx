import React, { useEffect, useRef } from 'react';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Cpu,
  EyeOff,
  FileCode2,
  Gauge,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Wrench,
  X,
} from 'lucide-react';

function ActionBadge({ action }) {
  const upper = (action || 'ALLOW').toUpperCase();
  if (upper === 'BANNED') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-600/25 px-3 py-1 text-xs font-bold text-rose-200 ring-1 ring-rose-500/60">
        <Ban className="h-3.5 w-3.5" />
        BANNED (403)
      </span>
    );
  }
  if (upper === 'RATE_LIMITED') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-orange-500/20 px-3 py-1 text-xs font-bold text-orange-200 ring-1 ring-orange-500/50">
        <Gauge className="h-3.5 w-3.5" />
        RATE LIMITED (429)
      </span>
    );
  }
  if (upper === 'BLOCK') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-3 py-1 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/40">
        <ShieldAlert className="h-3.5 w-3.5" />
        BLOCKED
      </span>
    );
  }
  if (upper === 'REDACT') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-3 py-1 text-xs font-semibold text-amber-300 ring-1 ring-amber-500/40">
        <EyeOff className="h-3.5 w-3.5" />
        REDACTED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/40">
      <ShieldCheck className="h-3.5 w-3.5" />
      ALLOWED
    </span>
  );
}

export default function LogInspector({ log, onClose }) {
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (log) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [log]);

  // Mandatory light-dismiss fallback for browsers without native `closedby` support (e.g. Safari)
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if ('closedBy' in HTMLDialogElement.prototype) return;

    const handleBackdropClick = (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) {
        dialog.close();
      }
    };

    dialog.addEventListener('click', handleBackdropClick);
    return () => dialog.removeEventListener('click', handleBackdropClick);
  }, []);

  const details = log?.details || {};
  const pii = details.pii || {};
  const injection = details.injection || {};
  const toolPolicy = details.tool_policy || {};
  const outputScan = details.output_scan || {};

  return (
    <dialog
      ref={dialogRef}
      closedby="any"
      aria-labelledby="inspector-title"
      className="sg-dialog"
      onClose={() => onClose?.()}
    >
      {log && (
        <div className="flex max-h-[88dvh] flex-col">
          {/* Header */}
          <div className="flex items-start justify-between gap-4 border-b border-slate-800 bg-slate-900/90 px-6 py-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2
                  id="inspector-title"
                  className="text-lg font-semibold text-slate-100"
                >
                  Audit Event #{log.id}
                </h2>
                <ActionBadge action={log.action} />
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                  {log.request_id}
                </span>
              </div>
              <p className="text-sm text-slate-400">{log.reason}</p>
            </div>
            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              aria-label="Close audit log inspector"
              className="rounded-lg border border-slate-700 bg-slate-800/80 p-2 text-slate-300 transition hover:bg-slate-700 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Body */}
          <div className="space-y-5 overflow-y-auto px-6 py-5">
            {/* Metadata Strip */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-xs text-slate-400">Risk Score</div>
                <div className="mt-1 flex items-baseline gap-1.5">
                  <span
                    className={`font-mono text-xl font-bold ${
                      log.risk_score >= 0.65
                        ? 'text-rose-400'
                        : log.risk_score >= 0.3
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {(log.risk_score * 100).toFixed(0)}%
                  </span>
                  <span className="text-xs text-slate-500">
                    ({log.risk_score.toFixed(2)})
                  </span>
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-400">
                  <UserCheck className="h-3.5 w-3.5" /> Session / IP
                </div>
                <div className="mt-1 truncate font-mono text-xs font-semibold text-cyan-300">
                  {log.session_id || 'anonymous'}
                </div>
                <div className="font-mono text-[10px] text-slate-500">
                  {log.client_ip || '127.0.0.1'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-400">
                  <Clock className="h-3.5 w-3.5" /> Latency
                </div>
                <div className="mt-1 font-mono text-xl font-bold text-cyan-300">
                  {log.latency_ms.toFixed(1)} ms
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-400">
                  <Cpu className="h-3.5 w-3.5" /> Provider
                </div>
                <div className="mt-1 truncate font-mono text-xs font-semibold text-slate-200">
                  {log.provider}
                </div>
                <div className="truncate font-mono text-[10px] text-slate-500">
                  {log.model}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-xs text-slate-400">Category</div>
                <div className="mt-1 truncate font-mono text-xs font-semibold text-slate-200">
                  {log.threat_category || 'none'}
                </div>
              </div>
            </div>

            {/* Raw vs Redacted Prompt Side-by-Side */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
                    Raw Incoming Prompt
                  </h3>
                  <span className="text-xs text-slate-500">Source: {log.source}</span>
                </div>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/90 p-3 font-mono text-xs text-slate-200">
                  {log.prompt || '(empty)'}
                </pre>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="text-xs font-semibold tracking-wider text-amber-300/90 uppercase">
                    Sanitized / Redacted Prompt
                  </h3>
                  <span className="text-xs text-slate-400">
                    {log.pii_count} PII item(s) masked
                  </span>
                </div>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/90 p-3 font-mono text-xs text-amber-100">
                  {log.redacted_prompt || '(empty)'}
                </pre>
              </div>
            </div>

            {/* PII Redaction Entities */}
            {pii.entities && pii.entities.length > 0 && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-amber-300">
                    <EyeOff className="h-4 w-4" />
                    PII &amp; Secrets Redacted ({pii.entities.length})
                  </h3>
                  <span className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-xs text-amber-200">
                    engine: {pii.engine_used || 'regex'}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {pii.entities.map((ent, idx) => (
                    <div
                      key={`${ent.placeholder}-${idx}`}
                      className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-slate-950/80 px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-semibold text-amber-300">{ent.type}</span>
                        <span className="ml-2 font-mono text-slate-400">
                          {ent.masked_preview}
                        </span>
                      </div>
                      <span className="font-mono text-cyan-300">{ent.placeholder}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Prompt Injection Analysis */}
            {injection && (injection.matched_rules?.length > 0 || injection.is_injection) && (
              <div className="rounded-xl border border-rose-500/30 bg-rose-500/5 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-rose-300">
                    <AlertTriangle className="h-4 w-4" />
                    Prompt Injection Scanner Findings
                  </h3>
                  <div className="flex gap-2 font-mono text-xs">
                    <span className="rounded bg-slate-900 px-2 py-0.5 text-slate-300">
                      Heuristic: {((injection.heuristic_score || 0) * 100).toFixed(0)}%
                    </span>
                    <span className="rounded bg-slate-900 px-2 py-0.5 text-slate-300">
                      ML Layer-2:{' '}
                      {injection.ml_used
                        ? `${(injection.ml_score * 100).toFixed(0)}%`
                        : 'lightweight'}
                    </span>
                  </div>
                </div>
                <ul className="space-y-2">
                  {(injection.matched_rules || []).map((rule, i) => (
                    <li
                      key={`${rule.rule_id}-${i}`}
                      className="rounded-lg border border-rose-500/20 bg-slate-950/80 p-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-rose-200">
                          [{rule.rule_id}] {rule.description}
                        </span>
                        <span className="font-mono text-rose-400">
                          severity {(rule.severity * 100).toFixed(0)}%
                        </span>
                      </div>
                      {rule.matched_snippet && (
                        <div className="mt-1.5 font-mono text-slate-400">
                          Matched: <code className="text-rose-300">"{rule.matched_snippet}"</code>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Tool-Call Policy Decisions */}
            {toolPolicy.decisions && toolPolicy.decisions.length > 0 && (
              <div className="rounded-xl border border-slate-700 bg-slate-900/70 p-4">
                <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-cyan-300">
                  <Wrench className="h-4 w-4" />
                  Tool-Call Policy Evaluation ({toolPolicy.decisions.length})
                </h3>
                <div className="space-y-2.5">
                  {toolPolicy.decisions.map((dec, idx) => (
                    <div
                      key={`${dec.tool_name}-${idx}`}
                      className={`rounded-lg border p-3 text-xs ${
                        dec.allowed
                          ? 'border-emerald-500/30 bg-emerald-500/5'
                          : 'border-rose-500/40 bg-rose-500/10'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-sm font-semibold text-slate-100">
                          {dec.tool_name}()
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-semibold ${
                            dec.allowed
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-rose-500/20 text-rose-300'
                          }`}
                        >
                          {dec.allowed ? (
                            <>
                              <CheckCircle2 className="h-3.5 w-3.5" /> ALLOWED
                            </>
                          ) : (
                            <>
                              <ShieldAlert className="h-3.5 w-3.5" /> BLOCKED
                            </>
                          )}
                        </span>
                      </div>
                      <pre className="mt-2 overflow-x-auto rounded bg-slate-950/90 p-2 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(dec.arguments, null, 2)}
                      </pre>
                      {dec.violations && dec.violations.length > 0 && (
                        <ul className="mt-2 list-disc space-y-1 pl-4 text-rose-300">
                          {dec.violations.map((v, vi) => (
                            <li key={vi}>{v}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Response Preview & Output Scanner */}
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-xs font-semibold tracking-wider text-slate-400 uppercase">
                  <FileCode2 className="h-3.5 w-3.5" />
                  Firewall Response Preview
                </h3>
                {outputScan.action && outputScan.action !== 'ALLOW' && (
                  <span className="rounded bg-rose-500/20 px-2 py-0.5 text-xs font-semibold text-rose-300">
                    Output Scanner: {outputScan.action}
                  </span>
                )}
              </div>
              <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-950/90 p-3 font-mono text-xs text-slate-300">
                {log.response_preview || '(no text body)'}
              </pre>
            </div>
          </div>

          {/* Footer */}
          <div className="flex items-center justify-between border-t border-slate-800 bg-slate-900/90 px-6 py-3 text-xs text-slate-400">
            <span>Timestamp: {new Date(log.timestamp).toLocaleString()}</span>
            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              className="rounded-lg bg-slate-800 px-4 py-1.5 font-medium text-slate-200 transition hover:bg-slate-700"
            >
              Close Inspector
            </button>
          </div>
        </div>
      )}
    </dialog>
  );
}
