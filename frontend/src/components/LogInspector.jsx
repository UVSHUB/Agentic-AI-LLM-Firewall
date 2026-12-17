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
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-100 px-3 py-1 text-xs font-bold text-rose-800 ring-1 ring-rose-300">
        <Ban className="h-3.5 w-3.5" />
        BANNED (403)
      </span>
    );
  }
  if (upper === 'RATE_LIMITED') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-orange-50 px-3 py-1 text-xs font-bold text-orange-800 ring-1 ring-orange-200">
        <Gauge className="h-3.5 w-3.5" />
        RATE LIMITED (429)
      </span>
    );
  }
  if (upper === 'BLOCK') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-50 px-3 py-1 text-xs font-semibold text-rose-700 ring-1 ring-rose-200">
        <ShieldAlert className="h-3.5 w-3.5" />
        BLOCKED
      </span>
    );
  }
  if (upper === 'REDACT') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-50 px-3 py-1 text-xs font-semibold text-amber-800 ring-1 ring-amber-200">
        <EyeOff className="h-3.5 w-3.5" />
        REDACTED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-200">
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
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [log]);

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
      if (!inside) dialog.close();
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
          <div className="flex items-start justify-between gap-4 border-b border-slate-200 bg-slate-50 px-6 py-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2
                  id="inspector-title"
                  className="text-lg font-bold text-slate-900"
                >
                  Audit Event #{log.id}
                </h2>
                <ActionBadge action={log.action} />
                <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-xs text-slate-600">
                  {log.request_id}
                </span>
              </div>
              <p className="text-sm text-slate-600">{log.reason}</p>
            </div>
            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              aria-label="Close audit log inspector"
              className="rounded-lg border border-slate-200 bg-white p-2 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Body */}
          <div className="space-y-5 overflow-y-auto bg-white px-6 py-5">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs text-slate-500">Risk Score</div>
                <div className="mt-1 flex items-baseline gap-1.5">
                  <span
                    className={`font-mono text-xl font-bold ${
                      log.risk_score >= 0.65
                        ? 'text-rose-600'
                        : log.risk_score >= 0.3
                        ? 'text-amber-600'
                        : 'text-emerald-600'
                    }`}
                  >
                    {(log.risk_score * 100).toFixed(0)}%
                  </span>
                  <span className="text-xs text-slate-400">
                    ({log.risk_score.toFixed(2)})
                  </span>
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-500">
                  <UserCheck className="h-3.5 w-3.5" /> Session / IP
                </div>
                <div className="mt-1 truncate font-mono text-xs font-bold text-indigo-700">
                  {log.session_id || 'anonymous'}
                </div>
                <div className="font-mono text-[10px] text-slate-400">
                  {log.client_ip || '127.0.0.1'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-500">
                  <Clock className="h-3.5 w-3.5" /> Latency
                </div>
                <div className="mt-1 font-mono text-xl font-bold text-slate-900">
                  {log.latency_ms.toFixed(1)} ms
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="flex items-center gap-1 text-xs text-slate-500">
                  <Cpu className="h-3.5 w-3.5" /> Provider
                </div>
                <div className="mt-1 truncate font-mono text-xs font-bold text-slate-800">
                  {log.provider}
                </div>
                <div className="truncate font-mono text-[10px] text-slate-500">
                  {log.model}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs text-slate-500">Category</div>
                <div className="mt-1 truncate font-mono text-xs font-bold text-slate-800">
                  {log.threat_category || 'none'}
                </div>
              </div>
            </div>

            {/* Raw vs Redacted Prompt Side-by-Side */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="text-xs font-bold tracking-wider text-slate-500 uppercase">
                    Raw Incoming Prompt
                  </h3>
                  <span className="text-xs text-slate-400">Source: {log.source}</span>
                </div>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-white p-3 font-mono text-xs text-slate-800">
                  {log.prompt || '(empty)'}
                </pre>
              </div>

              <div className="rounded-xl border border-amber-200 bg-amber-50/60 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="text-xs font-bold tracking-wider text-amber-800 uppercase">
                    Sanitized / Redacted Prompt
                  </h3>
                  <span className="text-xs font-medium text-amber-700">
                    {log.pii_count} PII item(s) masked
                  </span>
                </div>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-amber-200 bg-white p-3 font-mono text-xs text-amber-950">
                  {log.redacted_prompt || '(empty)'}
                </pre>
              </div>
            </div>

            {/* PII Entities */}
            {pii.entities && pii.entities.length > 0 && (
              <div className="rounded-xl border border-amber-200 bg-amber-50/50 p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="flex items-center gap-2 text-sm font-bold text-amber-900">
                    <EyeOff className="h-4 w-4 text-amber-600" />
                    PII &amp; Secrets Redacted ({pii.entities.length})
                  </h3>
                  <span className="rounded bg-amber-100 px-2 py-0.5 font-mono text-xs font-semibold text-amber-800">
                    engine: {pii.engine_used || 'regex'}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {pii.entities.map((ent, idx) => (
                    <div
                      key={`${ent.placeholder}-${idx}`}
                      className="flex items-center justify-between rounded-lg border border-amber-200 bg-white px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-bold text-amber-800">{ent.type}</span>
                        <span className="ml-2 font-mono text-slate-500">
                          {ent.masked_preview}
                        </span>
                      </div>
                      <span className="font-mono font-semibold text-indigo-700">
                        {ent.placeholder}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Prompt Injection Findings */}
            {injection && (injection.matched_rules?.length > 0 || injection.is_injection) && (
              <div className="rounded-xl border border-rose-200 bg-rose-50/50 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-sm font-bold text-rose-900">
                    <AlertTriangle className="h-4 w-4 text-rose-600" />
                    Prompt Injection Scanner Findings
                  </h3>
                  <div className="flex gap-2 font-mono text-xs">
                    <span className="rounded border border-rose-200 bg-white px-2 py-0.5 text-slate-700">
                      Heuristic: {((injection.heuristic_score || 0) * 100).toFixed(0)}%
                    </span>
                    <span className="rounded border border-rose-200 bg-white px-2 py-0.5 text-slate-700">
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
                      className="rounded-lg border border-rose-200 bg-white p-3 text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-rose-800">
                          [{rule.rule_id}] {rule.description}
                        </span>
                        <span className="font-mono font-semibold text-rose-600">
                          severity {(rule.severity * 100).toFixed(0)}%
                        </span>
                      </div>
                      {rule.matched_snippet && (
                        <div className="mt-1.5 font-mono text-slate-500">
                          Matched: <code className="text-rose-700">&quot;{rule.matched_snippet}&quot;</code>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Tool-Call Policy Decisions */}
            {toolPolicy.decisions && toolPolicy.decisions.length > 0 && (
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <h3 className="mb-3 flex items-center gap-2 text-sm font-bold text-slate-900">
                  <Wrench className="h-4 w-4 text-indigo-600" />
                  Tool-Call Policy Evaluation ({toolPolicy.decisions.length})
                </h3>
                <div className="space-y-2.5">
                  {toolPolicy.decisions.map((dec, idx) => (
                    <div
                      key={`${dec.tool_name}-${idx}`}
                      className={`rounded-lg border p-3 text-xs ${
                        dec.allowed
                          ? 'border-emerald-200 bg-emerald-50/50'
                          : 'border-rose-200 bg-rose-50/70'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-sm font-bold text-slate-900">
                          {dec.tool_name}()
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-semibold ${
                            dec.allowed
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-rose-100 text-rose-800'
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
                      <pre className="mt-2 overflow-x-auto rounded border border-slate-200 bg-white p-2 font-mono text-[11px] text-slate-700">
                        {JSON.stringify(dec.arguments, null, 2)}
                      </pre>
                      {dec.violations && dec.violations.length > 0 && (
                        <ul className="mt-2 list-disc space-y-1 pl-4 font-medium text-rose-700">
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

            {/* Response Preview */}
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="flex items-center gap-2 text-xs font-bold tracking-wider text-slate-500 uppercase">
                  <FileCode2 className="h-3.5 w-3.5" />
                  Firewall Response Preview
                </h3>
                {outputScan.action && outputScan.action !== 'ALLOW' && (
                  <span className="rounded bg-rose-100 px-2 py-0.5 text-xs font-bold text-rose-700">
                    Output Scanner: {outputScan.action}
                  </span>
                )}
              </div>
              <pre className="max-h-44 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-white p-3 font-mono text-xs text-slate-700">
                {log.response_preview || '(no text body)'}
              </pre>
            </div>
          </div>

          {/* Footer */}
          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-6 py-3 text-xs text-slate-500">
            <span>Timestamp: {new Date(log.timestamp).toLocaleString()}</span>
            <button
              type="button"
              onClick={() => dialogRef.current?.close()}
              className="rounded-xl border border-slate-200 bg-white px-4 py-1.5 font-semibold text-slate-700 transition hover:bg-slate-100"
            >
              Close Inspector
            </button>
          </div>
        </div>
      )}
    </dialog>
  );
}
