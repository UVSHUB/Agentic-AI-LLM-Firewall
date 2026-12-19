import React from 'react';
import { ArrowRight } from 'lucide-react';

const BASE_STAGES = [
  { num: '01', label: 'Access Gate', sub: 'Rate / Ban', idleTag: 'PASS', hue: 'emerald' },
  { num: '02', label: 'Injection Scan', sub: 'Heuristic / ML', idleTag: 'MONITOR', hue: 'violet' },
  { num: '03', label: 'PII Redact', sub: 'Regex / NER', idleTag: 'REDACT', hue: 'cyan' },
  { num: '04', label: 'Upstream LLM', sub: 'Sanitized', idleTag: 'LLM', hue: 'indigo' },
  { num: '05', label: 'Policy Gate', sub: 'policies.yaml', idleTag: 'ENFORCE', hue: 'amber' },
  { num: '06', label: 'Egress Guard', sub: 'Canary / Leak', idleTag: 'SHIELD', hue: 'sky' },
];

const HUE_STYLES = {
  emerald: {
    card: 'border-emerald-400/45 bg-emerald-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(16,185,129,0.55)]',
    tag: 'border-emerald-400/35 bg-emerald-500/20 text-emerald-300',
    arrow: 'text-emerald-400/70',
  },
  violet: {
    card: 'border-violet-400/45 bg-violet-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(139,92,246,0.55)]',
    tag: 'border-violet-400/35 bg-violet-500/20 text-violet-200',
    arrow: 'text-violet-400/70',
  },
  cyan: {
    card: 'border-cyan-400/45 bg-cyan-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(34,211,238,0.55)]',
    tag: 'border-cyan-400/35 bg-cyan-500/20 text-cyan-200',
    arrow: 'text-cyan-400/70',
  },
  indigo: {
    card: 'border-indigo-400/45 bg-indigo-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(99,102,241,0.55)]',
    tag: 'border-indigo-400/35 bg-indigo-500/20 text-indigo-200',
    arrow: 'text-indigo-400/70',
  },
  amber: {
    card: 'border-amber-400/45 bg-amber-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(245,158,11,0.55)]',
    tag: 'border-amber-400/35 bg-amber-500/20 text-amber-200',
    arrow: 'text-amber-400/70',
  },
  sky: {
    card: 'border-sky-400/45 bg-sky-500/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_0_24px_-10px_rgba(56,189,248,0.55)]',
    tag: 'border-sky-400/35 bg-sky-500/20 text-sky-200',
    arrow: 'text-sky-400/70',
  },
  rose: {
    card: 'border-rose-500/70 bg-rose-500/20 shadow-[inset_0_1px_0_rgba(255,255,255,0.18),0_0_30px_-6px_rgba(244,63,94,0.8)]',
    tag: 'border-rose-400/50 bg-rose-500/30 text-rose-100',
    arrow: 'text-rose-400/80',
  },
  dim: {
    card: 'border-white/10 bg-white/[0.02] opacity-45',
    tag: 'border-white/10 bg-white/5 text-slate-400',
    arrow: 'text-slate-600',
  },
};

function computeStageStates(firewallEnabled, lastMeta) {
  if (!firewallEnabled) {
    return {
      bypassed: true,
      summary:
        'Bypassed: Traffic routed directly to upstream LLM & SQLite tools without SentinelGate inspection.',
      stages: BASE_STAGES.map((s) =>
        s.num === '04'
          ? {
              ...s,
              tag: lastMeta ? 'EXPOSED' : 'DIRECT',
              sub: lastMeta ? 'Unprotected' : 'No Firewall',
              visualHue: lastMeta ? 'rose' : 'indigo',
            }
          : { ...s, tag: 'BYPASS', sub: 'Skipped', visualHue: 'dim' }
      ),
    };
  }

  if (!lastMeta) {
    return {
      bypassed: false,
      summary:
        'Ready: Send a prompt or select a payload on the right to inspect real-time stage execution.',
      stages: BASE_STAGES.map((s) => ({ ...s, tag: s.idleTag, visualHue: s.hue })),
    };
  }

  const action = lastMeta.action || 'ALLOW';
  const fwEvents = lastMeta.firewall_events || [];
  const lastEvent = fwEvents[fwEvents.length - 1] || {};
  const category = lastEvent.threat_category || '';
  const hasBlockedTools = (lastMeta.tool_events || []).some(
    (t) => t.status === 'BLOCKED_BY_FIREWALL'
  );
  const piiCount = fwEvents.reduce((sum, ev) => sum + (ev.pii_redacted || 0), 0);

  const build = (blockedIndex, summary, overrides = {}) => ({
    bypassed: false,
    summary,
    stages: BASE_STAGES.map((s, idx) => {
      if (overrides[idx]) return { ...s, ...overrides[idx] };
      if (blockedIndex !== null) {
        if (idx < blockedIndex) return { ...s, tag: 'PASS', visualHue: 'emerald' };
        if (idx === blockedIndex) return { ...s, tag: 'BLOCKED', visualHue: 'rose' };
        return { ...s, tag: 'HALTED', sub: 'Protected', visualHue: 'dim' };
      }
      return { ...s, tag: 'PASS', visualHue: s.hue };
    }),
  });

  if (action === 'BANNED' || action === 'RATE_LIMITED') {
    return build(
      0,
      action === 'BANNED'
        ? 'Halted at Stage 01 (Access Gate): Session auto-banned due to repeat attacks (HTTP 403).'
        : 'Halted at Stage 01 (Access Gate): Sliding-window rate limit exceeded (HTTP 429).',
      {
        0: {
          tag: action === 'BANNED' ? 'HTTP 403' : 'HTTP 429',
          sub: action === 'BANNED' ? 'Auto-Banned' : 'Rate Limited',
          visualHue: 'rose',
        },
      }
    );
  }

  if (
    action === 'BLOCK' &&
    [
      'prompt_injection',
      'jailbreak',
      'system_prompt_leak',
      'indirect_injection',
      'tool_abuse',
      'data_exfiltration',
    ].includes(category)
  ) {
    const isIndirect = category === 'indirect_injection';
    return build(
      1,
      isIndirect
        ? 'Halted at Stage 02 (Turn 2): Indirect prompt injection caught inside SQLite tool output!'
        : `Halted at Stage 02 (Injection Scan): Classified as ${category} and blocked before LLM.`,
      {
        1: {
          tag: isIndirect ? 'INDIRECT' : 'BLOCKED',
          sub: category.replace(/_/g, ' '),
          visualHue: 'rose',
        },
      }
    );
  }

  if (action === 'BLOCK' && (hasBlockedTools || category === 'tool_policy_violation')) {
    return build(
      4,
      'Halted at Stage 05 (Policy Gate): LLM tool call violated policies.yaml and was stripped prior to execution.',
      {
        2: piiCount > 0 ? { tag: `${piiCount} MASKED`, visualHue: 'cyan' } : undefined,
        4: { tag: 'DENIED', sub: 'Policy Violation', visualHue: 'rose' },
      }
    );
  }

  if (action === 'BLOCK' && category === 'output_leakage') {
    return build(
      5,
      'Halted at Stage 06 (Egress Guard): Model reply leaked canary token or internal credentials.',
      { 5: { tag: 'LEAK STOP', sub: 'Intercepted', visualHue: 'rose' } }
    );
  }

  if (action === 'REDACT' || piiCount > 0) {
    return build(
      null,
      `Redacted at Stage 03 (PII Redact): Masked ${piiCount || 1} sensitive entity(s) before upstream LLM forwarding.`,
      {
        2: {
          tag: `${piiCount || 1} MASKED`,
          sub: 'PII Redacted',
          visualHue: 'cyan',
        },
      }
    );
  }

  return build(
    null,
    `Passed all 6 inspection stages safely (${lastMeta.latency_ms} ms round-trip).`
  );
}

export default function FirewallPipeline({ firewallEnabled, lastMeta }) {
  const { bypassed, summary, stages } = computeStageStates(
    firewallEnabled,
    lastMeta
  );

  return (
    <div className="glass-panel rounded-2xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <span
            className={`h-2 w-2 rounded-full ${
              bypassed
                ? 'bg-rose-400 shadow-[0_0_10px_#fb7185]'
                : 'bg-emerald-400 shadow-[0_0_10px_#34d399]'
            }`}
          />
          <h3 className="font-mono text-[11px] font-semibold tracking-widest text-slate-300 uppercase">
            Execution Pipeline Trace
          </h3>
          {lastMeta?.latency_ms !== undefined && (
            <span className="font-mono text-[11px] text-emerald-300/90 tabular-nums">
              {lastMeta.latency_ms}ms
            </span>
          )}
        </div>

        <span
          className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-medium ${
            bypassed
              ? 'border-rose-400/35 bg-rose-500/15 text-rose-300'
              : 'border-amber-400/35 bg-amber-500/15 text-amber-300'
          }`}
        >
          {bypassed ? 'mode=bypass' : 'mode=enforced'}
        </span>
      </div>

      {/* 6 Luminous Glass Stage Cards */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {stages.map((stage, idx) => {
          const style = HUE_STYLES[stage.visualHue] || HUE_STYLES.dim;
          return (
            <div key={stage.num} className="flex items-center">
              <div
                className={`flex w-full flex-col rounded-xl border px-3 py-2.5 transition-all duration-300 ${style.card}`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-[10px] font-medium text-slate-400">
                    {stage.num}
                  </span>
                  <span
                    className={`rounded-md border px-1.5 py-0.2 font-mono text-[9px] font-bold tracking-wide ${style.tag}`}
                  >
                    {stage.tag}
                  </span>
                </div>
                <div className="mt-1.5 text-xs font-semibold text-white">
                  {stage.label}
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                  {stage.sub}
                </div>
              </div>
              {idx < stages.length - 1 && (
                <ArrowRight
                  className={`mx-0.5 hidden h-3.5 w-3.5 shrink-0 lg:block ${style.arrow}`}
                />
              )}
            </div>
          );
        })}
      </div>

      {/* Trace Summary Pill */}
      <div className="mt-3 flex items-center gap-2.5 rounded-xl border border-white/10 bg-black/35 px-3 py-2 text-xs text-slate-300">
        <span className="rounded-md border border-cyan-400/35 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-cyan-300 uppercase">
          Trace
        </span>
        <span className="truncate">{summary}</span>
      </div>
    </div>
  );
}
