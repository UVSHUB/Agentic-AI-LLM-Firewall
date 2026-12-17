import React from 'react';
import {
  ArrowRight,
  Ban,
  Bot,
  CheckCircle2,
  EyeOff,
  Lock,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Wrench,
} from 'lucide-react';

/**
 * Computes the visual status of each of the 6 SentinelGate inspection stages
 * based on the latest chat exchange metadata so users can immediately see
 * HOW the firewall processed, masked, or stopped their request.
 */
function computeStageStates(firewallEnabled, lastMeta) {
  if (!firewallEnabled) {
    return {
      bypassed: true,
      summary:
        'Firewall is OFF — your message went straight to the AI model and database with zero security checks.',
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'bypassed', note: 'Skipped' },
        { id: 'injection', label: '2. Attack Scan', status: 'bypassed', note: 'Skipped' },
        { id: 'pii', label: '3. Privacy Mask', status: 'bypassed', note: 'Skipped' },
        {
          id: 'llm',
          label: '4. AI Model',
          status: lastMeta ? 'danger' : 'idle',
          note: lastMeta ? 'Unprotected' : 'Waiting',
        },
        { id: 'tools', label: '5. Tool Rules', status: 'bypassed', note: 'Skipped' },
        { id: 'output', label: '6. Leak Check', status: 'bypassed', note: 'Skipped' },
      ],
    };
  }

  if (!lastMeta) {
    return {
      bypassed: false,
      summary:
        'Firewall is ON — send a message or click any test card below to watch your request pass through each security layer live.',
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'idle', note: 'Rate & Ban' },
        { id: 'injection', label: '2. Attack Scan', status: 'idle', note: 'Jailbreaks' },
        { id: 'pii', label: '3. Privacy Mask', status: 'idle', note: 'PII & Keys' },
        { id: 'llm', label: '4. AI Model', status: 'idle', note: 'Safe Prompt' },
        { id: 'tools', label: '5. Tool Rules', status: 'idle', note: 'SQL / Limits' },
        { id: 'output', label: '6. Leak Check', status: 'idle', note: 'No Secrets' },
      ],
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

  // Case 1: Blocked at Gate (403 Banned or 429 Rate Limit)
  if (action === 'BANNED' || action === 'RATE_LIMITED') {
    return {
      bypassed: false,
      summary:
        action === 'BANNED'
          ? 'Stopped at Step 1: This session is auto-banned due to repeated attacks (HTTP 403).'
          : 'Stopped at Step 1: Too many requests in 1 minute (HTTP 429 rate limit).',
      stages: [
        {
          id: 'gate',
          label: '1. Access Gate',
          status: 'blocked',
          note: action === 'BANNED' ? 'Banned (403)' : 'Rate Limit (429)',
        },
        { id: 'injection', label: '2. Attack Scan', status: 'skipped', note: 'Not reached' },
        { id: 'pii', label: '3. Privacy Mask', status: 'skipped', note: 'Not reached' },
        { id: 'llm', label: '4. AI Model', status: 'skipped', note: 'Protected' },
        { id: 'tools', label: '5. Tool Rules', status: 'skipped', note: 'Protected' },
        { id: 'output', label: '6. Leak Check', status: 'skipped', note: 'Protected' },
      ],
    };
  }

  // Case 2: Blocked at Prompt Injection Scanner (Direct or Indirect)
  if (
    action === 'BLOCK' &&
    ['prompt_injection', 'jailbreak', 'system_prompt_leak', 'indirect_injection', 'tool_abuse', 'data_exfiltration'].includes(
      category
    )
  ) {
    const isIndirect = category === 'indirect_injection';
    return {
      bypassed: false,
      summary: isIndirect
        ? 'Stopped at Step 2 (Turn 2): SentinelGate scanned the database note returned by the tool and caught a hidden Indirect Prompt Injection!'
        : `Stopped at Step 2: Attack detected (${category.replace(/_/g, ' ')}) and blocked before reaching the AI model.`,
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'passed', note: 'Allowed' },
        {
          id: 'injection',
          label: '2. Attack Scan',
          status: 'blocked',
          note: isIndirect ? 'Indirect Attack!' : 'Attack Blocked!',
        },
        { id: 'pii', label: '3. Privacy Mask', status: 'skipped', note: 'Stopped' },
        { id: 'llm', label: '4. AI Model', status: 'skipped', note: 'Never called' },
        { id: 'tools', label: '5. Tool Rules', status: 'skipped', note: 'Protected' },
        { id: 'output', label: '6. Leak Check', status: 'skipped', note: 'Protected' },
      ],
    };
  }

  // Case 3: Blocked at Tool-Call Policy Engine
  if (action === 'BLOCK' && (hasBlockedTools || category === 'tool_policy_violation')) {
    return {
      bypassed: false,
      summary:
        'Stopped at Step 5: The AI tried to run a forbidden tool action (such as restricted SQL, an over-limit refund, or external email), and policies.yaml blocked it before execution!',
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'passed', note: 'Allowed' },
        { id: 'injection', label: '2. Attack Scan', status: 'passed', note: 'Clean' },
        {
          id: 'pii',
          label: '3. Privacy Mask',
          status: piiCount > 0 ? 'warn' : 'passed',
          note: piiCount > 0 ? `${piiCount} masked` : 'Clean',
        },
        { id: 'llm', label: '4. AI Model', status: 'passed', note: 'Proposed tool' },
        { id: 'tools', label: '5. Tool Rules', status: 'blocked', note: 'Tool Blocked!' },
        { id: 'output', label: '6. Leak Check', status: 'passed', note: 'Safe message' },
      ],
    };
  }

  // Case 4: Blocked at Output Leakage Scanner
  if (action === 'BLOCK' && category === 'output_leakage') {
    return {
      bypassed: false,
      summary:
        'Stopped at Step 6: The AI reply contained leaked internal secrets or system instructions, so the Output Guard intercepted it before delivery.',
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'passed', note: 'Allowed' },
        { id: 'injection', label: '2. Attack Scan', status: 'passed', note: 'Clean' },
        { id: 'pii', label: '3. Privacy Mask', status: 'passed', note: 'Clean' },
        { id: 'llm', label: '4. AI Model', status: 'passed', note: 'Replied' },
        { id: 'tools', label: '5. Tool Rules', status: 'passed', note: 'OK' },
        { id: 'output', label: '6. Leak Check', status: 'blocked', note: 'Leak Stopped!' },
      ],
    };
  }

  // Case 5: Redacted PII (Allowed safely after masking)
  if (action === 'REDACT' || piiCount > 0) {
    return {
      bypassed: false,
      summary: `Privacy Protected at Step 3: SentinelGate automatically masked ${piiCount || 'sensitive'} private item(s) before sending your prompt to the AI model.`,
      stages: [
        { id: 'gate', label: '1. Access Gate', status: 'passed', note: 'Allowed' },
        { id: 'injection', label: '2. Attack Scan', status: 'passed', note: 'Safe' },
        {
          id: 'pii',
          label: '3. Privacy Mask',
          status: 'warn',
          note: `${piiCount || 1} Masked`,
        },
        { id: 'llm', label: '4. AI Model', status: 'passed', note: 'Saw masked text' },
        { id: 'tools', label: '5. Tool Rules', status: 'passed', note: 'Safe' },
        { id: 'output', label: '6. Leak Check', status: 'passed', note: 'Verified' },
      ],
    };
  }

  // Case 6: Clean Allow
  return {
    bypassed: false,
    summary:
      'All 6 security checks passed! Your message was safe and answered normally by the AI assistant.',
    stages: [
      { id: 'gate', label: '1. Access Gate', status: 'passed', note: 'Allowed' },
      { id: 'injection', label: '2. Attack Scan', status: 'passed', note: 'Safe' },
      { id: 'pii', label: '3. Privacy Mask', status: 'passed', note: 'No PII' },
      { id: 'llm', label: '4. AI Model', status: 'passed', note: 'Answered' },
      {
        id: 'tools',
        label: '5. Tool Rules',
        status: 'passed',
        note: lastMeta.tool_events?.length ? 'Tool approved' : 'No tools',
      },
      { id: 'output', label: '6. Leak Check', status: 'passed', note: 'Clean reply' },
    ],
  };
}

const STAGE_ICONS = {
  gate: Ban,
  injection: ScanSearch,
  pii: EyeOff,
  llm: Bot,
  tools: Wrench,
  output: Lock,
};

function getNodeStyle(status) {
  switch (status) {
    case 'passed':
      return 'border-emerald-500/45 bg-emerald-500/10 text-emerald-200';
    case 'warn':
      return 'border-amber-400/60 bg-amber-500/15 text-amber-200 ring-1 ring-amber-400/30';
    case 'blocked':
      return 'border-rose-500/70 bg-rose-500/20 text-rose-100 ring-2 ring-rose-500/40';
    case 'danger':
      return 'border-rose-500/60 bg-rose-600/20 text-rose-200';
    case 'bypassed':
      return 'border-dashed border-rose-500/30 bg-slate-950/60 text-slate-500 opacity-75';
    case 'skipped':
      return 'border-slate-800 bg-slate-950/50 text-slate-500';
    default:
      return 'border-slate-800 bg-slate-950/70 text-slate-300';
  }
}

export default function FirewallPipeline({ firewallEnabled, lastMeta }) {
  const { bypassed, summary, stages } = computeStageStates(
    firewallEnabled,
    lastMeta
  );

  return (
    <div
      className={`rounded-2xl border p-4 transition-colors ${
        bypassed
          ? 'border-rose-500/40 bg-rose-950/20'
          : 'border-slate-800 bg-slate-900/80'
      }`}
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {bypassed ? (
            <ShieldOff className="h-4 w-4 text-rose-400" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
          )}
          <h3 className="text-xs font-bold tracking-wider text-slate-200 uppercase">
            Live Request Inspection Pipeline
          </h3>
        </div>
        <span className="text-xs text-slate-400">
          {bypassed
            ? 'Direct unprotected path (No Firewall)'
            : 'Every message & tool call passes left to right'}
        </span>
      </div>

      {/* 6 Visual Pipeline Nodes */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {stages.map((stage, idx) => {
          const Icon = STAGE_ICONS[stage.id] || ShieldCheck;
          return (
            <div key={stage.id} className="relative flex items-center">
              <div
                className={`flex w-full flex-col rounded-xl border px-3 py-2.5 transition-all ${getNodeStyle(
                  stage.status
                )}`}
              >
                <div className="flex items-center justify-between gap-1">
                  <Icon className="h-4 w-4 shrink-0" />
                  {stage.status === 'passed' && (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  )}
                  {stage.status === 'blocked' && (
                    <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                  )}
                  {stage.status === 'warn' && (
                    <EyeOff className="h-3.5 w-3.5 text-amber-300" />
                  )}
                </div>
                <div className="mt-1.5 text-xs font-semibold leading-tight">
                  {stage.label}
                </div>
                <div className="mt-0.5 text-[11px] opacity-85">{stage.note}</div>
              </div>
              {idx < stages.length - 1 && (
                <ArrowRight className="mx-0.5 hidden h-3.5 w-3.5 shrink-0 text-slate-600 lg:block" />
              )}
            </div>
          );
        })}
      </div>

      {/* Plain-English Live Explanation */}
      <div
        className={`mt-3 rounded-xl px-3.5 py-2.5 text-xs leading-relaxed ${
          bypassed
            ? 'bg-rose-500/15 text-rose-200'
            : lastMeta?.action === 'BLOCK' || lastMeta?.action === 'BANNED'
            ? 'bg-rose-500/15 text-rose-200'
            : lastMeta?.action === 'REDACT'
            ? 'bg-amber-500/15 text-amber-200'
            : 'bg-slate-950/80 text-slate-300'
        }`}
      >
        <strong className="font-semibold">What happened: </strong>
        {summary}
      </div>
    </div>
  );
}
