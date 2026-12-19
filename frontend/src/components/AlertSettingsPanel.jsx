import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Save,
  Send,
  XCircle,
} from 'lucide-react';

import { firewallApi } from '../api';

export default function AlertSettingsPanel({ refreshToken = 0 }) {
  const [config, setConfig] = useState(null);
  const [history, setHistory] = useState([]);
  const [minRisk, setMinRisk] = useState(0.75);
  const [slackUrl, setSlackUrl] = useState('');
  const [discordUrl, setDiscordUrl] = useState('');
  const [triggers, setTriggers] = useState({
    auto_ban: true,
    rate_limit: true,
    high_risk_block: true,
    policy_update: false,
  });
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const [cfgRes, histRes] = await Promise.all([
        firewallApi.getAlertConfig(),
        firewallApi.getAlertHistory(30),
      ]);
      const cfg = cfgRes.config || {};
      setConfig(cfg);
      setMinRisk(cfg.min_risk_score ?? 0.75);
      setSlackUrl(cfg.slack_webhook_preview || '');
      setDiscordUrl(cfg.discord_webhook_preview || '');
      if (cfg.triggers) setTriggers(cfg.triggers);
      setHistory(histRes.history || []);
      setError('');
    } catch (err) {
      setError(`Failed to load alert configuration: ${err.message}`);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll, refreshToken]);

  const handleSave = async (e) => {
    e.preventDefault();
    try {
      setSaving(true);
      setNotice('');
      setError('');
      await firewallApi.updateAlertConfig({
        min_risk_score: Number(minRisk),
        slack_webhook_url: slackUrl,
        discord_webhook_url: discordUrl,
        triggers,
      });
      setNotice('Alert routing configuration saved.');
      await loadAll();
    } catch (err) {
      setError(`Save failed: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  const handleSendTest = async () => {
    try {
      setTesting(true);
      setNotice('');
      await firewallApi.sendTestAlert();
      setNotice('Test alert dispatched to WebSockets and configured webhooks.');
      setTimeout(loadAll, 500);
    } catch (err) {
      setError(`Test alert failed: ${err.message}`);
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      <form
        onSubmit={handleSave}
        className="glass-panel space-y-5 rounded-2xl p-5 lg:col-span-6"
      >
        <div className="flex items-center justify-between border-b border-white/10 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Webhook Destinations &amp; Triggers
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              WebSocket broadcast (<code className="font-mono text-cyan-300">/ws/alerts</code>) is always enabled.
            </p>
          </div>
          <button
            type="button"
            disabled={testing}
            onClick={handleSendTest}
            className="inline-flex items-center gap-1.5 rounded-xl border border-amber-400/35 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {testing ? 'Sending...' : 'Send Test'}
          </button>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-xl border border-emerald-400/35 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-200">
            {notice}
          </div>
        )}

        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="slack-hook" className="mb-1.5 flex items-center justify-between font-medium text-slate-300">
              <span>Slack Incoming Webhook</span>
              {config?.slack_configured && (
                <span className="font-mono text-[10px] font-semibold text-emerald-400">
                  CONFIGURED
                </span>
              )}
            </label>
            <input
              id="slack-hook"
              type="text"
              value={slackUrl}
              onChange={(e) => setSlackUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/T000/B000/XXXX"
              className="glass-input w-full rounded-xl px-3 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="discord-hook" className="mb-1.5 flex items-center justify-between font-medium text-slate-300">
              <span>Discord Webhook URL</span>
              {config?.discord_configured && (
                <span className="font-mono text-[10px] font-semibold text-emerald-400">
                  CONFIGURED
                </span>
              )}
            </label>
            <input
              id="discord-hook"
              type="text"
              value={discordUrl}
              onChange={(e) => setDiscordUrl(e.target.value)}
              placeholder="https://discord.com/api/webhooks/..."
              className="glass-input w-full rounded-xl px-3 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="glass-tile rounded-xl p-3.5 text-xs">
          <div className="mb-2 flex items-center justify-between">
            <label htmlFor="alert-risk-slider" className="font-medium text-slate-300">
              Minimum Risk Score Threshold
            </label>
            <span className="font-mono font-semibold text-cyan-300 tabular-nums">
              {Number(minRisk).toFixed(2)} ({Math.round(minRisk * 100)}%)
            </span>
          </div>
          <input
            id="alert-risk-slider"
            type="range"
            min="0.4"
            max="0.95"
            step="0.05"
            value={minRisk}
            onChange={(e) => setMinRisk(parseFloat(e.target.value))}
            className="w-full accent-cyan-400"
          />
        </div>

        <div>
          <div className="mb-2 text-xs font-medium text-slate-300">Event Triggers</div>
          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
            {[
              { key: 'auto_ban', label: 'Session Auto-Ban (403)' },
              { key: 'rate_limit', label: 'Rate Limit Exceeded (429)' },
              { key: 'high_risk_block', label: 'High-Risk Threat Blocked' },
              { key: 'policy_update', label: 'Policy Rule Modified' },
            ].map((item) => (
              <label
                key={item.key}
                className="glass-tile flex cursor-pointer items-center gap-2.5 rounded-xl px-3 py-2 text-slate-200"
              >
                <input
                  type="checkbox"
                  checked={Boolean(triggers[item.key])}
                  onChange={(e) =>
                    setTriggers((prev) => ({
                      ...prev,
                      [item.key]: e.target.checked,
                    }))
                  }
                  className="accent-violet-400"
                />
                <span>{item.label}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="pt-1">
          <button
            type="submit"
            disabled={saving}
            className="btn-apple-glow inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white transition disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? 'Saving...' : 'Save Configuration'}
          </button>
        </div>
      </form>

      <div className="glass-panel flex flex-col rounded-2xl lg:col-span-6">
        <div className="flex items-center justify-between border-b border-white/10 px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Alert Delivery Audit ({history.length})
            </h3>
            <p className="text-xs text-slate-400">
              Persisted dispatch statuses across WebSocket, Slack, and Discord
            </p>
          </div>
          <span className="font-mono text-[11px] text-slate-500">alert_history</span>
        </div>

        <div className="max-h-[430px] flex-1 divide-y divide-white/[0.06] overflow-y-auto">
          {history.length === 0 ? (
            <div className="flex h-64 items-center justify-center text-xs text-slate-500">
              No alert deliveries recorded yet. Click &quot;Send Test&quot; to verify delivery.
            </div>
          ) : (
            history.map((row) => (
              <div key={row.id} className="px-5 py-3 text-xs hover:bg-white/[0.03]">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium text-white">
                    {row.title}
                  </span>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium ${
                      row.delivery_status === 'sent'
                        ? 'border-emerald-400/35 bg-emerald-500/15 text-emerald-300'
                        : row.delivery_status === 'failed'
                        ? 'border-rose-400/35 bg-rose-500/15 text-rose-300'
                        : 'border-cyan-400/35 bg-cyan-500/15 text-cyan-200'
                    }`}
                  >
                    {row.delivery_status === 'failed' ? (
                      <XCircle className="h-3 w-3" />
                    ) : (
                      <CheckCircle2 className="h-3 w-3" />
                    )}
                    {row.delivery_status}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-slate-400">
                  <span>channels: {(row.channels || []).join(', ')}</span>
                  <span className="tabular-nums">
                    {new Date(row.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                {row.error_detail && (
                  <div className="mt-1 font-mono text-[11px] text-rose-300">
                    {row.error_detail}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
