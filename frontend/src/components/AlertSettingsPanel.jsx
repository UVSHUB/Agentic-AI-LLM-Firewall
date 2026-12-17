import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  History,
  Save,
  Send,
  Sliders,
  Webhook,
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
        firewallApi.getAlertHistory(25),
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
      setError(`Could not load alert configuration: ${err.message}`);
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
      setNotice('Alert rules and webhook settings saved live!');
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
      setNotice('Test alert dispatched to WebSockets & configured webhooks!');
      setTimeout(loadAll, 500);
    } catch (err) {
      setError(`Test alert failed: ${err.message}`);
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-5 rounded-2xl border border-indigo-200/80 bg-white p-5 shadow-sm lg:grid-cols-12">
      {/* Left: Webhook & Trigger Config Form */}
      <form onSubmit={handleSave} className="space-y-4 lg:col-span-6">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Webhook className="h-4 w-4 text-indigo-600" />
              Notifications &amp; Webhook Rules
            </h3>
            <p className="mt-0.5 text-xs text-slate-500">
              WebSockets are always active; optionally connect Slack or Discord for instant team alerts.
            </p>
          </div>
          <button
            type="button"
            disabled={testing}
            onClick={handleSendTest}
            className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-800 hover:bg-amber-100 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {testing ? 'Sending...' : 'Test Alert'}
          </button>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs font-medium text-rose-700">
            {error}
          </div>
        )}
        {notice && (
          <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-medium text-emerald-700">
            {notice}
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
          <div>
            <label htmlFor="slack-hook" className="mb-1 flex items-center justify-between font-medium text-slate-700">
              <span>Slack Webhook URL</span>
              {config?.slack_configured && (
                <span className="text-[10px] font-bold text-emerald-600">CONNECTED</span>
              )}
            </label>
            <input
              id="slack-hook"
              type="text"
              value={slackUrl}
              onChange={(e) => setSlackUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="discord-hook" className="mb-1 flex items-center justify-between font-medium text-slate-700">
              <span>Discord Webhook URL</span>
              {config?.discord_configured && (
                <span className="text-[10px] font-bold text-emerald-600">CONNECTED</span>
              )}
            </label>
            <input
              id="discord-hook"
              type="text"
              value={discordUrl}
              onChange={(e) => setDiscordUrl(e.target.value)}
              placeholder="https://discord.com/api/webhooks/..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:outline-none"
            />
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
          <div className="mb-1.5 flex items-center justify-between">
            <label htmlFor="alert-risk-slider" className="flex items-center gap-1.5 font-medium text-slate-700">
              <Sliders className="h-3.5 w-3.5 text-indigo-600" />
              Minimum Risk Score for External Alerts
            </label>
            <span className="font-mono font-bold text-indigo-700">
              {Math.round(minRisk * 100)}% ({Number(minRisk).toFixed(2)})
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
            className="w-full accent-indigo-600"
          />
        </div>

        <div className="grid grid-cols-2 gap-2 text-xs">
          {[
            { key: 'auto_ban', label: 'Session Auto-Bans (403)' },
            { key: 'rate_limit', label: 'Rate Limit Spikes (429)' },
            { key: 'high_risk_block', label: 'High-Risk Blocked Attacks' },
            { key: 'policy_update', label: 'Policy Rule Changes' },
          ].map((item) => (
            <label
              key={item.key}
              className="flex cursor-pointer items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-medium text-slate-700 hover:bg-slate-100"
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
                className="accent-indigo-600"
              />
              <span>{item.label}</span>
            </label>
          ))}
        </div>

        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-indigo-500 disabled:opacity-50"
        >
          <Save className="h-3.5 w-3.5" />
          {saving ? 'Saving...' : 'Save Alert Rules'}
        </button>
      </form>

      {/* Right: Persisted Alert Delivery History */}
      <div className="flex flex-col lg:col-span-6">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <History className="h-4 w-4 text-amber-600" />
            Alert Delivery Log ({history.length})
          </h3>
          <span className="font-mono text-[11px] text-slate-500">
            Persisted in `alert_history`
          </span>
        </div>

        <div className="max-h-72 flex-1 space-y-2 overflow-y-auto rounded-xl border border-slate-200 bg-slate-50 p-3">
          {history.length === 0 ? (
            <div className="flex h-48 items-center justify-center text-xs text-slate-400">
              No alert deliveries recorded yet — click &quot;Test Alert&quot; to see it appear here.
            </div>
          ) : (
            history.map((row) => (
              <div
                key={row.id}
                className="rounded-lg border border-slate-200 bg-white p-2.5 text-xs shadow-2xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-semibold text-slate-900">
                    {row.title}
                  </span>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                      row.delivery_status === 'sent'
                        ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200'
                        : row.delivery_status === 'failed'
                        ? 'bg-rose-50 text-rose-700 ring-1 ring-rose-200'
                        : 'bg-indigo-50 text-indigo-700 ring-1 ring-indigo-200'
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
                <div className="mt-1 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-slate-500">
                  <span>channels: {(row.channels || []).join(', ')}</span>
                  <span>{new Date(row.timestamp).toLocaleTimeString()}</span>
                </div>
                {row.error_detail && (
                  <div className="mt-1 text-[10px] font-medium text-rose-600">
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
