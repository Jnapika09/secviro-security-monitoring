import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { api } from '../services/api';
import type { DetectionThresholds, NotificationPreferences } from '../types';

export function SettingsPage() {
  const { logout, refreshUser } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [thresholds, setThresholds] = useState<DetectionThresholds | null>(null);
  const [prefs, setPrefs] = useState<NotificationPreferences>({
    email_critical_alerts: true,
    digest_summary: false,
  });
  const [aiConfigured, setAiConfigured] = useState(false);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSettings()
      .then((res) => {
        setName(res.user.name);
        setEmail(res.user.email);
        setThresholds(res.detection_thresholds);
        setPrefs(res.notification_preferences);
        setAiConfigured(res.ai_configured);
      })
      .catch((err) => setError(err?.message || 'Unable to load settings.'))
      .finally(() => setLoading(false));
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!thresholds) return;
    setSaving(true);
    setSaveMessage(null);
    setError(null);
    try {
      await api.updateSettings({
        name,
        detection_thresholds: thresholds,
        notification_preferences: prefs,
      });
      await refreshUser();
      setSaveMessage('Settings and detection thresholds saved.');
    } catch (err: any) {
      setError(err?.message || 'Unable to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  if (loading || !thresholds) {
    return <p className="text-sm text-[#858B86]">Loading settings...</p>;
  }

  return (
    <div className="space-y-8 max-w-4xl">
      <div>
        <h1 className="text-2xl font-semibold text-[#292D2B]">Settings</h1>
        <p className="text-sm text-[#858B86] mt-1">
          Configure analyst profile, deterministic detection thresholds, and notification preferences.
        </p>
      </div>

      <form onSubmit={handleSaveSettings} className="space-y-6">
        {error && (
          <div className="p-3.5 rounded-lg border border-[#B96B63]/40 bg-[#B96B63]/5 text-xs text-[#B96B63]">
            {error}
          </div>
        )}
        {saveMessage && (
          <div className="p-3.5 rounded-lg border border-[#718C79]/40 bg-[#718C79]/5 text-xs text-[#344B42]">
            {saveMessage}
          </div>
        )}

        {/* User Profile */}
        <section className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-[#292D2B]">User Profile</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="profile-name" className="block text-xs font-medium text-[#292D2B] mb-1.5">
                Full name
              </label>
              <input
                id="profile-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3.5 py-2 text-sm bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
              />
            </div>
            <div>
              <label htmlFor="profile-email" className="block text-xs font-medium text-[#292D2B] mb-1.5">
                Email address
              </label>
              <input
                id="profile-email"
                type="email"
                value={email}
                disabled
                className="w-full px-3.5 py-2 text-sm bg-[#FAF9F6]/70 text-[#858B86] border border-[#EAEAE5] rounded-lg"
              />
            </div>
          </div>
        </section>

        {/* Detection Thresholds */}
        <section className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-[#292D2B]">Detection Thresholds</h2>
            <p className="text-xs text-[#858B86] mt-0.5">
              Applied during future log ingestion runs to tune rule sensitivity.
            </p>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block font-medium text-[#292D2B] mb-1">
                Failed login threshold (events)
              </label>
              <input
                type="number"
                min={2}
                max={100}
                value={thresholds.failed_login_threshold}
                onChange={(e) =>
                  setThresholds({ ...thresholds, failed_login_threshold: Number(e.target.value) })
                }
                className="w-full px-3 py-2 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono tabular-nums"
              />
            </div>
            <div>
              <label className="block font-medium text-[#292D2B] mb-1">
                Failed login window (minutes)
              </label>
              <input
                type="number"
                min={1}
                max={120}
                value={thresholds.failed_login_window_minutes}
                onChange={(e) =>
                  setThresholds({
                    ...thresholds,
                    failed_login_window_minutes: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono tabular-nums"
              />
            </div>
            <div>
              <label className="block font-medium text-[#292D2B] mb-1">
                Brute-force threshold (events)
              </label>
              <input
                type="number"
                min={3}
                max={200}
                value={thresholds.brute_force_threshold}
                onChange={(e) =>
                  setThresholds({ ...thresholds, brute_force_threshold: Number(e.target.value) })
                }
                className="w-full px-3 py-2 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono tabular-nums"
              />
            </div>
            <div>
              <label className="block font-medium text-[#292D2B] mb-1">
                Error spike threshold (events)
              </label>
              <input
                type="number"
                min={3}
                max={500}
                value={thresholds.error_spike_threshold}
                onChange={(e) =>
                  setThresholds({ ...thresholds, error_spike_threshold: Number(e.target.value) })
                }
                className="w-full px-3 py-2 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono tabular-nums"
              />
            </div>
            <div>
              <label className="block font-medium text-[#292D2B] mb-1">
                Multi-account threshold (users)
              </label>
              <input
                type="number"
                min={2}
                max={50}
                value={thresholds.multi_account_threshold}
                onChange={(e) =>
                  setThresholds({ ...thresholds, multi_account_threshold: Number(e.target.value) })
                }
                className="w-full px-3 py-2 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono tabular-nums"
              />
            </div>
            <div className="flex items-center pt-5">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={thresholds.privilege_alert_enabled}
                  onChange={(e) =>
                    setThresholds({ ...thresholds, privilege_alert_enabled: e.target.checked })
                  }
                  className="accent-[#344B42]"
                />
                <span className="font-medium text-[#292D2B]">Enable privilege-event alerts</span>
              </label>
            </div>
          </div>
        </section>

        {/* Notification Preferences */}
        <section className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-3">
          <h2 className="text-base font-semibold text-[#292D2B]">Notification Preferences</h2>
          <label className="flex items-center gap-2.5 text-sm text-[#292D2B] cursor-pointer">
            <input
              type="checkbox"
              checked={prefs.email_critical_alerts}
              onChange={(e) =>
                setPrefs({ ...prefs, email_critical_alerts: e.target.checked })
              }
              className="accent-[#344B42]"
            />
            <span>Flag critical severity alerts for immediate review</span>
          </label>
          <label className="flex items-center gap-2.5 text-sm text-[#292D2B] cursor-pointer">
            <input
              type="checkbox"
              checked={prefs.digest_summary}
              onChange={(e) => setPrefs({ ...prefs, digest_summary: e.target.checked })}
              className="accent-[#344B42]"
            />
            <span>Include weekly ingestion summary in reports</span>
          </label>
        </section>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="px-5 py-2.5 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors disabled:opacity-50"
          >
            {saving ? 'Saving...' : 'Save Settings'}
          </button>
        </div>
      </form>

      {/* AI Integration Status & Session */}
      <section className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-[#292D2B]">AI Integration Status</h2>
          <p className="text-xs text-[#858B86] mt-1">
            {aiConfigured
              ? 'Server-side Gemini explanation service is active and ready for incident analysis.'
              : 'Gemini API key is not configured on the server. Deterministic rules remain fully operational.'}
          </p>
        </div>

        <button
          type="button"
          onClick={handleLogout}
          className="px-4 py-2 text-xs font-medium text-[#B96B63] bg-[#FAF9F6] border border-[#EAEAE5] hover:border-[#B96B63] rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          Sign Out
        </button>
      </section>
    </div>
  );
}
