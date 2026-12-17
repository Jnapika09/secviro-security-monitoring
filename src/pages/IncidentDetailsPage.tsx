import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Sparkles } from 'lucide-react';
import { formatDateTime, SeverityIndicator, StatusIndicator } from '../components/SeverityTag';
import { api } from '../services/api';
import type { AiExplanation, AlertStatus, IncidentNote, LogEvent, SecurityAlert } from '../types';

export function IncidentDetailsPage() {
  const { id } = useParams<{ id: string }>();
  const [alert, setAlert] = useState<SecurityAlert | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<LogEvent[]>([]);
  const [notes, setNotes] = useState<IncidentNote[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [noteInput, setNoteInput] = useState('');
  const [savingNote, setSavingNote] = useState(false);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiExplanation, setAiExplanation] = useState<AiExplanation | null>(null);

  const loadIncident = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAlertDetail(Number(id));
      setAlert(res.alert);
      setRelatedEvents(res.related_events);
      setNotes(res.notes);
    } catch (err: any) {
      setError(err?.message || 'Unable to load incident details.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadIncident();
  }, [loadIncident]);

  const handleStatusChange = async (newStatus: AlertStatus) => {
    if (!alert) return;
    setUpdatingStatus(true);
    try {
      const res = await api.updateAlertStatus(alert.id, newStatus);
      setAlert(res.alert);
    } catch (err: any) {
      setError(err?.message || 'Unable to update incident status.');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!alert || !noteInput.trim()) return;
    setSavingNote(true);
    try {
      const res = await api.addIncidentNote(alert.id, noteInput.trim());
      setNotes((prev) => [res.note, ...prev]);
      setNoteInput('');
    } catch (err: any) {
      setError(err?.message || 'Unable to save note.');
    } finally {
      setSavingNote(false);
    }
  };

  const handleExplainAi = async () => {
    if (!alert) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const res = await api.explainAlertWithAi(alert.id);
      setAiExplanation(res.explanation);
    } catch (err: any) {
      setAiError(err?.message || 'AI explanation is currently unavailable.');
    } finally {
      setAiLoading(false);
    }
  };

  if (loading) {
    return <p className="text-sm text-[#858B86]">Loading incident details...</p>;
  }

  if (error || !alert) {
    return (
      <div className="space-y-4">
        <Link to="/threats" className="inline-flex items-center gap-1.5 text-xs text-[#344B42] hover:underline">
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to Threat Detection</span>
        </Link>
        <div className="p-5 bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl text-sm text-[#B96B63]">
          {error || 'Incident not found.'}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5">
          <Link to="/threats" className="inline-flex items-center gap-1.5 text-xs text-[#858B86] hover:text-[#292D2B]">
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Threat Detection</span>
          </Link>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-semibold text-[#292D2B]">{alert.detection_rule}</h1>
            <SeverityIndicator severity={alert.severity} />
            <StatusIndicator status={alert.status} />
          </div>
          <p className="text-xs text-[#858B86]">
            Incident #{alert.id} · {alert.is_simulated ? 'Simulated Dataset' : 'Uploaded Source'}
          </p>
        </div>

        {/* Status workflow actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          {alert.status !== 'Investigating' && alert.status !== 'Resolved' && (
            <button
              type="button"
              disabled={updatingStatus}
              onClick={() => handleStatusChange('Investigating')}
              className="px-4 py-2 text-xs font-medium text-[#292D2B] bg-[#FFFFFF] border border-[#EAEAE5] hover:border-[#344B42] rounded-lg transition-colors whitespace-nowrap"
            >
              Mark as Investigating
            </button>
          )}
          {alert.status !== 'Resolved' ? (
            <button
              type="button"
              disabled={updatingStatus}
              onClick={() => handleStatusChange('Resolved')}
              className="px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap"
            >
              Mark as Resolved
            </button>
          ) : (
            <button
              type="button"
              disabled={updatingStatus}
              onClick={() => handleStatusChange('Open')}
              className="px-4 py-2 text-xs font-medium text-[#292D2B] bg-[#FFFFFF] border border-[#EAEAE5] hover:border-[#344B42] rounded-lg transition-colors whitespace-nowrap"
            >
              Reopen Incident
            </button>
          )}
        </div>
      </div>

      {/* Metadata strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5 text-xs">
        <div>
          <p className="text-[#858B86]">Source IP</p>
          <p className="font-mono text-[#292D2B] mt-1">{alert.source_ip || 'Not recorded'}</p>
        </div>
        <div>
          <p className="text-[#858B86]">Related Username</p>
          <p className="text-[#292D2B] mt-1">{alert.username || 'Not recorded'}</p>
        </div>
        <div>
          <p className="text-[#858B86]">Matching Events</p>
          <p className="font-mono text-[#292D2B] mt-1 tabular-nums">{alert.matching_event_count}</p>
        </div>
        <div>
          <p className="text-[#858B86]">First Seen</p>
          <p className="font-mono text-[#292D2B] mt-1 tabular-nums">{formatDateTime(alert.first_seen)}</p>
        </div>
        <div>
          <p className="text-[#858B86]">Last Seen</p>
          <p className="font-mono text-[#292D2B] mt-1 tabular-nums">{formatDateTime(alert.last_seen)}</p>
        </div>
      </div>

      {/* Deterministic Explanation & Recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-3">
          <h2 className="text-base font-semibold text-[#292D2B]">Detection Explanation</h2>
          <p className="text-sm text-[#292D2B]/90 leading-relaxed">{alert.description}</p>
        </div>

        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-3">
          <h2 className="text-base font-semibold text-[#292D2B]">Investigation Recommendations</h2>
          <ul className="space-y-2 text-sm text-[#292D2B]/90 list-disc pl-5">
            {alert.recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
        </div>
      </div>

      {/* Optional AI Incident Explanation */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-[#292D2B]">AI Incident Explanation</h2>
            <p className="text-xs text-[#858B86] mt-0.5">
              Optional Gemini analysis using sanitized alert metadata and log excerpts only.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExplainAi}
            disabled={aiLoading}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{aiLoading ? 'Analyzing...' : 'Explain with AI'}</span>
          </button>
        </div>

        {aiError && (
          <div className="p-4 rounded-lg border border-[#C28B43]/40 bg-[#C28B43]/5 text-xs text-[#292D2B]">
            {aiError}
          </div>
        )}

        {aiExplanation && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-2 border-t border-[#EAEAE5] text-sm">
            <div>
              <h3 className="text-xs font-semibold text-[#344B42] mb-1">1. What happened?</h3>
              <p className="text-[#292D2B]/90 leading-relaxed">{aiExplanation.what_happened}</p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-[#344B42] mb-1">2. Why was this activity flagged?</h3>
              <p className="text-[#292D2B]/90 leading-relaxed">{aiExplanation.why_flagged}</p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-[#344B42] mb-1">3. What could be the possible risk?</h3>
              <p className="text-[#292D2B]/90 leading-relaxed">{aiExplanation.possible_risk}</p>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-[#344B42] mb-1">4. What should an administrator investigate?</h3>
              <p className="text-[#292D2B]/90 leading-relaxed">{aiExplanation.investigation_steps}</p>
            </div>
            <div className="md:col-span-2">
              <h3 className="text-xs font-semibold text-[#344B42] mb-1">5. What preventive steps can be taken?</h3>
              <p className="text-[#292D2B]/90 leading-relaxed">{aiExplanation.preventive_steps}</p>
            </div>
          </div>
        )}
      </div>

      {/* Related Log Entries */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#EAEAE5]">
          <h2 className="text-base font-semibold text-[#292D2B]">Related Log Entries</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#EAEAE5] text-xs font-medium text-[#858B86]">
                <th className="py-3 px-6">Timestamp</th>
                <th className="py-3 px-4">Level</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-6">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EAEAE5] text-xs">
              {relatedEvents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-[#858B86]">
                    No related events found.
                  </td>
                </tr>
              ) : (
                relatedEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#FAF9F6]/70">
                    <td className="py-3 px-6 font-mono tabular-nums whitespace-nowrap">
                      {formatDateTime(ev.timestamp || ev.created_at)}
                    </td>
                    <td className="py-3 px-4 font-mono">{ev.log_level}</td>
                    <td className="py-3 px-4 font-mono tabular-nums">{ev.source_ip || '—'}</td>
                    <td className="py-3 px-4">{ev.username || '—'}</td>
                    <td className="py-3 px-6">{ev.message}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Investigation Notes */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-5">
        <h2 className="text-base font-semibold text-[#292D2B]">Investigation Notes</h2>
        <form onSubmit={handleAddNote} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={noteInput}
            onChange={(e) => setNoteInput(e.target.value)}
            placeholder="Record verification steps, ticket IDs, or findings..."
            className="flex-1 px-3.5 py-2 text-sm bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          />
          <button
            type="submit"
            disabled={savingNote || !noteInput.trim()}
            className="px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            {savingNote ? 'Saving...' : 'Add Note'}
          </button>
        </form>

        {notes.length === 0 ? (
          <p className="text-xs text-[#858B86]">No investigation notes recorded yet.</p>
        ) : (
          <div className="divide-y divide-[#EAEAE5] border-t border-[#EAEAE5]">
            {notes.map((n) => (
              <div key={n.id} className="py-3 space-y-1">
                <p className="text-sm text-[#292D2B]">{n.note}</p>
                <p className="text-[11px] font-mono text-[#858B86] tabular-nums">
                  {formatDateTime(n.created_at)}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
