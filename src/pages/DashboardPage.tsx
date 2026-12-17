import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Upload } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatDateTime, SeverityIndicator } from '../components/SeverityTag';
import { UploadLogsModal } from '../components/UploadLogsModal';
import { useAuth } from '../hooks/useAuth';
import { api } from '../services/api';
import type { ActivityPoint, DashboardStats, LogEvent } from '../types';

const DATE_RANGES = [
  { key: '24h', label: '24 Hours' },
  { key: '7d', label: '7 Days' },
  { key: '30d', label: '30 Days' },
  { key: 'all', label: 'All Time' },
];

export function DashboardPage() {
  const { user } = useAuth();
  const [dateRange, setDateRange] = useState('all');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [activity, setActivity] = useState<ActivityPoint[]>([]);
  const [recentEvents, setRecentEvents] = useState<LogEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploadOpen, setUploadOpen] = useState(false);
  const [loadingSample, setLoadingSample] = useState(false);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statsRes, actRes, recentRes] = await Promise.all([
        api.getDashboardStats(dateRange),
        api.getDashboardActivity(dateRange),
        api.getRecentEvents(),
      ]);
      setStats(statsRes);
      setActivity(actRes.series);
      setRecentEvents(recentRes.events);
    } catch (err: any) {
      setError(err?.message || 'Unable to load dashboard data.');
    } finally {
      setLoading(false);
    }
  }, [dateRange]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const handleQuickSampleLoad = async () => {
    setLoadingSample(true);
    try {
      await api.loadSampleDataset();
      await loadDashboard();
    } catch (err: any) {
      setError(err?.message || 'Failed to load sample dataset.');
    } finally {
      setLoadingSample(false);
    }
  };

  const distributionData = stats
    ? [
        { name: 'Critical', count: stats.severity_distribution.Critical || 0 },
        { name: 'High', count: stats.severity_distribution.High || 0 },
        { name: 'Medium', count: stats.severity_distribution.Medium || 0 },
        { name: 'Low', count: stats.severity_distribution.Low || 0 },
      ]
    : [];

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#292D2B]">
            Welcome back, {user?.name?.split(' ')[0] || 'Analyst'}
          </h1>
          <p className="text-sm text-[#858B86] mt-1">
            Security log ingestion overview and deterministic rule findings.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center p-1 bg-[#FFFFFF] border border-[#EAEAE5] rounded-lg">
            {DATE_RANGES.map((range) => (
              <button
                key={range.key}
                type="button"
                onClick={() => setDateRange(range.key)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  dateRange === range.key
                    ? 'bg-[#344B42] text-[#FFFFFF]'
                    : 'text-[#858B86] hover:text-[#292D2B]'
                }`}
              >
                {range.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setUploadOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Upload Logs</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-lg border border-[#B96B63]/40 bg-[#B96B63]/5 text-xs text-[#B96B63]">
          {error}
        </div>
      )}

      {/* 4 Primary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
          <p className="text-xs font-medium text-[#858B86]">Total Events</p>
          <p className="text-3xl font-semibold text-[#292D2B] mt-2 tabular-nums">
            {loading ? '—' : stats?.total_events ?? 0}
          </p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
          <p className="text-xs font-medium text-[#858B86]">Suspicious Events</p>
          <p className="text-3xl font-semibold text-[#C28B43] mt-2 tabular-nums">
            {loading ? '—' : stats?.suspicious_events ?? 0}
          </p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
          <p className="text-xs font-medium text-[#858B86]">Critical Alerts</p>
          <p className="text-3xl font-semibold text-[#B96B63] mt-2 tabular-nums">
            {loading ? '—' : stats?.critical_alerts ?? 0}
          </p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
          <p className="text-xs font-medium text-[#858B86]">Monitored Sources</p>
          <p className="text-3xl font-semibold text-[#344B42] mt-2 tabular-nums">
            {loading ? '—' : stats?.monitored_sources ?? 0}
          </p>
        </div>
      </div>

      {/* Empty-state prompt when user has no logs yet */}
      {!loading && stats?.total_events === 0 && (
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-8 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#292D2B]">No log files ingested yet</h2>
            <p className="text-sm text-[#858B86] mt-1">
              Upload your own .log or .txt server files, or load our clearly labeled simulated dataset to explore detections.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleQuickSampleLoad}
              disabled={loadingSample}
              className="px-4 py-2 text-xs font-medium text-[#344B42] bg-[#FAF9F6] border border-[#EAEAE5] hover:border-[#344B42] rounded-lg transition-colors whitespace-nowrap"
            >
              {loadingSample ? 'Loading...' : 'Load Simulated Dataset'}
            </button>
            <button
              type="button"
              onClick={() => setUploadOpen(true)}
              className="px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap"
            >
              Upload Log File
            </button>
          </div>
        </div>
      )}

      {/* A. Security Activity Chart + C & D Side Column */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-base font-semibold text-[#292D2B]">Security Activity</h2>
              <p className="text-xs text-[#858B86] mt-0.5">
                Ingested event volume vs. elevated-severity events over time
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#858B86]">
              <span>Total</span>
              <span>·</span>
              <span className="text-[#B96B63]">Suspicious</span>
            </div>
          </div>

          <div className="h-64 w-full">
            {activity.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#858B86]">
                No event timeline available for the selected range.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={activity} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="#EAEAE5" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="time"
                    tick={{ fontSize: 11, fill: '#858B86' }}
                    tickLine={false}
                    axisLine={{ stroke: '#EAEAE5' }}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: '#858B86' }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#EAEAE5',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Total Events"
                    stroke="#344B42"
                    strokeWidth={2}
                    fill="#A5B4A8"
                    fillOpacity={0.25}
                  />
                  <Area
                    type="monotone"
                    dataKey="suspicious"
                    name="Suspicious Events"
                    stroke="#B96B63"
                    strokeWidth={2}
                    fill="#B96B63"
                    fillOpacity={0.14}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="space-y-6">
          {/* C. Threat Distribution */}
          <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
            <h2 className="text-base font-semibold text-[#292D2B]">Threat Distribution</h2>
            <p className="text-xs text-[#858B86] mt-0.5 mb-4">Alerts grouped by severity</p>
            <div className="h-36 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={distributionData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid stroke="#EAEAE5" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fontSize: 11, fill: '#858B86' }}
                    tickLine={false}
                    axisLine={{ stroke: '#EAEAE5' }}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fontSize: 11, fill: '#858B86' }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#EAEAE5',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Alerts" fill="#344B42" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* D. System Health */}
          <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6 space-y-3">
            <h2 className="text-base font-semibold text-[#292D2B]">System Health</h2>
            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between py-1.5 border-b border-[#EAEAE5]">
                <span className="text-[#858B86]">Log ingestion status</span>
                <span className="font-medium text-[#718C79]">
                  {stats?.ingestion_status || 'Checking...'}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5 border-b border-[#EAEAE5]">
                <span className="text-[#858B86]">Last analysis time</span>
                <span className="font-mono text-[#292D2B] tabular-nums">
                  {stats?.last_analysis_at ? formatDateTime(stats.last_analysis_at) : 'None yet'}
                </span>
              </div>
              <div className="flex items-center justify-between py-1.5">
                <span className="text-[#858B86]">Total files processed</span>
                <span className="font-mono font-medium text-[#292D2B] tabular-nums">
                  {stats?.monitored_sources ?? 0}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* B. Recent Security Events */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#EAEAE5] flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-[#292D2B]">Recent Security Events</h2>
            <p className="text-xs text-[#858B86] mt-0.5">Latest parsed entries across monitored sources</p>
          </div>
          <Link
            to="/logs"
            className="inline-flex items-center gap-1 text-xs font-medium text-[#344B42] hover:underline whitespace-nowrap"
          >
            <span>Open Log Explorer</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#EAEAE5] text-xs font-medium text-[#858B86]">
                <th className="py-3 px-6">Timestamp</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-6 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EAEAE5] text-sm">
              {recentEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-xs text-[#858B86]">
                    No events recorded yet. Upload a log file to begin monitoring.
                  </td>
                </tr>
              ) : (
                recentEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#FAF9F6]/70 transition-colors">
                    <td className="py-3.5 px-6 text-xs font-mono text-[#292D2B] tabular-nums whitespace-nowrap">
                      {formatDateTime(ev.timestamp || ev.created_at)}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-[#292D2B]">
                      {ev.event_type.replace(/_/g, ' ')}
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono text-[#292D2B] tabular-nums">
                      {ev.source_ip || '—'}
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-3.5 px-4 text-xs text-[#858B86]">
                      {ev.is_simulated ? 'Simulated' : 'Uploaded'}
                    </td>
                    <td className="py-3.5 px-6 text-right">
                      <Link
                        to={`/logs?eventId=${ev.id}`}
                        className="text-xs font-medium text-[#344B42] hover:underline whitespace-nowrap"
                      >
                        View details
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <UploadLogsModal
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onSuccess={loadDashboard}
      />
    </div>
  );
}
