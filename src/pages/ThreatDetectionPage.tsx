import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search } from 'lucide-react';
import { formatDateTime, SeverityIndicator, StatusIndicator } from '../components/SeverityTag';
import { api } from '../services/api';
import type { SecurityAlert } from '../types';

const DETECTION_RULES = [
  'Repeated Failed Login Attempts',
  'Possible Brute-Force Activity',
  'Suspicious Login Activity',
  'Privilege-Related Activity',
  'Application Error Spike',
  'Multiple Accounts Targeted',
];

export function ThreatDetectionPage() {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [summary, setSummary] = useState({ total: 0, critical: 0, high: 0, resolved: 0 });
  const [loading, setLoading] = useState(true);

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [detectionRule, setDetectionRule] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [dateRange, setDateRange] = useState('');

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listAlerts({
        search,
        severity,
        status,
        detection_rule: detectionRule,
        source_ip: sourceIp,
        date_range: dateRange,
      });
      setAlerts(res.alerts);
      setSummary(res.summary);
    } finally {
      setLoading(false);
    }
  }, [search, severity, status, detectionRule, sourceIp, dateRange]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-[#292D2B]">Threat Detection</h1>
        <p className="text-sm text-[#858B86] mt-1">
          Deterministic rule alerts generated from ingested log patterns. Review evidence before escalating.
        </p>
      </div>

      {/* Summary KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
          <p className="text-xs font-medium text-[#858B86]">Total Alerts</p>
          <p className="text-2xl font-semibold text-[#292D2B] mt-1.5 tabular-nums">{summary.total}</p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
          <p className="text-xs font-medium text-[#858B86]">Critical Alerts</p>
          <p className="text-2xl font-semibold text-[#B96B63] mt-1.5 tabular-nums">{summary.critical}</p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
          <p className="text-xs font-medium text-[#858B86]">High Alerts</p>
          <p className="text-2xl font-semibold text-[#C28B43] mt-1.5 tabular-nums">{summary.high}</p>
        </div>
        <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
          <p className="text-xs font-medium text-[#858B86]">Resolved Alerts</p>
          <p className="text-2xl font-semibold text-[#718C79] mt-1.5 tabular-nums">{summary.resolved}</p>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="relative lg:col-span-2">
          <Search className="h-4 w-4 text-[#858B86] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search description, rule, or user..."
            className="w-full pl-9 pr-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter by severity"
          className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          aria-label="Filter by status"
          className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
        >
          <option value="">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
        </select>

        <select
          value={detectionRule}
          onChange={(e) => setDetectionRule(e.target.value)}
          aria-label="Filter by detection rule"
          className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
        >
          <option value="">All Rules</option>
          {DETECTION_RULES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>

        <div className="flex gap-2">
          <input
            type="text"
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            placeholder="Source IP..."
            className="w-full px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          />
          <select
            value={dateRange}
            onChange={(e) => setDateRange(e.target.value)}
            aria-label="Filter by date range"
            className="px-2.5 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          >
            <option value="">Any time</option>
            <option value="24h">24h</option>
            <option value="7d">7d</option>
            <option value="30d">30d</option>
          </select>
        </div>
      </div>

      {/* Alerts table */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#EAEAE5] text-xs font-medium text-[#858B86]">
                <th className="py-3 px-5">Detection Rule</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4 text-right">Events</th>
                <th className="py-3 px-4">Last Seen</th>
                <th className="py-3 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EAEAE5] text-xs">
              {loading ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#858B86]">
                    Loading security alerts...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#858B86]">
                    No security alerts match your current filters.
                  </td>
                </tr>
              ) : (
                alerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-[#FAF9F6]/70 transition-colors">
                    <td className="py-3.5 px-5 font-medium text-[#292D2B]">
                      {alert.detection_rule}
                      {alert.is_simulated ? (
                        <span className="ml-2 font-normal text-[#858B86]">· Simulated</span>
                      ) : null}
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityIndicator severity={alert.severity} />
                    </td>
                    <td className="py-3.5 px-4">
                      <StatusIndicator status={alert.status} />
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[#292D2B] tabular-nums">
                      {alert.source_ip || '—'}
                    </td>
                    <td className="py-3.5 px-4 text-[#292D2B]">{alert.username || '—'}</td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-[#292D2B]">
                      {alert.matching_event_count}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[#858B86] tabular-nums whitespace-nowrap">
                      {formatDateTime(alert.last_seen)}
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      <Link
                        to={`/incidents/${alert.id}`}
                        className="font-medium text-[#344B42] hover:underline whitespace-nowrap"
                      >
                        Investigate
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
