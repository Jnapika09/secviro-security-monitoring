import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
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
import { api } from '../services/api';
import type { ReportSummary } from '../types';

export function ReportsPage() {
  const [report, setReport] = useState<ReportSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getReportSummary()
      .then((res) => setReport(res))
      .catch((err) => setError(err?.message || 'Unable to load reports.'))
      .finally(() => setLoading(false));
  }, []);

  const handleExport = async () => {
    setExporting(true);
    try {
      await api.exportReportCsv();
    } catch (err: any) {
      setError(err?.message || 'CSV export failed.');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#292D2B]">Security Reports</h1>
          <p className="text-sm text-[#858B86] mt-1">
            Aggregated log metrics, detection frequencies, and incident resolution breakdown from stored records.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExport}
          disabled={exporting || loading}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#344B42] hover:bg-[#293B34] rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <Download className="h-3.5 w-3.5" />
          <span>{exporting ? 'Exporting...' : 'Export CSV'}</span>
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-lg border border-[#B96B63]/40 bg-[#B96B63]/5 text-xs text-[#B96B63]">
          {error}
        </div>
      )}

      {loading || !report ? (
        <p className="text-sm text-[#858B86]">Loading report analytics...</p>
      ) : (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
              <p className="text-xs font-medium text-[#858B86]">Total Events Processed</p>
              <p className="text-2xl font-semibold text-[#292D2B] mt-1.5 tabular-nums">
                {report.total_events}
              </p>
            </div>
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
              <p className="text-xs font-medium text-[#858B86]">Suspicious Events</p>
              <p className="text-2xl font-semibold text-[#C28B43] mt-1.5 tabular-nums">
                {report.suspicious_events}
              </p>
            </div>
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
              <p className="text-xs font-medium text-[#858B86]">Open / Investigating</p>
              <p className="text-2xl font-semibold text-[#B96B63] mt-1.5 tabular-nums">
                {(report.resolution_stats.Open || 0) + (report.resolution_stats.Investigating || 0)}
              </p>
            </div>
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5">
              <p className="text-xs font-medium text-[#858B86]">Resolved Incidents</p>
              <p className="text-2xl font-semibold text-[#718C79] mt-1.5 tabular-nums">
                {report.resolution_stats.Resolved || 0}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
              <h2 className="text-base font-semibold text-[#292D2B] mb-4">
                Event Activity Over Time
              </h2>
              <div className="h-60 w-full">
                {report.activity_series.length === 0 ? (
                  <div className="h-full flex items-center justify-center text-xs text-[#858B86]">
                    No event activity recorded yet.
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={report.activity_series} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                      <CartesianGrid stroke="#EAEAE5" strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#858B86' }} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#858B86' }} tickLine={false} axisLine={false} />
                      <Tooltip />
                      <Area type="monotone" dataKey="total" name="Total" stroke="#344B42" fill="#A5B4A8" fillOpacity={0.25} />
                      <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#B96B63" fill="#B96B63" fillOpacity={0.15} />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </div>

            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
              <h2 className="text-base font-semibold text-[#292D2B] mb-4">
                Threat Severity Distribution
              </h2>
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={report.severity_distribution} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid stroke="#EAEAE5" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#858B86' }} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#858B86' }} tickLine={false} axisLine={false} />
                    <Tooltip />
                    <Bar dataKey="count" name="Alerts" fill="#344B42" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
              <h2 className="text-base font-semibold text-[#292D2B] mb-4">
                Most Frequent Detection Rules
              </h2>
              {report.top_rules.length === 0 ? (
                <p className="text-xs text-[#858B86]">No alerts triggered yet.</p>
              ) : (
                <div className="divide-y divide-[#EAEAE5] text-sm">
                  {report.top_rules.map((item) => (
                    <div key={item.rule} className="py-3 flex items-center justify-between">
                      <span className="text-[#292D2B]">{item.rule}</span>
                      <span className="font-mono font-medium tabular-nums text-[#344B42]">
                        {item.count}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-6">
              <h2 className="text-base font-semibold text-[#292D2B] mb-4">
                Top Source IPs by Suspicious Event Count
              </h2>
              {report.top_ips.length === 0 ? (
                <p className="text-xs text-[#858B86]">No suspicious source IPs recorded yet.</p>
              ) : (
                <div className="divide-y divide-[#EAEAE5] text-sm">
                  {report.top_ips.map((item) => (
                    <div key={item.ip} className="py-3 flex items-center justify-between">
                      <span className="font-mono text-[#292D2B]">{item.ip}</span>
                      <span className="font-mono font-medium tabular-nums text-[#B96B63]">
                        {item.count}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
