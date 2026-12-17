import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ChevronLeft, ChevronRight, Search, X } from 'lucide-react';
import { formatDateTime, SeverityIndicator } from '../components/SeverityTag';
import { api } from '../services/api';
import type { LogEvent } from '../types';

const EVENT_TYPES = [
  '',
  'login_success',
  'login_failed',
  'logout',
  'admin_access',
  'privilege_change',
  'privilege_escalation',
  'unauthorized_access',
  'application_error',
  'system_warning',
  'system_event',
  'unstructured',
];

export function LogExplorerPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState('');
  const [eventType, setEventType] = useState('');
  const [severity, setSeverity] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [username, setUsername] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);

  const [items, setItems] = useState<LogEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState<LogEvent | null>(null);
  const pageSize = 20;

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listLogs({
        search,
        event_type: eventType,
        severity,
        source_ip: sourceIp,
        username,
        date_from: dateFrom ? `${dateFrom}T00:00:00Z` : '',
        sort_order: sortOrder,
        page,
        page_size: pageSize,
      });
      setItems(res.items);
      setTotal(res.total);
    } finally {
      setLoading(false);
    }
  }, [search, eventType, severity, sourceIp, username, dateFrom, sortOrder, page]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    const idParam = searchParams.get('eventId');
    if (idParam) {
      api
        .getLogDetail(Number(idParam))
        .then((ev) => setSelectedEvent(ev))
        .catch(() => {});
    }
  }, [searchParams]);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const resetFilters = () => {
    setSearch('');
    setEventType('');
    setSeverity('');
    setSourceIp('');
    setUsername('');
    setDateFrom('');
    setSortOrder('desc');
    setPage(1);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-[#292D2B]">Log Explorer</h1>
        <p className="text-sm text-[#858B86] mt-1">
          Search, filter, and inspect parsed security log entries and raw payloads.
        </p>
      </div>

      {/* Filters */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="relative">
            <Search className="h-4 w-4 text-[#858B86] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search message or raw log..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
            />
          </div>

          <select
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by event type"
            className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          >
            <option value="">All Event Types</option>
            {EVENT_TYPES.filter(Boolean).map((t) => (
              <option key={t} value={t}>
                {t.replace(/_/g, ' ')}
              </option>
            ))}
          </select>

          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by severity"
            className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <input
            type="text"
            value={sourceIp}
            onChange={(e) => {
              setSourceIp(e.target.value);
              setPage(1);
            }}
            placeholder="Filter by IP address..."
            className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={username}
              onChange={(e) => {
                setUsername(e.target.value);
                setPage(1);
              }}
              placeholder="Filter by username..."
              className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
            />
            <input
              type="date"
              value={dateFrom}
              onChange={(e) => {
                setDateFrom(e.target.value);
                setPage(1);
              }}
              aria-label="Filter from date"
              className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
            />
            <select
              value={sortOrder}
              onChange={(e) => setSortOrder(e.target.value as 'asc' | 'desc')}
              aria-label="Sort by timestamp"
              className="px-3 py-2 text-xs bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg focus:outline-none focus:border-[#344B42]"
            >
              <option value="desc">Newest First</option>
              <option value="asc">Oldest First</option>
            </select>
          </div>

          <button
            type="button"
            onClick={resetFilters}
            className="px-3 py-2 text-xs font-medium text-[#858B86] hover:text-[#292D2B] transition-colors"
          >
            Reset filters
          </button>
        </div>
      </div>

      {/* Log table */}
      <div className="bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#EAEAE5] text-xs font-medium text-[#858B86]">
                <th className="py-3 px-5">Timestamp</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Message</th>
                <th className="py-3 px-5 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EAEAE5] text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#858B86]">
                    Loading log entries...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#858B86]">
                    No log events match the active filters.
                  </td>
                </tr>
              ) : (
                items.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-[#FAF9F6]/80 cursor-pointer transition-colors"
                  >
                    <td className="py-3.5 px-5 font-mono text-[#292D2B] tabular-nums whitespace-nowrap">
                      {ev.timestamp ? formatDateTime(ev.timestamp) : 'Unstructured'}
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-3.5 px-4 text-[#292D2B] whitespace-nowrap">
                      {ev.event_type.replace(/_/g, ' ')}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-[#292D2B] tabular-nums whitespace-nowrap">
                      {ev.source_ip || '—'}
                    </td>
                    <td className="py-3.5 px-4 text-[#292D2B] whitespace-nowrap">
                      {ev.username || '—'}
                    </td>
                    <td className="py-3.5 px-4 text-[#292D2B] max-w-md truncate">
                      {ev.is_simulated ? '[Simulated] ' : ''}
                      {ev.message}
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedEvent(ev);
                        }}
                        className="font-medium text-[#344B42] hover:underline whitespace-nowrap"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-5 py-3.5 border-t border-[#EAEAE5] flex items-center justify-between text-xs text-[#858B86]">
          <span className="tabular-nums">
            Showing {items.length} of {total} events · Page {page} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 px-3 py-1.5 border border-[#EAEAE5] rounded-lg text-[#292D2B] disabled:opacity-40 hover:bg-[#FAF9F6]"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              <span>Previous</span>
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="inline-flex items-center gap-1 px-3 py-1.5 border border-[#EAEAE5] rounded-lg text-[#292D2B] disabled:opacity-40 hover:bg-[#FAF9F6]"
            >
              <span>Next</span>
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Log Event Inspector Modal */}
      {selectedEvent && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#292D2B]/35 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-2xl bg-[#FFFFFF] border border-[#EAEAE5] rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-[#EAEAE5] flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-[#292D2B]">
                  Log Event #{selectedEvent.id}
                </h2>
                <p className="text-xs text-[#858B86] mt-0.5">
                  {selectedEvent.is_simulated ? 'Simulated Dataset Entry' : 'Uploaded Log Entry'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSelectedEvent(null);
                  if (searchParams.has('eventId')) {
                    searchParams.delete('eventId');
                    setSearchParams(searchParams);
                  }
                }}
                className="p-1.5 text-[#858B86] hover:text-[#292D2B]"
                aria-label="Close inspector"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-6 space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-[#858B86]">Timestamp</p>
                  <p className="font-mono text-[#292D2B] mt-1 tabular-nums">
                    {formatDateTime(selectedEvent.timestamp || selectedEvent.created_at)}
                  </p>
                </div>
                <div>
                  <p className="text-[#858B86]">Severity</p>
                  <div className="mt-1">
                    <SeverityIndicator severity={selectedEvent.severity} />
                  </div>
                </div>
                <div>
                  <p className="text-[#858B86]">Event Type</p>
                  <p className="text-[#292D2B] mt-1">{selectedEvent.event_type}</p>
                </div>
                <div>
                  <p className="text-[#858B86]">Log Level</p>
                  <p className="font-mono text-[#292D2B] mt-1">{selectedEvent.log_level}</p>
                </div>
                <div>
                  <p className="text-[#858B86]">Source IP</p>
                  <p className="font-mono text-[#292D2B] mt-1">{selectedEvent.source_ip || 'Not recorded'}</p>
                </div>
                <div>
                  <p className="text-[#858B86]">Username</p>
                  <p className="text-[#292D2B] mt-1">{selectedEvent.username || 'Not recorded'}</p>
                </div>
              </div>

              <div>
                <p className="text-[#858B86] mb-1.5">Parsed Message</p>
                <p className="p-3 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg text-[#292D2B]">
                  {selectedEvent.message}
                </p>
              </div>

              <div>
                <p className="text-[#858B86] mb-1.5">Raw Log Line</p>
                <pre className="p-3 bg-[#FAF9F6] border border-[#EAEAE5] rounded-lg font-mono text-[11px] text-[#292D2B] whitespace-pre-wrap break-all">
                  {selectedEvent.raw_log}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
