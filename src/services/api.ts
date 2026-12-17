import { getFirebaseIdToken } from '../lib/firebase';
import type {
  ActivityPoint,
  AiExplanation,
  AlertStatus,
  DashboardStats,
  IncidentNote,
  LogEvent,
  LogFile,
  ReportSummary,
  SecurityAlert,
  UploadResult,
  User,
  UserSettingsData,
} from '../types';

async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  const token = await getFirebaseIdToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(path, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let detail = 'Request failed.';
    try {
      const errBody = await response.json();
      detail = errBody.detail || errBody.error || detail;
    } catch {
      detail = response.statusText || detail;
    }
    throw new Error(detail);
  }

  return response.json() as Promise<T>;
}

export const api = {
  me: () => apiRequest<User>('/api/auth/me'),

  getDashboardStats: (dateRange: string) =>
    apiRequest<DashboardStats>(`/api/dashboard/stats?date_range=${encodeURIComponent(dateRange)}`),

  getDashboardActivity: (dateRange: string) =>
    apiRequest<{ series: ActivityPoint[] }>(
      `/api/dashboard/activity?date_range=${encodeURIComponent(dateRange)}`,
    ),

  getRecentEvents: () => apiRequest<{ events: LogEvent[] }>('/api/dashboard/recent-events'),

  uploadLogFile: async (file: File, onProgress?: (pct: number) => void): Promise<UploadResult> => {
    const token = await getFirebaseIdToken();
    if (!token) {
      throw new Error('Authentication required. Please sign in before uploading logs.');
    }

    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/logs/upload');
      xhr.timeout = 60000;
      xhr.setRequestHeader('Authorization', `Bearer ${token}`);

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };

      xhr.onload = () => {
        let detail = '';
        try {
          const parsed = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(parsed as UploadResult);
            return;
          }
          detail = parsed.detail || parsed.error || '';
        } catch {
          // Non-JSON error body
        }
        if (xhr.status === 401) {
          reject(new Error(detail || 'Authentication required. Please sign in again.'));
        } else if (xhr.status === 413) {
          reject(new Error(detail || 'File exceeds maximum size (5 MB limit).'));
        } else if (xhr.status === 400) {
          reject(new Error(detail || 'Unsupported file format or empty log file.'));
        } else if (xhr.status === 504) {
          reject(new Error(detail || 'Log analysis timed out on the server.'));
        } else if (xhr.status >= 500) {
          reject(
            new Error(
              detail || 'Backend service or database storage failed while processing the file.',
            ),
          );
        } else {
          reject(new Error(detail || `Upload failed with status ${xhr.status}.`));
        }
      };

      xhr.ontimeout = () =>
        reject(new Error('Upload timed out while waiting for the backend to process the log file.'));

      xhr.onerror = () => {
        if (typeof navigator !== 'undefined' && !navigator.onLine) {
          reject(new Error('You appear to be offline. Check your connection and retry.'));
          return;
        }
        reject(
          new Error(
            'Unable to reach the LogWatch backend service. Check that the server is running or verify the file is under 5 MB.',
          ),
        );
      };

      const formData = new FormData();
      formData.append('file', file);
      xhr.send(formData);
    });
  },

  loadSampleDataset: () =>
    apiRequest<UploadResult>('/api/logs/load-sample', { method: 'POST' }),

  listLogFiles: () => apiRequest<{ files: LogFile[] }>('/api/logs/files'),

  deleteLogFile: (fileId: number) =>
    apiRequest<{ message: string }>(`/api/logs/files/${fileId}`, { method: 'DELETE' }),

  listLogs: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== '' && v !== undefined && v !== null) {
        qs.set(k, String(v));
      }
    });
    return apiRequest<{ items: LogEvent[]; total: number; page: number; page_size: number }>(
      `/api/logs?${qs.toString()}`,
    );
  },

  getLogDetail: (id: number) => apiRequest<LogEvent>(`/api/logs/${id}`),

  listAlerts: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v);
    });
    return apiRequest<{
      alerts: SecurityAlert[];
      summary: { total: number; critical: number; high: number; resolved: number };
    }>(`/api/alerts?${qs.toString()}`);
  },

  getAlertDetail: (id: number) =>
    apiRequest<{ alert: SecurityAlert; related_events: LogEvent[]; notes: IncidentNote[] }>(
      `/api/alerts/${id}`,
    ),

  updateAlertStatus: (id: number, status: AlertStatus) =>
    apiRequest<{ alert: SecurityAlert }>(`/api/alerts/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  addIncidentNote: (id: number, note: string) =>
    apiRequest<{ note: IncidentNote }>(`/api/alerts/${id}/notes`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),

  explainAlertWithAi: (id: number) =>
    apiRequest<{ explanation: AiExplanation }>(`/api/alerts/${id}/explain`, {
      method: 'POST',
    }),

  getReportSummary: () => apiRequest<ReportSummary>('/api/reports/summary'),

  exportReportCsv: async () => {
    const headers = new Headers();
    const token = await getFirebaseIdToken();
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    const res = await fetch('/api/reports/export', { headers });
    if (!res.ok) {
      throw new Error('Unable to export CSV report.');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'logwatch_security_report.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },

  getSettings: () => apiRequest<UserSettingsData>('/api/settings'),

  updateSettings: (payload: {
    name?: string;
    detection_thresholds?: UserSettingsData['detection_thresholds'];
    notification_preferences?: UserSettingsData['notification_preferences'];
  }) =>
    apiRequest<UserSettingsData>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
};
