export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type AlertStatus = 'Open' | 'Investigating' | 'Resolved';

export interface User {
  id: number;
  name: string;
  email: string;
  created_at: string;
}

export interface LogFile {
  id: number;
  filename: string;
  file_size: number;
  total_lines: number;
  processed_lines: number;
  skipped_lines: number;
  status: string;
  is_simulated: boolean;
  uploaded_at: string;
}

export interface LogEvent {
  id: number;
  log_file_id: number;
  timestamp: string | null;
  source_ip: string | null;
  username: string | null;
  event_type: string;
  log_level: string;
  severity: Severity;
  message: string;
  raw_log: string;
  is_simulated: boolean;
  created_at: string;
}

export interface SecurityAlert {
  id: number;
  detection_rule: string;
  source_ip: string | null;
  username: string | null;
  severity: Severity;
  description: string;
  recommendations: string[];
  related_event_ids: number[];
  matching_event_count: number;
  first_seen: string;
  last_seen: string;
  status: AlertStatus;
  is_simulated: boolean;
  created_at: string;
}

export interface IncidentNote {
  id: number;
  alert_id: number;
  note: string;
  created_at: string;
}

export interface DashboardStats {
  total_events: number;
  suspicious_events: number;
  critical_alerts: number;
  monitored_sources: number;
  severity_distribution: Record<Severity, number>;
  last_analysis_at: string | null;
  ingestion_status: string;
}

export interface ActivityPoint {
  time: string;
  total: number;
  suspicious: number;
}

export interface DetectionThresholds {
  failed_login_threshold: number;
  failed_login_window_minutes: number;
  brute_force_threshold: number;
  brute_force_window_minutes: number;
  suspicious_login_window_minutes: number;
  error_spike_threshold: number;
  error_spike_window_minutes: number;
  multi_account_threshold: number;
  multi_account_window_minutes: number;
  privilege_alert_enabled: boolean;
}

export interface NotificationPreferences {
  email_critical_alerts: boolean;
  digest_summary: boolean;
}

export interface UserSettingsData {
  user: User;
  detection_thresholds: DetectionThresholds;
  notification_preferences: NotificationPreferences;
  ai_configured: boolean;
}

export interface AiExplanation {
  what_happened: string;
  why_flagged: string;
  possible_risk: string;
  investigation_steps: string;
  preventive_steps: string;
}

export interface UploadResult {
  file_id: number;
  filename: string;
  total_lines: number;
  processed_lines: number;
  skipped_lines: number;
  alerts_generated: number;
  is_simulated: boolean;
}

export interface ReportSummary {
  total_events: number;
  suspicious_events: number;
  severity_distribution: Array<{ name: string; count: number }>;
  top_rules: Array<{ rule: string; count: number }>;
  top_ips: Array<{ ip: string; count: number }>;
  resolution_stats: Record<AlertStatus, number>;
  activity_series: ActivityPoint[];
}
