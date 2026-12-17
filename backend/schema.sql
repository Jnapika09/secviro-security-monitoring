-- LogWatch MySQL 8 Database Schema
CREATE DATABASE IF NOT EXISTS logwatch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE logwatch;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS log_files (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  filename VARCHAR(255) NOT NULL,
  file_size INT NOT NULL,
  total_lines INT NOT NULL DEFAULT 0,
  processed_lines INT NOT NULL DEFAULT 0,
  skipped_lines INT NOT NULL DEFAULT 0,
  status VARCHAR(40) NOT NULL DEFAULT 'processed',
  is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
  uploaded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_log_files_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  INDEX ix_log_files_user_id (user_id)
);

CREATE TABLE IF NOT EXISTS log_events (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  log_file_id INT NOT NULL,
  timestamp DATETIME NULL,
  source_ip VARCHAR(64) NULL,
  username VARCHAR(120) NULL,
  event_type VARCHAR(80) NOT NULL,
  log_level VARCHAR(32) NOT NULL DEFAULT 'INFO',
  severity VARCHAR(20) NOT NULL DEFAULT 'Low',
  message TEXT NOT NULL,
  raw_log TEXT NOT NULL,
  is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_log_events_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_log_events_file FOREIGN KEY (log_file_id) REFERENCES log_files(id) ON DELETE CASCADE,
  INDEX ix_log_events_user_time (user_id, timestamp),
  INDEX ix_log_events_user_severity (user_id, severity),
  INDEX ix_log_events_ip (source_ip)
);

CREATE TABLE IF NOT EXISTS security_alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  detection_rule VARCHAR(140) NOT NULL,
  source_ip VARCHAR(64) NULL,
  username VARCHAR(255) NULL,
  severity VARCHAR(20) NOT NULL,
  description TEXT NOT NULL,
  recommendations JSON NOT NULL,
  related_event_ids JSON NOT NULL,
  matching_event_count INT NOT NULL DEFAULT 0,
  first_seen DATETIME NOT NULL,
  last_seen DATETIME NOT NULL,
  status VARCHAR(30) NOT NULL DEFAULT 'Open',
  is_simulated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alerts_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  INDEX ix_alerts_user_status (user_id, status),
  INDEX ix_alerts_severity (severity)
);

CREATE TABLE IF NOT EXISTS incident_notes (
  id INT AUTO_INCREMENT PRIMARY KEY,
  alert_id INT NOT NULL,
  user_id INT NOT NULL,
  note TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_notes_alert FOREIGN KEY (alert_id) REFERENCES security_alerts(id) ON DELETE CASCADE,
  CONSTRAINT fk_notes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_settings (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL UNIQUE,
  detection_thresholds JSON NOT NULL,
  notification_preferences JSON NOT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_settings_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
