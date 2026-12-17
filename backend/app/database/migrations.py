"""Versioned database schema migrations for LogWatch.

Supports both zero-dependency SQLite (via sqlite3) and multi-dialect
SQLAlchemy engines (SQLite, PostgreSQL, MySQL 8).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Callable, List, Tuple


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


SQLITE_INITIAL_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS log_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    total_lines INTEGER NOT NULL DEFAULT 0,
    processed_lines INTEGER NOT NULL DEFAULT 0,
    skipped_lines INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'processed',
    is_simulated INTEGER NOT NULL DEFAULT 0,
    uploaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS log_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    log_file_id INTEGER NOT NULL REFERENCES log_files(id) ON DELETE CASCADE,
    timestamp TEXT,
    source_ip TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    log_level TEXT NOT NULL DEFAULT 'INFO',
    severity TEXT NOT NULL DEFAULT 'Low',
    message TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    detection_rule TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    recommendations TEXT NOT NULL DEFAULT '[]',
    related_event_ids TEXT NOT NULL DEFAULT '[]',
    matching_event_count INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    is_simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES security_alerts(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    detection_thresholds TEXT NOT NULL,
    notification_preferences TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

SQLITE_INDEXES_V1 = [
    "CREATE INDEX IF NOT EXISTS ix_log_events_user_time ON log_events(user_id, timestamp);",
    "CREATE INDEX IF NOT EXISTS ix_log_events_user_sev ON log_events(user_id, severity);",
    "CREATE INDEX IF NOT EXISTS ix_alerts_user_status ON security_alerts(user_id, status);",
]

SQLITE_INDEXES_V2 = [
    "CREATE INDEX IF NOT EXISTS ix_log_events_user_file ON log_events(user_id, log_file_id);",
    "CREATE INDEX IF NOT EXISTS ix_log_events_user_ip ON log_events(user_id, source_ip);",
    "CREATE INDEX IF NOT EXISTS ix_alerts_user_sev_status ON security_alerts(user_id, severity, status);",
    "CREATE INDEX IF NOT EXISTS ix_notes_alert_user ON incident_notes(alert_id, user_id);",
]


def _sqlite_m1(conn: sqlite3.Connection) -> None:
    conn.executescript(SQLITE_INITIAL_SQL)
    for stmt in SQLITE_INDEXES_V1:
        conn.execute(stmt)


def _sqlite_m2(conn: sqlite3.Connection) -> None:
    for stmt in SQLITE_INDEXES_V2:
        conn.execute(stmt)


SQLITE_MIGRATIONS: List[Tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "001_initial_schema", _sqlite_m1),
    (2, "002_analytics_and_lookup_indexes", _sqlite_m2),
]


def apply_sqlite_migrations(conn: sqlite3.Connection) -> int:
    """Apply pending schema migrations to a SQLite connection and return current version."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )
    applied = {
        row[0]
        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    for version, name, fn in SQLITE_MIGRATIONS:
        if version not in applied:
            fn(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (version, name, _utc_iso()),
            )
    conn.commit()
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0]) if row else 0


def apply_sqlalchemy_migrations(engine) -> int:
    """Record and apply idempotent index migrations across SQLAlchemy dialects."""
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    dialect = engine.dialect.name
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name VARCHAR(120) NOT NULL,
                    applied_at VARCHAR(64) NOT NULL
                )
                """
            )
        )
        applied = {
            row[0]
            for row in conn.execute(text("SELECT version FROM schema_migrations")).fetchall()
        }
        if 1 not in applied:
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (:v, :n, :t)"
                ),
                {"v": 1, "n": "001_initial_schema", "t": _utc_iso()},
            )
        if 2 not in applied:
            # Ensure composite lookup indexes exist safely across dialects
            existing_ev_idx = {idx["name"] for idx in inspector.get_indexes("log_events")}
            if "ix_log_events_user_file" not in existing_ev_idx:
                conn.execute(text("CREATE INDEX ix_log_events_user_file ON log_events (user_id, log_file_id)"))
            if "ix_log_events_user_ip" not in existing_ev_idx:
                conn.execute(text("CREATE INDEX ix_log_events_user_ip ON log_events (user_id, source_ip)"))

            existing_al_idx = {idx["name"] for idx in inspector.get_indexes("security_alerts")}
            if "ix_alerts_user_sev_status" not in existing_al_idx:
                conn.execute(
                    text("CREATE INDEX ix_alerts_user_sev_status ON security_alerts (user_id, severity, status)")
                )

            existing_note_idx = {idx["name"] for idx in inspector.get_indexes("incident_notes")}
            if "ix_notes_alert_user" not in existing_note_idx:
                conn.execute(text("CREATE INDEX ix_notes_alert_user ON incident_notes (alert_id, user_id)"))

            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (:v, :n, :t)"
                ),
                {"v": 2, "n": "002_analytics_and_lookup_indexes", "t": _utc_iso()},
            )
        ver = conn.execute(text("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")).scalar()
        return int(ver or 0)
