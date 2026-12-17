"""Zero-dependency Python 3.11 SQLite + Parser + Detection Engine bridge for LogWatch.

Executes the exact Python parsing and deterministic threat detection modules
against a parameterized SQLite database with strict user isolation.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.migrations import apply_sqlite_migrations  # noqa: E402
from app.detection.engine import merge_thresholds, run_detection_engine  # noqa: E402
from app.detection.rules import DEFAULT_THRESHOLDS  # noqa: E402
from app.parsers.log_parser import parse_log_content  # noqa: E402

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ALLOWED_STATUSES = {"Open", "Investigating", "Resolved"}
ALLOWED_EXTENSIONS = {".log", ".txt"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: Optional[datetime] = None) -> str:
    target = dt or _utc_now()
    return target.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def get_db_path() -> str:
    explicit = os.environ.get("LOGWATCH_SQLITE_PATH", "").strip()
    if explicit:
        path_obj = Path(explicit)
    else:
        db_url = os.environ.get("DATABASE_URL", "").strip()
        if db_url.startswith("sqlite:///"):
            raw = db_url.replace("sqlite:///", "", 1)
            path_obj = Path(raw) if Path(raw).is_absolute() else (BACKEND_DIR.parent / raw)
        else:
            path_obj = BACKEND_DIR.parent / "data" / "logwatch.db"
    path_obj.parent.mkdir(parents=True, exist_ok=True)
    return str(path_obj)


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path(), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def init_schema(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
        if row and int(row[0]) >= 2:
            return int(row[0])
    except sqlite3.OperationalError:
        pass
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return apply_sqlite_migrations(conn)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _jwt_secret() -> bytes:
    secret = os.environ.get("LOGWATCH_RUNTIME_JWT_SECRET") or os.environ.get("JWT_SECRET") or ""
    if not secret:
        raise RuntimeError("JWT secret is not configured.")
    return secret.encode("utf-8")


def create_jwt(user_id: int, expires_minutes: int = 1440) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    exp = int((_utc_now() + timedelta(minutes=expires_minutes)).timestamp())
    payload = _b64url_encode(json.dumps({"sub": str(user_id), "exp": exp}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_jwt(token: str) -> Optional[int]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(_utc_now().timestamp()):
            return None
        return int(payload["sub"])
    except Exception:
        return None


def _require_user(conn: sqlite3.Connection, token: Optional[str]) -> sqlite3.Row:
    if not token:
        raise PermissionError("Authentication required.")
    user_id = verify_jwt(token)
    if user_id is None:
        raise PermissionError("Invalid or expired session token.")
    user = conn.execute("SELECT id, name, email, password_hash, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        raise PermissionError("Authenticated user no longer exists.")
    return user


def _ensure_settings(conn: sqlite3.Connection, user_id: int) -> dict[str, Any]:
    row = conn.execute(
        "SELECT detection_thresholds, notification_preferences, updated_at FROM user_settings WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if not row:
        now = _utc_iso()
        thresholds = dict(DEFAULT_THRESHOLDS)
        prefs = {"email_critical_alerts": True, "digest_summary": False}
        conn.execute(
            "INSERT INTO user_settings (user_id, detection_thresholds, notification_preferences, updated_at) VALUES (?, ?, ?, ?)",
            (user_id, json.dumps(thresholds), json.dumps(prefs), now),
        )
        conn.commit()
        return {"detection_thresholds": thresholds, "notification_preferences": prefs, "updated_at": now}
    return {
        "detection_thresholds": merge_thresholds(json.loads(row["detection_thresholds"])),
        "notification_preferences": json.loads(row["notification_preferences"]),
        "updated_at": row["updated_at"],
    }


def _date_cutoff_iso(date_range: str) -> Optional[str]:
    now = _utc_now()
    if date_range == "24h":
        return _utc_iso(now - timedelta(hours=24))
    if date_range == "7d":
        return _utc_iso(now - timedelta(days=7))
    if date_range == "30d":
        return _utc_iso(now - timedelta(days=30))
    return None


def _sanitize_filename(filename: str) -> str:
    base = Path(filename or "upload.log").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    return cleaned[:180] or "upload.log"


def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "log_file_id": row["log_file_id"],
        "timestamp": row["timestamp"],
        "source_ip": row["source_ip"],
        "username": row["username"],
        "event_type": row["event_type"],
        "log_level": row["log_level"],
        "severity": row["severity"],
        "message": row["message"],
        "raw_log": row["raw_log"],
        "is_simulated": bool(row["is_simulated"]),
        "created_at": row["created_at"],
    }


def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "detection_rule": row["detection_rule"],
        "source_ip": row["source_ip"],
        "username": row["username"],
        "severity": row["severity"],
        "description": row["description"],
        "recommendations": json.loads(row["recommendations"] or "[]"),
        "related_event_ids": json.loads(row["related_event_ids"] or "[]"),
        "matching_event_count": row["matching_event_count"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "status": row["status"],
        "is_simulated": bool(row["is_simulated"]),
        "created_at": row["created_at"],
    }


def handle_action(action: str, payload: dict[str, Any], token: Optional[str] = None) -> tuple[int, dict[str, Any]]:
    if action == "parse_and_detect":
        filename = _sanitize_filename(str(payload.get("filename", "upload.log")))
        content = str(payload.get("content", ""))
        file_size = int(payload.get("file_size", len(content.encode("utf-8"))))
        thresholds = merge_thresholds(payload.get("thresholds") or DEFAULT_THRESHOLDS)

        ext = Path(filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            return 400, {"detail": "Only .log and .txt files are allowed."}
        if "\x00" in content:
            return 400, {"detail": "Binary content is not supported. Only plain-text .log and .txt files are allowed."}
        if not content.strip():
            return 400, {"detail": "Uploaded log file contains no readable lines."}
        if file_size > 5 * 1024 * 1024:
            return 413, {"detail": "File exceeds the 5 MB upload size limit."}

        parsed_events, total_lines, skipped_lines = parse_log_content(content, filename)
        now = _utc_iso()
        events_out: list[dict[str, Any]] = []
        detect_input: list[dict[str, Any]] = []
        for idx, ev in enumerate(parsed_events):
            ev_dict = {
                "timestamp": ev.timestamp,
                "source_ip": ev.source_ip,
                "username": ev.username,
                "event_type": ev.event_type,
                "log_level": ev.log_level,
                "severity": ev.severity,
                "message": ev.message,
                "raw_log": ev.raw_log,
            }
            events_out.append(ev_dict)
            detect_input.append(
                {
                    "id": idx,
                    "timestamp": ev.timestamp,
                    "created_at": now,
                    "source_ip": ev.source_ip,
                    "username": ev.username,
                    "event_type": ev.event_type,
                    "log_level": ev.log_level,
                    "severity": ev.severity,
                    "message": ev.message,
                }
            )

        detected = run_detection_engine(detect_input, thresholds)
        return 200, {
            "filename": filename,
            "total_lines": total_lines,
            "processed_lines": len(parsed_events),
            "skipped_lines": skipped_lines,
            "parsed_events": events_out,
            "detected_alerts": [a.to_dict() for a in detected],
        }

    conn = get_conn()
    try:
        migration_version = init_schema(conn)

        if action == "init_db":
            return 200, {"status": "ok", "dialect": "sqlite", "migration_version": migration_version}

        if action == "health":
            conn.execute("SELECT 1").fetchone()
            return 200, {"status": "ok", "database": "connected", "dialect": "sqlite", "migration_version": migration_version}

        if action == "register":
            name = str(payload.get("name", "")).strip()
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            if len(name) < 2:
                return 400, {"detail": "Full name must be at least 2 characters."}
            if not EMAIL_RE.match(email):
                return 400, {"detail": "Please provide a valid email address."}
            if len(password) < 8:
                return 400, {"detail": "Password must be at least 8 characters long."}
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                return 409, {"detail": "An account with this email already exists."}
            now = _utc_iso()
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (name, email, hash_password(password), now),
            )
            user_id = cur.lastrowid
            conn.commit()
            _ensure_settings(conn, user_id)
            jwt_token = create_jwt(user_id)
            return 201, {
                "access_token": jwt_token,
                "token_type": "bearer",
                "user": {"id": user_id, "name": name, "email": email, "created_at": now},
            }

        if action == "login":
            email = str(payload.get("email", "")).strip().lower()
            password = str(payload.get("password", ""))
            user = conn.execute(
                "SELECT id, name, email, password_hash, created_at FROM users WHERE email = ?",
                (email,),
            ).fetchone()
            if not user or not verify_password(password, user["password_hash"]):
                return 401, {"detail": "Invalid email or password."}
            jwt_token = create_jwt(user["id"])
            return 200, {
                "access_token": jwt_token,
                "token_type": "bearer",
                "user": {
                    "id": user["id"],
                    "name": user["name"],
                    "email": user["email"],
                    "created_at": user["created_at"],
                },
            }

        # Authenticated actions below
        user = _require_user(conn, token)
        uid = int(user["id"])

        if action == "me":
            return 200, {
                "id": uid,
                "name": user["name"],
                "email": user["email"],
                "created_at": user["created_at"],
                "access_token": create_jwt(uid),
            }

        if action == "change_password":
            curr_pw = str(payload.get("current_password", ""))
            new_pw = str(payload.get("new_password", ""))
            if not verify_password(curr_pw, user["password_hash"]):
                return 400, {"detail": "Current password is incorrect."}
            if len(new_pw) < 8:
                return 400, {"detail": "New password must be at least 8 characters long."}
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_pw), uid))
            conn.commit()
            return 200, {"message": "Password updated successfully."}

        if action in ("upload_log", "load_sample"):
            filename = _sanitize_filename(str(payload.get("filename", "upload.log")))
            content = str(payload.get("content", ""))
            file_size = int(payload.get("file_size", len(content.encode("utf-8"))))
            is_simulated = 1 if (action == "load_sample" or payload.get("is_simulated")) else 0

            ext = Path(filename).suffix.lower()
            if ext not in ALLOWED_EXTENSIONS:
                return 400, {"detail": "Only .log and .txt files are allowed."}
            if not content.strip():
                return 400, {"detail": "Uploaded log file contains no readable lines."}
            if file_size > 5 * 1024 * 1024:
                return 413, {"detail": "File exceeds the 5 MB upload size limit."}

            parsed_events, total_lines, skipped_lines = parse_log_content(content, filename)
            now = _utc_iso()
            cur = conn.execute(
                """
                INSERT INTO log_files
                (user_id, filename, file_size, total_lines, processed_lines, skipped_lines, status, is_simulated, uploaded_at)
                VALUES (?, ?, ?, ?, ?, ?, 'processed', ?, ?)
                """,
                (uid, filename, file_size, total_lines, len(parsed_events), skipped_lines, is_simulated, now),
            )
            file_id = cur.lastrowid

            inserted_events: list[dict[str, Any]] = []
            for ev in parsed_events:
                ev_cur = conn.execute(
                    """
                    INSERT INTO log_events
                    (user_id, log_file_id, timestamp, source_ip, username, event_type, log_level, severity, message, raw_log, is_simulated, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        uid,
                        file_id,
                        ev.timestamp,
                        ev.source_ip,
                        ev.username,
                        ev.event_type,
                        ev.log_level,
                        ev.severity,
                        ev.message,
                        ev.raw_log,
                        is_simulated,
                        now,
                    ),
                )
                inserted_events.append(
                    {
                        "id": ev_cur.lastrowid,
                        "timestamp": ev.timestamp,
                        "created_at": now,
                        "source_ip": ev.source_ip,
                        "username": ev.username,
                        "event_type": ev.event_type,
                        "log_level": ev.log_level,
                        "severity": ev.severity,
                        "message": ev.message,
                    }
                )

            settings = _ensure_settings(conn, uid)
            detected = run_detection_engine(inserted_events, settings["detection_thresholds"])
            existing_alert_keys = {
                (
                    r["detection_rule"],
                    r["source_ip"] or "",
                    r["username"] or "",
                    r["first_seen"],
                    r["last_seen"],
                )
                for r in conn.execute(
                    "SELECT detection_rule, source_ip, username, first_seen, last_seen FROM security_alerts WHERE user_id = ?",
                    (uid,),
                ).fetchall()
            }
            alerts_generated = 0
            for alert in detected:
                alert_key = (
                    alert.detection_rule,
                    alert.source_ip or "",
                    alert.username or "",
                    alert.first_seen,
                    alert.last_seen,
                )
                if alert_key in existing_alert_keys:
                    continue
                existing_alert_keys.add(alert_key)
                conn.execute(
                    """
                    INSERT INTO security_alerts
                    (user_id, detection_rule, source_ip, username, severity, description, recommendations,
                     related_event_ids, matching_event_count, first_seen, last_seen, status, is_simulated, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?)
                    """,
                    (
                        uid,
                        alert.detection_rule,
                        alert.source_ip,
                        alert.username,
                        alert.severity,
                        alert.description,
                        json.dumps(alert.recommendations),
                        json.dumps(alert.related_event_ids),
                        alert.matching_event_count,
                        alert.first_seen,
                        alert.last_seen,
                        is_simulated,
                        now,
                    ),
                )
                alerts_generated += 1

            conn.commit()
            return 201, {
                "file_id": file_id,
                "filename": filename,
                "total_lines": total_lines,
                "processed_lines": len(parsed_events),
                "skipped_lines": skipped_lines,
                "alerts_generated": alerts_generated,
                "is_simulated": bool(is_simulated),
            }

        if action == "list_files":
            rows = conn.execute(
                "SELECT * FROM log_files WHERE user_id = ? ORDER BY uploaded_at DESC, id DESC",
                (uid,),
            ).fetchall()
            return 200, {
                "files": [
                    {
                        "id": r["id"],
                        "filename": r["filename"],
                        "file_size": r["file_size"],
                        "total_lines": r["total_lines"],
                        "processed_lines": r["processed_lines"],
                        "skipped_lines": r["skipped_lines"],
                        "status": r["status"],
                        "is_simulated": bool(r["is_simulated"]),
                        "uploaded_at": r["uploaded_at"],
                    }
                    for r in rows
                ]
            }

        if action == "delete_file":
            file_id = int(payload.get("file_id", 0))
            row = conn.execute("SELECT id FROM log_files WHERE id = ? AND user_id = ?", (file_id, uid)).fetchone()
            if not row:
                return 404, {"detail": "Log file not found."}
            # Remove alerts whose related_event_ids belong exclusively to this file
            event_ids = {
                r["id"]
                for r in conn.execute("SELECT id FROM log_events WHERE log_file_id = ? AND user_id = ?", (file_id, uid)).fetchall()
            }
            if event_ids:
                user_alerts = conn.execute("SELECT id, related_event_ids FROM security_alerts WHERE user_id = ?", (uid,)).fetchall()
                for al in user_alerts:
                    rel = json.loads(al["related_event_ids"] or "[]")
                    if rel and all(eid in event_ids for eid in rel):
                        conn.execute("DELETE FROM security_alerts WHERE id = ? AND user_id = ?", (al["id"], uid))
            conn.execute("DELETE FROM log_files WHERE id = ? AND user_id = ?", (file_id, uid))
            conn.commit()
            return 200, {"message": "Log file deleted."}

        if action == "list_logs":
            where = ["user_id = ?"]
            params: list[Any] = [uid]
            if payload.get("search"):
                term = f"%{str(payload['search']).strip()}%"
                where.append("(message LIKE ? OR raw_log LIKE ?)")
                params.extend([term, term])
            if payload.get("event_type"):
                where.append("event_type = ?")
                params.append(str(payload["event_type"]))
            if payload.get("severity"):
                where.append("severity = ?")
                params.append(str(payload["severity"]))
            if payload.get("source_ip"):
                where.append("source_ip LIKE ?")
                params.append(f"%{str(payload['source_ip']).strip()}%")
            if payload.get("username"):
                where.append("username LIKE ?")
                params.append(f"%{str(payload['username']).strip()}%")
            if payload.get("date_from"):
                where.append("COALESCE(timestamp, created_at) >= ?")
                params.append(str(payload["date_from"]))
            if payload.get("date_to"):
                where.append("COALESCE(timestamp, created_at) <= ?")
                params.append(str(payload["date_to"]))

            where_sql = " AND ".join(where)
            sort_dir = "ASC" if str(payload.get("sort_order", "desc")).lower() == "asc" else "DESC"
            page = max(1, int(payload.get("page", 1)))
            page_size = min(100, max(1, int(payload.get("page_size", 25))))
            offset = (page - 1) * page_size

            total = conn.execute(f"SELECT COUNT(*) AS cnt FROM log_events WHERE {where_sql}", params).fetchone()["cnt"]
            rows = conn.execute(
                f"""
                SELECT * FROM log_events
                WHERE {where_sql}
                ORDER BY COALESCE(timestamp, created_at) {sort_dir}, id {sort_dir}
                LIMIT ? OFFSET ?
                """,
                [*params, page_size, offset],
            ).fetchall()
            return 200, {
                "items": [_row_to_event(r) for r in rows],
                "total": total,
                "page": page,
                "page_size": page_size,
            }

        if action == "get_log":
            event_id = int(payload.get("event_id", 0))
            row = conn.execute("SELECT * FROM log_events WHERE id = ? AND user_id = ?", (event_id, uid)).fetchone()
            if not row:
                return 404, {"detail": "Log event not found."}
            return 200, _row_to_event(row)

        if action == "dashboard_stats":
            cutoff = _date_cutoff_iso(str(payload.get("date_range", "all")))
            ev_where = "user_id = ?" + (" AND COALESCE(timestamp, created_at) >= ?" if cutoff else "")
            ev_params: list[Any] = [uid, cutoff] if cutoff else [uid]
            al_where = "user_id = ?" + (" AND last_seen >= ?" if cutoff else "")
            al_params: list[Any] = [uid, cutoff] if cutoff else [uid]

            total_events = conn.execute(f"SELECT COUNT(*) AS c FROM log_events WHERE {ev_where}", ev_params).fetchone()["c"]
            suspicious_events = conn.execute(
                f"SELECT COUNT(*) AS c FROM log_events WHERE {ev_where} AND severity IN ('Critical', 'High', 'Medium')",
                ev_params,
            ).fetchone()["c"]
            critical_alerts = conn.execute(
                f"SELECT COUNT(*) AS c FROM security_alerts WHERE {al_where} AND severity = 'Critical' AND status != 'Resolved'",
                al_params,
            ).fetchone()["c"]
            monitored_sources = conn.execute("SELECT COUNT(*) AS c FROM log_files WHERE user_id = ?", (uid,)).fetchone()["c"]
            last_file = conn.execute(
                "SELECT uploaded_at FROM log_files WHERE user_id = ? ORDER BY uploaded_at DESC, id DESC LIMIT 1",
                (uid,),
            ).fetchone()

            sev_dist = {}
            for sev in ("Critical", "High", "Medium", "Low"):
                sev_dist[sev] = conn.execute(
                    f"SELECT COUNT(*) AS c FROM security_alerts WHERE {al_where} AND severity = ?",
                    [*al_params, sev],
                ).fetchone()["c"]

            return 200, {
                "total_events": total_events,
                "suspicious_events": suspicious_events,
                "critical_alerts": critical_alerts,
                "monitored_sources": monitored_sources,
                "severity_distribution": sev_dist,
                "last_analysis_at": last_file["uploaded_at"] if last_file else None,
                "ingestion_status": "Operational" if monitored_sources > 0 else "Awaiting Logs",
            }

        if action == "dashboard_activity":
            cutoff = _date_cutoff_iso(str(payload.get("date_range", "all")))
            if cutoff:
                rows = conn.execute(
                    "SELECT timestamp, created_at, severity FROM log_events WHERE user_id = ? AND COALESCE(timestamp, created_at) >= ?",
                    (uid, cutoff),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT timestamp, created_at, severity FROM log_events WHERE user_id = ?",
                    (uid,),
                ).fetchall()
            buckets: dict[str, dict[str, Any]] = {}
            for r in rows:
                ts_str = r["timestamp"] or r["created_at"]
                # Group by YYYY-MM-DD HH:00
                key = str(ts_str)[:13].replace("T", " ") + ":00"
                if key not in buckets:
                    buckets[key] = {"time": key, "total": 0, "suspicious": 0}
                buckets[key]["total"] += 1
                if r["severity"] in ("Critical", "High", "Medium"):
                    buckets[key]["suspicious"] += 1
            return 200, {"series": sorted(buckets.values(), key=lambda x: x["time"])}

        if action == "dashboard_recent_events":
            rows = conn.execute(
                """
                SELECT * FROM log_events
                WHERE user_id = ?
                ORDER BY COALESCE(timestamp, created_at) DESC, id DESC
                LIMIT 8
                """,
                (uid,),
            ).fetchall()
            return 200, {"events": [_row_to_event(r) for r in rows]}

        if action == "list_alerts":
            where = ["user_id = ?"]
            params = [uid]
            if payload.get("severity"):
                where.append("severity = ?")
                params.append(str(payload["severity"]))
            if payload.get("status"):
                where.append("status = ?")
                params.append(str(payload["status"]))
            if payload.get("detection_rule"):
                where.append("detection_rule = ?")
                params.append(str(payload["detection_rule"]))
            if payload.get("source_ip"):
                where.append("source_ip LIKE ?")
                params.append(f"%{str(payload['source_ip']).strip()}%")
            if payload.get("date_range"):
                cutoff = _date_cutoff_iso(str(payload["date_range"]))
                if cutoff:
                    where.append("last_seen >= ?")
                    params.append(cutoff)
            if payload.get("search"):
                term = f"%{str(payload['search']).strip()}%"
                where.append("(description LIKE ? OR detection_rule LIKE ? OR COALESCE(username, '') LIKE ?)")
                params.extend([term, term, term])

            rows = conn.execute(
                f"SELECT * FROM security_alerts WHERE {' AND '.join(where)} ORDER BY last_seen DESC, id DESC",
                params,
            ).fetchall()
            total = conn.execute("SELECT COUNT(*) AS c FROM security_alerts WHERE user_id = ?", (uid,)).fetchone()["c"]
            critical = conn.execute("SELECT COUNT(*) AS c FROM security_alerts WHERE user_id = ? AND severity = 'Critical'", (uid,)).fetchone()["c"]
            high = conn.execute("SELECT COUNT(*) AS c FROM security_alerts WHERE user_id = ? AND severity = 'High'", (uid,)).fetchone()["c"]
            resolved = conn.execute("SELECT COUNT(*) AS c FROM security_alerts WHERE user_id = ? AND status = 'Resolved'", (uid,)).fetchone()["c"]
            return 200, {
                "alerts": [_row_to_alert(r) for r in rows],
                "summary": {"total": total, "critical": critical, "high": high, "resolved": resolved},
            }

        if action == "get_alert":
            alert_id = int(payload.get("alert_id", 0))
            row = conn.execute("SELECT * FROM security_alerts WHERE id = ? AND user_id = ?", (alert_id, uid)).fetchone()
            if not row:
                return 404, {"detail": "Security alert not found."}
            alert = _row_to_alert(row)
            rel_ids = [int(i) for i in alert["related_event_ids"] if isinstance(i, int)]
            related_events = []
            if rel_ids:
                placeholders = ",".join("?" for _ in rel_ids)
                ev_rows = conn.execute(
                    f"SELECT * FROM log_events WHERE user_id = ? AND id IN ({placeholders}) ORDER BY COALESCE(timestamp, created_at) ASC",
                    [uid, *rel_ids],
                ).fetchall()
                related_events = [_row_to_event(r) for r in ev_rows]
            note_rows = conn.execute(
                "SELECT id, alert_id, note, created_at FROM incident_notes WHERE alert_id = ? AND user_id = ? ORDER BY created_at DESC, id DESC",
                (alert_id, uid),
            ).fetchall()
            notes = [{"id": n["id"], "alert_id": n["alert_id"], "note": n["note"], "created_at": n["created_at"]} for n in note_rows]
            return 200, {"alert": alert, "related_events": related_events, "notes": notes}

        if action == "update_alert_status":
            alert_id = int(payload.get("alert_id", 0))
            new_status = str(payload.get("status", ""))
            if new_status not in ALLOWED_STATUSES:
                return 400, {"detail": "Status must be Open, Investigating, or Resolved."}
            row = conn.execute("SELECT * FROM security_alerts WHERE id = ? AND user_id = ?", (alert_id, uid)).fetchone()
            if not row:
                return 404, {"detail": "Security alert not found."}
            conn.execute("UPDATE security_alerts SET status = ? WHERE id = ? AND user_id = ?", (new_status, alert_id, uid))
            conn.commit()
            updated = conn.execute("SELECT * FROM security_alerts WHERE id = ? AND user_id = ?", (alert_id, uid)).fetchone()
            return 200, {"alert": _row_to_alert(updated)}

        if action == "add_alert_note":
            alert_id = int(payload.get("alert_id", 0))
            note_text = str(payload.get("note", "")).strip()
            if not note_text:
                return 400, {"detail": "Note cannot be empty."}
            row = conn.execute("SELECT id FROM security_alerts WHERE id = ? AND user_id = ?", (alert_id, uid)).fetchone()
            if not row:
                return 404, {"detail": "Security alert not found."}
            now = _utc_iso()
            cur = conn.execute(
                "INSERT INTO incident_notes (alert_id, user_id, note, created_at) VALUES (?, ?, ?, ?)",
                (alert_id, uid, note_text, now),
            )
            conn.commit()
            return 201, {"note": {"id": cur.lastrowid, "alert_id": alert_id, "note": note_text, "created_at": now}}

        if action == "reports_summary":
            total_events = conn.execute("SELECT COUNT(*) AS c FROM log_events WHERE user_id = ?", (uid,)).fetchone()["c"]
            suspicious_events = conn.execute(
                "SELECT COUNT(*) AS c FROM log_events WHERE user_id = ? AND severity IN ('Critical', 'High', 'Medium')",
                (uid,),
            ).fetchone()["c"]
            alerts = conn.execute("SELECT * FROM security_alerts WHERE user_id = ?", (uid,)).fetchall()

            sev_counts = {s: 0 for s in ("Critical", "High", "Medium", "Low")}
            rule_counts: dict[str, int] = {}
            status_counts = {"Open": 0, "Investigating": 0, "Resolved": 0}
            for a in alerts:
                sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1
                rule_counts[a["detection_rule"]] = rule_counts.get(a["detection_rule"], 0) + 1
                status_counts[a["status"]] = status_counts.get(a["status"], 0) + 1

            ip_rows = conn.execute(
                """
                SELECT source_ip, COUNT(*) AS cnt FROM log_events
                WHERE user_id = ? AND source_ip IS NOT NULL AND severity IN ('Critical', 'High', 'Medium')
                GROUP BY source_ip ORDER BY cnt DESC LIMIT 8
                """,
                (uid,),
            ).fetchall()

            ev_rows = conn.execute("SELECT timestamp, created_at, severity FROM log_events WHERE user_id = ?", (uid,)).fetchall()
            activity: dict[str, dict[str, Any]] = {}
            for r in ev_rows:
                key = str(r["timestamp"] or r["created_at"])[:13].replace("T", " ") + ":00"
                if key not in activity:
                    activity[key] = {"time": key, "total": 0, "suspicious": 0}
                activity[key]["total"] += 1
                if r["severity"] in ("Critical", "High", "Medium"):
                    activity[key]["suspicious"] += 1

            return 200, {
                "total_events": total_events,
                "suspicious_events": suspicious_events,
                "severity_distribution": [{"name": k, "count": v} for k, v in sev_counts.items()],
                "top_rules": [{"rule": k, "count": v} for k, v in sorted(rule_counts.items(), key=lambda x: -x[1])],
                "top_ips": [{"ip": r["source_ip"], "count": r["cnt"]} for r in ip_rows],
                "resolution_stats": status_counts,
                "activity_series": sorted(activity.values(), key=lambda x: x["time"]),
            }

        if action == "reports_export":
            alerts = conn.execute("SELECT * FROM security_alerts WHERE user_id = ? ORDER BY last_seen DESC", (uid,)).fetchall()
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["ID", "Detection Rule", "Severity", "Status", "Source IP", "Username", "Matches", "First Seen", "Last Seen", "Simulated", "Description"]
            )
            for a in alerts:
                writer.writerow([
                    a["id"], a["detection_rule"], a["severity"], a["status"],
                    a["source_ip"] or "", a["username"] or "", a["matching_event_count"],
                    a["first_seen"], a["last_seen"],
                    "Yes" if a["is_simulated"] else "No", a["description"],
                ])
            return 200, {"csv": buf.getvalue()}

        if action == "get_settings":
            settings = _ensure_settings(conn, uid)
            return 200, {
                "user": {"id": uid, "name": user["name"], "email": user["email"], "created_at": user["created_at"]},
                "detection_thresholds": settings["detection_thresholds"],
                "notification_preferences": settings["notification_preferences"],
            }

        if action == "update_settings":
            settings = _ensure_settings(conn, uid)
            new_name = str(payload.get("name", user["name"])).strip()
            if len(new_name) < 2:
                return 400, {"detail": "Name must be at least 2 characters."}
            thresholds = merge_thresholds(payload.get("detection_thresholds") or settings["detection_thresholds"])
            prefs = payload.get("notification_preferences") or settings["notification_preferences"]
            now = _utc_iso()
            conn.execute("UPDATE users SET name = ? WHERE id = ?", (new_name, uid))
            conn.execute(
                "UPDATE user_settings SET detection_thresholds = ?, notification_preferences = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(thresholds), json.dumps(prefs), now, uid),
            )
            conn.commit()
            return 200, {
                "user": {"id": uid, "name": new_name, "email": user["email"], "created_at": user["created_at"]},
                "detection_thresholds": thresholds,
                "notification_preferences": prefs,
            }

        return 400, {"detail": f"Unknown action: {action}"}
    except PermissionError as exc:
        return 401, {"detail": str(exc)}
    finally:
        conn.close()


def main() -> None:
    raw = sys.stdin.read()
    req = json.loads(raw) if raw.strip() else {}
    status_code, body = handle_action(
        action=str(req.get("action", "")),
        payload=req.get("payload") or {},
        token=req.get("token"),
    )
    sys.stdout.write(json.dumps({"status": status_code, "body": body}))


if __name__ == "__main__":
    main()
