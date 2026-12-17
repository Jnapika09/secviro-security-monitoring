"""LogWatch Python log parsing engine.

Supports multiple common log formats via modular parser functions and
preserves unparseable lines as unstructured events without inventing data.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

# Standard app log: 2026-12-17 10:20:30 INFO User admin logged in from 192.168.1.10
STANDARD_LOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<level>DEBUG|INFO|NOTICE|WARN|WARNING|ERR|ERROR|CRIT|CRITICAL|ALERT|EMERG|FATAL)\s+"
    r"(?P<message>.+)$",
    re.IGNORECASE,
)

# Syslog / auth.log style: Dec 17 10:22:10 host sshd[4821]: Failed password for admin from 203.0.113.10
SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[^:\s]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

# Key-Value style: timestamp=... level=... user=... ip=... msg="..."
KV_PAIR_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')

USER_PATTERNS = [
    re.compile(r"\bfor\s+(?:invalid\s+user|user)\s+([a-zA-Z0-9_.-]{1,64})\b", re.IGNORECASE),
    re.compile(r"\buser[=:]\s*['\"]?([a-zA-Z0-9_.-]{1,64})['\"]?", re.IGNORECASE),
    re.compile(r"\buser\s+([a-zA-Z0-9_.-]{1,64})\b", re.IGNORECASE),
    re.compile(r"\bfor\s+([a-zA-Z0-9_.-]{1,64})\b", re.IGNORECASE),
    re.compile(r"\baccount\s+([a-zA-Z0-9_.-]{1,64})\b", re.IGNORECASE),
    re.compile(r"\bsudo:\s*([a-zA-Z0-9_.-]{1,64})\s*:", re.IGNORECASE),
]

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class ParsedLogEvent:
    timestamp: Optional[str]
    source_ip: Optional[str]
    username: Optional[str]
    event_type: str
    log_level: str
    severity: str
    message: str
    source_filename: str
    raw_log: str
    is_structured: bool

    def to_dict(self) -> dict:
        return asdict(self)


def _normalize_timestamp(raw_ts: str) -> Optional[str]:
    if not raw_ts:
        return None
    cleaned = raw_ts.strip().replace("T", " ")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1]
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(cleaned[:26], fmt)
            return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


def _extract_ip(text: str) -> Optional[str]:
    match = IPV4_RE.search(text)
    return match.group(0) if match else None


def _extract_username(text: str) -> Optional[str]:
    stop_words = {"from", "to", "in", "on", "at", "with", "failed", "logged", "invalid", "unknown", "user", "session"}
    for pattern in USER_PATTERNS:
        match = pattern.search(text)
        if match:
            candidate = match.group(1)
            if candidate.lower() not in stop_words:
                return candidate
    return None


def _classify_event_and_severity(level: str, message: str) -> tuple[str, str]:
    lvl = level.upper()
    msg_lower = message.lower()

    if any(k in msg_lower for k in ("privilege escalation", "escalat", "root shell", "setuid", "uid=0")):
        return "privilege_escalation", "Critical"

    if any(k in msg_lower for k in ("permission changed", "permissions changed", "role changed", "granted admin", "chmod", "chown", "sudoers", "added to group", "role updated")):
        return "privilege_change", "High"

    if any(k in msg_lower for k in ("unauthorized", "access denied", "forbidden", "invalid token", "403", "blocked access")):
        return "unauthorized_access", "High"

    if any(k in msg_lower for k in ("failed login", "authentication failed", "invalid password", "failed password", "login failed", "bad password", "auth failure", "invalid credentials")):
        return "login_failed", "Medium" if lvl in ("WARN", "WARNING") else "High"

    if any(k in msg_lower for k in ("logged in", "login succeeded", "accepted password", "authentication succeeded", "session opened", "signed in")):
        if "admin" in msg_lower or "root" in msg_lower:
            return "admin_access", "Medium"
        return "login_success", "Low"

    if any(k in msg_lower for k in ("logged out", "session closed", "signed out")):
        return "logout", "Low"

    if any(k in msg_lower for k in ("sudo", "admin action", "administrator", "superuser")):
        return "admin_access", "Medium"

    if lvl in ("CRIT", "CRITICAL", "FATAL", "ALERT", "EMERG"):
        return "application_error", "Critical"

    if lvl in ("ERR", "ERROR"):
        return "application_error", "High"

    if lvl in ("WARN", "WARNING"):
        return "system_warning", "Medium"

    return "system_event", "Low"


def parse_standard_app_log(line: str, source_filename: str) -> Optional[ParsedLogEvent]:
    match = STANDARD_LOG_RE.match(line)
    if not match:
        return None
    ts = _normalize_timestamp(match.group("timestamp"))
    level = match.group("level").upper()
    if level == "WARN":
        level = "WARNING"
    elif level == "ERR":
        level = "ERROR"
    elif level == "CRIT":
        level = "CRITICAL"
    message = match.group("message").strip()
    event_type, severity = _classify_event_and_severity(level, message)
    return ParsedLogEvent(
        timestamp=ts,
        source_ip=_extract_ip(message),
        username=_extract_username(message),
        event_type=event_type,
        log_level=level,
        severity=severity,
        message=message,
        source_filename=source_filename,
        raw_log=line,
        is_structured=True,
    )


def parse_syslog_auth_log(line: str, source_filename: str) -> Optional[ParsedLogEvent]:
    match = SYSLOG_RE.match(line)
    if not match:
        return None
    month = MONTH_MAP[match.group("month")]
    day = int(match.group("day"))
    time_part = match.group("time")
    year = datetime.now(timezone.utc).year
    ts = _normalize_timestamp(f"{year:04d}-{month:02d}-{day:02d} {time_part}")
    message = f"{match.group('process')}: {match.group('message').strip()}"
    msg_lower = message.lower()
    level = "INFO"
    if any(w in msg_lower for w in ("error", "fail", "invalid", "denied", "unauthorized")):
        level = "WARNING" if "failed" in msg_lower else "ERROR"
    event_type, severity = _classify_event_and_severity(level, message)
    return ParsedLogEvent(
        timestamp=ts,
        source_ip=_extract_ip(message),
        username=_extract_username(message),
        event_type=event_type,
        log_level=level,
        severity=severity,
        message=message,
        source_filename=source_filename,
        raw_log=line,
        is_structured=True,
    )


def parse_json_log(line: str, source_filename: str) -> Optional[ParsedLogEvent]:
    if not (line.startswith("{") and line.endswith("}")):
        return None
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    raw_ts = str(payload.get("timestamp") or payload.get("time") or payload.get("ts") or "")
    ts = _normalize_timestamp(raw_ts) if raw_ts else None
    level = str(payload.get("level") or payload.get("log_level") or payload.get("severity") or "INFO").upper()
    message = str(payload.get("message") or payload.get("msg") or payload.get("event") or line)
    source_ip = payload.get("source_ip") or payload.get("ip") or payload.get("client_ip") or _extract_ip(message)
    username = payload.get("username") or payload.get("user") or _extract_username(message)
    event_type, severity = _classify_event_and_severity(level, message)
    return ParsedLogEvent(
        timestamp=ts,
        source_ip=str(source_ip) if source_ip else None,
        username=str(username) if username else None,
        event_type=event_type,
        log_level=level,
        severity=severity,
        message=message,
        source_filename=source_filename,
        raw_log=line,
        is_structured=True,
    )


def parse_key_value_log(line: str, source_filename: str) -> Optional[ParsedLogEvent]:
    pairs = {m.group(1).lower(): (m.group(3) if m.group(3) is not None else m.group(2)) for m in KV_PAIR_RE.finditer(line)}
    if len(pairs) < 2 or not any(k in pairs for k in ("msg", "message", "event", "level", "timestamp", "ts")):
        return None
    ts = _normalize_timestamp(pairs.get("timestamp") or pairs.get("ts") or pairs.get("time") or "")
    level = (pairs.get("level") or pairs.get("severity") or "INFO").upper()
    message = pairs.get("message") or pairs.get("msg") or pairs.get("event") or line
    source_ip = pairs.get("ip") or pairs.get("source_ip") or _extract_ip(message)
    username = pairs.get("user") or pairs.get("username") or _extract_username(message)
    event_type, severity = _classify_event_and_severity(level, message)
    return ParsedLogEvent(
        timestamp=ts,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        log_level=level,
        severity=severity,
        message=message,
        source_filename=source_filename,
        raw_log=line,
        is_structured=True,
    )


def parse_unstructured_log(line: str, source_filename: str) -> ParsedLogEvent:
    """Preserve unparseable lines as unstructured events without inventing fields."""
    return ParsedLogEvent(
        timestamp=None,
        source_ip=_extract_ip(line),
        username=None,
        event_type="unstructured",
        log_level="UNKNOWN",
        severity="Low",
        message=line,
        source_filename=source_filename,
        raw_log=line,
        is_structured=False,
    )


def parse_log_line(raw_line: str, source_filename: str = "uploaded.log") -> Optional[ParsedLogEvent]:
    line = raw_line.strip()
    if not line:
        return None
    for parser in (
        parse_standard_app_log,
        parse_json_log,
        parse_syslog_auth_log,
        parse_key_value_log,
    ):
        parsed = parser(line, source_filename)
        if parsed is not None:
            return parsed
    return parse_unstructured_log(line, source_filename)


def parse_log_content(content: str, source_filename: str = "uploaded.log") -> tuple[list[ParsedLogEvent], int, int]:
    """Parse multi-line log text. Returns (events, total_lines, skipped_blank_lines)."""
    lines = content.splitlines()
    events: list[ParsedLogEvent] = []
    skipped = 0
    for raw in lines:
        if not raw.strip():
            skipped += 1
            continue
        event = parse_log_line(raw, source_filename)
        if event is not None:
            events.append(event)
        else:
            skipped += 1
    return events, len(lines), skipped
