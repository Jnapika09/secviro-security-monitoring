from __future__ import annotations

import csv
import io
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.database.session import get_db
from app.detection.engine import merge_thresholds, run_detection_engine
from app.detection.rules import DEFAULT_THRESHOLDS
from app.models.models import IncidentNote, LogEvent, LogFile, SecurityAlert, User, UserSettings
from app.parsers.log_parser import parse_log_content
from app.schemas.schemas import (
    AlertStatusUpdate,
    AuthResponse,
    ChangePasswordRequest,
    IncidentNoteCreate,
    LoginRequest,
    RegisterRequest,
    SettingsUpdate,
    UserOut,
)
from app.services.gemini_service import explain_incident_with_gemini

router = APIRouter(prefix="/api")
security = HTTPBearer(auto_error=False)

ALLOWED_EXTENSIONS = {".log", ".txt"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _sanitize_filename(filename: str) -> str:
    base = Path(filename or "upload.log").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    return cleaned[:180] or "upload.log"


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = decode_access_token(credentials.credentials)
    if not payload or not payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    user = db.query(User).filter(User.id == int(payload["sub"])).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


def _get_or_create_settings(db: Session, user_id: int) -> UserSettings:
    record = db.query(UserSettings).filter(UserSettings.user_id == user_id).first()
    if not record:
        record = UserSettings(
            user_id=user_id,
            detection_thresholds=dict(DEFAULT_THRESHOLDS),
            notification_preferences={"email_critical_alerts": True, "digest_summary": False},
        )
        db.add(record)
        db.commit()
        db.refresh(record)
    return record


def _date_cutoff(range_key: str) -> Optional[datetime]:
    now = datetime.now(timezone.utc)
    if range_key == "24h":
        return now - timedelta(hours=24)
    if range_key == "7d":
        return now - timedelta(days=7)
    if range_key == "30d":
        return now - timedelta(days=30)
    return None


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    from sqlalchemy import text
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected", "dialect": db.bind.dialect.name if db.bind else "unknown"}


@router.post("/auth/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters long.")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user = User(name=payload.name.strip(), email=email, password_hash=hash_password(payload.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    _get_or_create_settings(db, user.id)
    token = create_access_token(user.id)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/auth/login", response_model=AuthResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    token = create_access_token(user.id)
    return AuthResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"message": "Password updated successfully."}


def _ingest_log_text(
    db: Session,
    user: User,
    filename: str,
    raw_bytes: bytes,
    is_simulated: bool = False,
) -> dict:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")

    parsed_events, total_lines, skipped_lines = parse_log_content(text, filename)
    log_file = LogFile(
        user_id=user.id,
        filename=filename,
        file_size=len(raw_bytes),
        total_lines=total_lines,
        processed_lines=len(parsed_events),
        skipped_lines=skipped_lines,
        status="processed",
        is_simulated=is_simulated,
    )
    db.add(log_file)
    db.commit()
    db.refresh(log_file)

    created_events: list[LogEvent] = []
    for ev in parsed_events:
        dt = None
        if ev.timestamp:
            dt = datetime.fromisoformat(ev.timestamp.replace("Z", "+00:00"))
        row = LogEvent(
            user_id=user.id,
            log_file_id=log_file.id,
            timestamp=dt,
            source_ip=ev.source_ip,
            username=ev.username,
            event_type=ev.event_type,
            log_level=ev.log_level,
            severity=ev.severity,
            message=ev.message,
            raw_log=ev.raw_log,
            is_simulated=is_simulated,
        )
        db.add(row)
        created_events.append(row)
    db.commit()
    for row in created_events:
        db.refresh(row)

    settings_row = _get_or_create_settings(db, user.id)
    thresholds = merge_thresholds(settings_row.detection_thresholds)
    event_dicts = [
        {
            "id": e.id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "created_at": e.created_at.isoformat(),
            "source_ip": e.source_ip,
            "username": e.username,
            "event_type": e.event_type,
            "log_level": e.log_level,
            "severity": e.severity,
            "message": e.message,
        }
        for e in created_events
    ]
    detected = run_detection_engine(event_dicts, thresholds)

    new_alerts = 0
    for alert in detected:
        first_dt = datetime.fromisoformat(alert.first_seen.replace("Z", "+00:00"))
        last_dt = datetime.fromisoformat(alert.last_seen.replace("Z", "+00:00"))
        existing = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.user_id == user.id,
                SecurityAlert.detection_rule == alert.detection_rule,
                SecurityAlert.source_ip == alert.source_ip,
                SecurityAlert.username == alert.username,
                SecurityAlert.first_seen == first_dt,
                SecurityAlert.last_seen == last_dt,
            )
            .first()
        )
        if existing:
            continue
        db.add(
            SecurityAlert(
                user_id=user.id,
                detection_rule=alert.detection_rule,
                source_ip=alert.source_ip,
                username=alert.username,
                severity=alert.severity,
                description=alert.description,
                recommendations=alert.recommendations,
                related_event_ids=alert.related_event_ids,
                matching_event_count=alert.matching_event_count,
                first_seen=first_dt,
                last_seen=last_dt,
                status="Open",
                is_simulated=is_simulated,
            )
        )
        new_alerts += 1
    db.commit()

    return {
        "file_id": log_file.id,
        "filename": log_file.filename,
        "total_lines": total_lines,
        "processed_lines": len(parsed_events),
        "skipped_lines": skipped_lines,
        "alerts_generated": new_alerts,
        "is_simulated": is_simulated,
    }


@router.post("/logs/upload")
async def upload_log_file(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    safe_name = _sanitize_filename(file.filename or "upload.log")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Only .log and .txt files are permitted.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 5 MB upload limit.")

    return _ingest_log_text(db, current_user, safe_name, raw_bytes, is_simulated=False)


@router.get("/logs/files")
def list_log_files(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    files = (
        db.query(LogFile)
        .filter(LogFile.user_id == current_user.id)
        .order_by(desc(LogFile.uploaded_at))
        .all()
    )
    return {"files": files}


@router.delete("/logs/files/{file_id}")
def delete_log_file(
    file_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    record = (
        db.query(LogFile)
        .filter(LogFile.id == file_id, LogFile.user_id == current_user.id)
        .first()
    )
    if not record:
        raise HTTPException(status_code=404, detail="Log file not found.")
    db.delete(record)
    db.commit()
    return {"message": "Log file deleted."}


@router.get("/logs")
def list_logs(
    search: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    username: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort_order: str = Query("desc", pattern="^(asc|desc)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(LogEvent).filter(LogEvent.user_id == current_user.id)
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(LogEvent.message.ilike(term) | LogEvent.raw_log.ilike(term))
    if event_type:
        q = q.filter(LogEvent.event_type == event_type)
    if severity:
        q = q.filter(LogEvent.severity == severity)
    if source_ip:
        q = q.filter(LogEvent.source_ip.ilike(f"%{source_ip.strip()}%"))
    if username:
        q = q.filter(LogEvent.username.ilike(f"%{username.strip()}%"))
    if date_from:
        q = q.filter(func.coalesce(LogEvent.timestamp, LogEvent.created_at) >= date_from)
    if date_to:
        q = q.filter(func.coalesce(LogEvent.timestamp, LogEvent.created_at) <= date_to)

    total = q.count()
    order_col = func.coalesce(LogEvent.timestamp, LogEvent.created_at)
    q = q.order_by(order_col.asc() if sort_order == "asc" else order_col.desc())
    items = q.offset((page - 1) * page_size).limit(page_size).all()
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/logs/{event_id}")
def get_log_detail(
    event_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = (
        db.query(LogEvent)
        .filter(LogEvent.id == event_id, LogEvent.user_id == current_user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Log event not found.")
    return row


@router.get("/dashboard/stats")
def dashboard_stats(
    date_range: str = "all",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cutoff = _date_cutoff(date_range)
    ev_q = db.query(LogEvent).filter(LogEvent.user_id == current_user.id)
    al_q = db.query(SecurityAlert).filter(SecurityAlert.user_id == current_user.id)
    if cutoff:
        ev_q = ev_q.filter(func.coalesce(LogEvent.timestamp, LogEvent.created_at) >= cutoff)
        al_q = al_q.filter(SecurityAlert.last_seen >= cutoff)

    total_events = ev_q.count()
    suspicious_events = ev_q.filter(LogEvent.severity.in_(["Critical", "High", "Medium"])).count()
    critical_alerts = al_q.filter(SecurityAlert.severity == "Critical", SecurityAlert.status != "Resolved").count()
    monitored_sources = db.query(LogFile).filter(LogFile.user_id == current_user.id).count()
    last_file = (
        db.query(LogFile)
        .filter(LogFile.user_id == current_user.id)
        .order_by(desc(LogFile.uploaded_at))
        .first()
    )
    severity_dist = {
        sev: al_q.filter(SecurityAlert.severity == sev).count()
        for sev in ("Critical", "High", "Medium", "Low")
    }
    return {
        "total_events": total_events,
        "suspicious_events": suspicious_events,
        "critical_alerts": critical_alerts,
        "monitored_sources": monitored_sources,
        "severity_distribution": severity_dist,
        "last_analysis_at": last_file.uploaded_at.isoformat() if last_file else None,
        "ingestion_status": "Healthy" if monitored_sources > 0 else "Awaiting Logs",
    }


@router.get("/dashboard/activity")
def dashboard_activity(
    date_range: str = "all",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cutoff = _date_cutoff(date_range)
    q = db.query(LogEvent).filter(LogEvent.user_id == current_user.id)
    if cutoff:
        q = q.filter(func.coalesce(LogEvent.timestamp, LogEvent.created_at) >= cutoff)
    events = q.all()
    buckets: dict[str, dict[str, int | str]] = {}
    for ev in events:
        dt = ev.timestamp or ev.created_at
        bucket_key = dt.strftime("%Y-%m-%d %H:00")
        if bucket_key not in buckets:
            buckets[bucket_key] = {"time": bucket_key, "total": 0, "suspicious": 0}
        buckets[bucket_key]["total"] = int(buckets[bucket_key]["total"]) + 1
        if ev.severity in ("Critical", "High", "Medium"):
            buckets[bucket_key]["suspicious"] = int(buckets[bucket_key]["suspicious"]) + 1
    return {"series": sorted(buckets.values(), key=lambda x: str(x["time"]))}


@router.get("/dashboard/recent-events")
def dashboard_recent_events(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    events = (
        db.query(LogEvent)
        .filter(LogEvent.user_id == current_user.id)
        .order_by(desc(func.coalesce(LogEvent.timestamp, LogEvent.created_at)))
        .limit(8)
        .all()
    )
    return {"events": events}


@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    detection_rule: Optional[str] = None,
    source_ip: Optional[str] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityAlert).filter(SecurityAlert.user_id == current_user.id)
    if severity:
        q = q.filter(SecurityAlert.severity == severity)
    if status_filter:
        q = q.filter(SecurityAlert.status == status_filter)
    if detection_rule:
        q = q.filter(SecurityAlert.detection_rule == detection_rule)
    if source_ip:
        q = q.filter(SecurityAlert.source_ip.ilike(f"%{source_ip.strip()}%"))
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(SecurityAlert.description.ilike(term) | SecurityAlert.detection_rule.ilike(term))
    alerts = q.order_by(desc(SecurityAlert.last_seen)).all()
    all_user = db.query(SecurityAlert).filter(SecurityAlert.user_id == current_user.id)
    return {
        "alerts": alerts,
        "summary": {
            "total": all_user.count(),
            "critical": all_user.filter(SecurityAlert.severity == "Critical").count(),
            "high": all_user.filter(SecurityAlert.severity == "High").count(),
            "resolved": all_user.filter(SecurityAlert.status == "Resolved").count(),
        },
    }


@router.get("/alerts/{alert_id}")
def get_alert_detail(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    event_ids = alert.related_event_ids or []
    related_events = []
    if event_ids:
        related_events = (
            db.query(LogEvent)
            .filter(LogEvent.user_id == current_user.id, LogEvent.id.in_(event_ids))
            .all()
        )
    notes = (
        db.query(IncidentNote)
        .filter(IncidentNote.alert_id == alert.id, IncidentNote.user_id == current_user.id)
        .order_by(desc(IncidentNote.created_at))
        .all()
    )
    return {"alert": alert, "related_events": related_events, "notes": notes}


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    alert.status = payload.status
    db.commit()
    db.refresh(alert)
    return {"alert": alert}


@router.post("/alerts/{alert_id}/notes")
def add_incident_note(
    alert_id: int,
    payload: IncidentNoteCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    note = IncidentNote(alert_id=alert.id, user_id=current_user.id, note=payload.note.strip())
    db.add(note)
    db.commit()
    db.refresh(note)
    return {"note": note}


@router.post("/alerts/{alert_id}/explain")
def explain_alert_ai(
    alert_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == current_user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found.")
    event_ids = alert.related_event_ids or []
    events = []
    if event_ids:
        events = (
            db.query(LogEvent)
            .filter(LogEvent.user_id == current_user.id, LogEvent.id.in_(event_ids))
            .limit(8)
            .all()
        )
    sample_messages = [f"{e.timestamp or ''} {e.log_level} {e.message}".strip() for e in events]
    try:
        explanation = explain_incident_with_gemini(
            {
                "detection_rule": alert.detection_rule,
                "severity": alert.severity,
                "source_ip": alert.source_ip,
                "username": alert.username,
                "matching_event_count": alert.matching_event_count,
                "first_seen": alert.first_seen.isoformat(),
                "last_seen": alert.last_seen.isoformat(),
                "description": alert.description,
            },
            sample_messages,
        )
        return {"explanation": explanation}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="AI explanation service is currently unavailable.")


@router.get("/reports/summary")
def reports_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev_q = db.query(LogEvent).filter(LogEvent.user_id == current_user.id)
    al_q = db.query(SecurityAlert).filter(SecurityAlert.user_id == current_user.id)

    total_events = ev_q.count()
    suspicious_events = ev_q.filter(LogEvent.severity.in_(["Critical", "High", "Medium"])).count()
    alerts = al_q.all()

    severity_dist = {s: 0 for s in ("Critical", "High", "Medium", "Low")}
    rule_counts: dict[str, int] = {}
    ip_counts: dict[str, int] = {}
    status_counts = {"Open": 0, "Investigating": 0, "Resolved": 0}

    for a in alerts:
        severity_dist[a.severity] = severity_dist.get(a.severity, 0) + 1
        rule_counts[a.detection_rule] = rule_counts.get(a.detection_rule, 0) + 1
        status_counts[a.status] = status_counts.get(a.status, 0) + 1
    for ev in ev_q.filter(LogEvent.severity.in_(["Critical", "High", "Medium"])).all():
        if ev.source_ip:
            ip_counts[ev.source_ip] = ip_counts.get(ev.source_ip, 0) + 1

    return {
        "total_events": total_events,
        "suspicious_events": suspicious_events,
        "severity_distribution": [{"name": k, "count": v} for k, v in severity_dist.items()],
        "top_rules": [{"rule": k, "count": v} for k, v in sorted(rule_counts.items(), key=lambda x: -x[1])],
        "top_ips": [{"ip": k, "count": v} for k, v in sorted(ip_counts.items(), key=lambda x: -x[1])[:8]],
        "resolution_stats": status_counts,
    }


@router.get("/reports/export")
def export_reports_csv(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.user_id == current_user.id)
        .order_by(desc(SecurityAlert.last_seen))
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ID", "Detection Rule", "Severity", "Status", "Source IP", "Username", "Matches", "First Seen", "Last Seen", "Simulated", "Description"]
    )
    for a in alerts:
        writer.writerow([
            a.id, a.detection_rule, a.severity, a.status,
            a.source_ip or "", a.username or "", a.matching_event_count,
            a.first_seen.isoformat(), a.last_seen.isoformat(),
            "Yes" if a.is_simulated else "No", a.description,
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=logwatch_security_report.csv"},
    )


@router.get("/settings")
def get_user_settings(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = _get_or_create_settings(db, current_user.id)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    ai_configured = bool(api_key and api_key != "MY_GEMINI_API_KEY")
    return {
        "user": UserOut.model_validate(current_user),
        "detection_thresholds": merge_thresholds(row.detection_thresholds),
        "notification_preferences": row.notification_preferences,
        "ai_configured": ai_configured,
    }


@router.put("/settings")
def update_user_settings(
    payload: SettingsUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = _get_or_create_settings(db, current_user.id)
    if payload.name:
        current_user.name = payload.name.strip()
    if payload.detection_thresholds is not None:
        row.detection_thresholds = merge_thresholds(payload.detection_thresholds)
    if payload.notification_preferences is not None:
        row.notification_preferences = payload.notification_preferences
    db.commit()
    db.refresh(row)
    return {
        "user": UserOut.model_validate(current_user),
        "detection_thresholds": row.detection_thresholds,
        "notification_preferences": row.notification_preferences,
    }
