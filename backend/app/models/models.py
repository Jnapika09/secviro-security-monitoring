from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    log_files = relationship("LogFile", back_populates="user", cascade="all, delete-orphan")
    log_events = relationship("LogEvent", back_populates="user", cascade="all, delete-orphan")
    alerts = relationship("SecurityAlert", back_populates="user", cascade="all, delete-orphan")
    settings = relationship("UserSettings", back_populates="user", uselist=False, cascade="all, delete-orphan")


class LogFile(Base):
    __tablename__ = "log_files"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)
    total_lines = Column(Integer, nullable=False, default=0)
    processed_lines = Column(Integer, nullable=False, default=0)
    skipped_lines = Column(Integer, nullable=False, default=0)
    status = Column(String(40), nullable=False, default="processed")
    is_simulated = Column(Boolean, nullable=False, default=False)
    uploaded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="log_files")
    events = relationship("LogEvent", back_populates="log_file", cascade="all, delete-orphan")


class LogEvent(Base):
    __tablename__ = "log_events"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    log_file_id = Column(Integer, ForeignKey("log_files.id", ondelete="CASCADE"), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    username = Column(String(120), nullable=True, index=True)
    event_type = Column(String(80), nullable=False, index=True)
    log_level = Column(String(32), nullable=False, default="INFO")
    severity = Column(String(20), nullable=False, default="Low", index=True)
    message = Column(Text, nullable=False)
    raw_log = Column(Text, nullable=False)
    is_simulated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="log_events")
    log_file = relationship("LogFile", back_populates="events")

    __table_args__ = (
        Index("ix_log_events_user_time", "user_id", "timestamp"),
        Index("ix_log_events_user_severity", "user_id", "severity"),
    )


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    detection_rule = Column(String(140), nullable=False, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    username = Column(String(255), nullable=True)
    severity = Column(String(20), nullable=False, index=True)
    description = Column(Text, nullable=False)
    recommendations = Column(JSON, nullable=False, default=list)
    related_event_ids = Column(JSON, nullable=False, default=list)
    matching_event_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    status = Column(String(30), nullable=False, default="Open", index=True)
    is_simulated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="alerts")
    notes = relationship("IncidentNote", back_populates="alert", cascade="all, delete-orphan")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alert = relationship("SecurityAlert", back_populates="notes")


class UserSettings(Base):
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    detection_thresholds = Column(JSON, nullable=False, default=dict)
    notification_preferences = Column(JSON, nullable=False, default=dict)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="settings")
