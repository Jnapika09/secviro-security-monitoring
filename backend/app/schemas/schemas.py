from __future__ import annotations

from datetime import datetime
from typing import Any, List, Optional
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class UserOut(BaseModel):
    id: int
    name: str
    email: str
    created_at: datetime

    class Config:
        from_attributes = True


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(Open|Investigating|Resolved)$")


class IncidentNoteCreate(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)


class SettingsUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=120)
    detection_thresholds: Optional[dict[str, Any]] = None
    notification_preferences: Optional[dict[str, Any]] = None
