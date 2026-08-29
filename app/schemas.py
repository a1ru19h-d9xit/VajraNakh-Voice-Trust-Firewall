from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator


def _strong_password(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must contain at least 12 characters")
    if len(value) > 128:
        raise ValueError("Password must contain at most 128 characters")
    checks = [re.search(r"[a-z]", value), re.search(r"[A-Z]", value), re.search(r"\d", value)]
    if not all(checks):
        raise ValueError("Password must include uppercase, lowercase, and a number")
    return value


class RegisterIn(BaseModel):
    email: EmailStr
    password: str
    display_name: str = Field(min_length=1, max_length=100)
    privacy_acknowledged: bool

    _validate_password = field_validator("password")(_strong_password)

    @model_validator(mode="after")
    def privacy_required(self):
        if not self.privacy_acknowledged:
            raise ValueError("Privacy notice acknowledgement is required")
        return self


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordIn(BaseModel):
    email: EmailStr


class ResetPasswordIn(BaseModel):
    token: str = Field(min_length=20, max_length=512)
    new_password: str

    _validate_password = field_validator("new_password")(_strong_password)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str

    _validate_password = field_validator("new_password")(_strong_password)


class ProfileIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=100)
    organisation: str | None = Field(default=None, max_length=120)
    role: str | None = Field(default=None, max_length=120)
    country: str | None = Field(default=None, max_length=80)
    timezone: str | None = Field(default=None, max_length=80)
    preferred_language: str | None = Field(default=None, max_length=40)
    bio: str | None = Field(default=None, max_length=500)
    retention_days: int = Field(default=30, ge=1, le=3650)


class CallStartIn(BaseModel):
    channel: Literal["manual", "phone", "google_meet", "microsoft_teams", "zoom", "discord", "other"] = "manual"
    label: str | None = Field(default=None, max_length=120)


class CallEndIn(BaseModel):
    final_note: str | None = Field(default=None, max_length=300)


class FeedbackIn(BaseModel):
    rating: int = Field(ge=1, le=5)
    outcome: Literal["safe", "scam", "uncertain"]
    detection_correct: bool | None = None
    comments: str | None = Field(default=None, max_length=1000)
    follow_up_consent: bool = False


class TokenCreateIn(BaseModel):
    label: str = Field(min_length=1, max_length=80)


class DeleteAccountIn(BaseModel):
    confirmation: Literal["DELETE"]
    password: str | None = Field(default=None, max_length=128)
