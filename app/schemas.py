from __future__ import annotations

from pydantic import BaseModel, EmailStr, Field, model_validator


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    display_name: str | None = Field(default=None, max_length=80)

    @model_validator(mode="after")
    def strong_password(self):
        from .security import validate_password
        validate_password(self.password)
        return self


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenCreateIn(BaseModel):
    label: str = Field(min_length=1, max_length=80)
