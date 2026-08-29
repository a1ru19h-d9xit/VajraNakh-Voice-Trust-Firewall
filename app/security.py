from __future__ import annotations

import hashlib
import re
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def validate_password(value: str) -> None:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters")
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        raise ValueError("Password must include letters and numbers")


def hash_password(value: str) -> str:
    validate_password(value)
    return PH.hash(value)


def verify_password(encoded: str, value: str) -> bool:
    try:
        return PH.verify(encoded, value)
    except VerifyMismatchError:
        return False
