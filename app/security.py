from __future__ import annotations

import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

PASSWORD_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def valid_password(value: str) -> bool:
    return len(value) >= 12 and bool(re.search(r"[A-Za-z]", value)) and bool(re.search(r"\d", value))


def hash_password(value: str) -> str:
    return PASSWORD_HASHER.hash(value)


def verify_password(password_hash: str, candidate: str) -> bool:
    try:
        return bool(PASSWORD_HASHER.verify(password_hash, candidate))
    except VerifyMismatchError:
        return False


def new_token(bytes_: int = 32) -> str:
    return secrets.token_urlsafe(bytes_)
