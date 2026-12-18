"""Password hashing, token generation and login rate limiting."""

from __future__ import annotations

import hashlib
import math
import secrets
import threading
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12

_hasher = PasswordHasher()  # Argon2id, RFC 9106 parameters
_DUMMY_HASH = _hasher.hash("nuvora-timing-equaliser")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    """Constant-ish time: unknown users are checked against a dummy hash."""
    try:
        _hasher.verify(stored_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    return stored_hash is not None


def needs_rehash(stored_hash: str) -> bool:
    return _hasher.check_needs_rehash(stored_hash)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class LoginRateLimiter:
    """In-memory lockout with exponential backoff, keyed by IP and by username."""

    _MAX_KEYS = 10_000

    def __init__(self, max_failures: int, base_lockout: float, max_lockout: float = 3600) -> None:
        self.max_failures = max_failures
        self.base_lockout = base_lockout
        self.max_lockout = max_lockout
        self._lock = threading.Lock()
        self._state: dict[str, tuple[int, float]] = {}  # key -> (failures, locked_until)

    def retry_after(self, *keys: str) -> int:
        now = time.monotonic()
        with self._lock:
            waits = [self._state.get(k, (0, 0.0))[1] - now for k in keys]
        worst = max(waits, default=0)
        return math.ceil(worst) if worst > 0 else 0

    def record_failure(self, *keys: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._state) > self._MAX_KEYS:
                self._state = {k: v for k, v in self._state.items() if v[1] > now}
            for key in keys:
                failures = self._state.get(key, (0, 0.0))[0] + 1
                until = 0.0
                if failures >= self.max_failures:
                    delay = self.base_lockout * 2 ** (failures - self.max_failures)
                    until = now + min(delay, self.max_lockout)
                self._state[key] = (failures, until)

    def reset(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._state.pop(key, None)
