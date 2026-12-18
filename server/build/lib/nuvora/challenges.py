"""Short-lived, single-use server-side state for WebAuthn ceremonies and TOTP setup."""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from typing import Any


class ChallengeStore:
    def __init__(self, ttl_seconds: float = 300, max_items: int = 2000) -> None:
        self.ttl = ttl_seconds
        self.max_items = max_items
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[float, str, dict[str, Any]]] = OrderedDict()

    def put(self, purpose: str, payload: dict[str, Any], handle: str | None = None) -> str:
        handle = handle or secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._lock:
            while self._items and (len(self._items) >= self.max_items
                                   or next(iter(self._items.values()))[0] < now):
                self._items.popitem(last=False)  # oldest first
            self._items[handle] = (now + self.ttl, purpose, payload)
        return handle

    def take(self, handle: str, purpose: str) -> dict[str, Any] | None:
        """Remove and return the payload; None if unknown, expired or for another purpose."""
        with self._lock:
            item = self._items.pop(handle, None)
        if item is None or item[0] < time.monotonic() or item[1] != purpose:
            return None
        return item[2]
