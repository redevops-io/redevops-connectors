"""Where a refund attempt is recorded BEFORE it is sent (the write-ahead "pin").

A pin is ``key -> {sent_at, sig_hash, charge_id, target_kind, target_id, amount}``. It is written before the POST and removed only
when the outcome is known. It answers, after a restart, the two questions an in-memory flag cannot: "was an attempt with this key
ever made?" (if so, a refusal by a guard is NOT a clean "not applied": the refund may have applied and the refund list may lag) and
"what request was it?" (a retry is pinned to the original request and to the time of the first attempt, taken from HERE and never
from the retry call's arguments).

A refund send REQUIRES a store. :class:`SqlitePinStore` (standard library) is durable; :class:`InMemoryPinStore` is lost on restart
and exists for tests, behind the explicit ``ephemeral_pins_for_tests=True`` opt-out, which is refused in a production profile.
Same names, record fields and behaviour as the enterprise adapter's pin store, so the two adapters can share one store design.
"""
from __future__ import annotations

import contextlib
import json as _json
import os
import sqlite3
import threading
from typing import Dict, Optional

#: a store that is "full" refuses to record, and a refund that cannot be recorded is not sent
IN_MEMORY_LIMIT = 10_000


def running_in_production() -> bool:
    """True when the deployment profile is production, or cannot be determined (fail closed). Reads the same environment variables
    as the kernel's execution profile (``AGENTIC_OS_PROFILE``, ``AGENTIC_OS_REQUIRE_AUTHORITY``, ``AGENTIC_OS_PACKAGED``) without
    importing the kernel."""
    on = ("1", "true", "yes", "on")
    prof = os.environ.get("AGENTIC_OS_PROFILE", "").strip().lower()
    if prof:
        return prof != "development" and prof != "test"           # production, or a value nobody recognises
    if os.environ.get("AGENTIC_OS_REQUIRE_AUTHORITY", "").strip().lower() in on:
        return True
    return os.environ.get("AGENTIC_OS_PACKAGED", "").strip().lower() in on


class InMemoryPinStore:
    """Test-only: lost on restart, bounded."""

    def __init__(self) -> None:
        self._d: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[dict]:
        with self._lock:
            r = self._d.get(key)
            return dict(r) if r is not None else None

    def put(self, key: str, record: dict) -> None:
        with self._lock:
            if key not in self._d and len(self._d) >= IN_MEMORY_LIMIT:
                raise RuntimeError("the in-memory pin store is full")
            self._d[key] = dict(record)

    def delete(self, key: str) -> None:
        with self._lock:
            self._d.pop(key, None)


class SqlitePinStore:
    """Durable (sqlite3). The pinned request and the time of the first attempt come from here after a restart."""

    def __init__(self, path: str) -> None:
        self._path = path
        with contextlib.closing(self._conn()) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS refund_pins (key TEXT PRIMARY KEY, record TEXT NOT NULL)")

    def _conn(self):
        return sqlite3.connect(self._path, timeout=10)

    def get(self, key: str) -> Optional[dict]:
        with contextlib.closing(self._conn()) as c:
            row = c.execute("SELECT record FROM refund_pins WHERE key = ?", (key,)).fetchone()
        return _json.loads(row[0]) if row else None

    def put(self, key: str, record: dict) -> None:
        with contextlib.closing(self._conn()) as c, c:
            c.execute("INSERT OR REPLACE INTO refund_pins (key, record) VALUES (?, ?)", (key, _json.dumps(record)))

    def delete(self, key: str) -> None:
        with contextlib.closing(self._conn()) as c, c:
            c.execute("DELETE FROM refund_pins WHERE key = ?", (key,))
