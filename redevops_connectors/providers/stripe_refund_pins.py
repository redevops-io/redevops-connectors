"""Where a refund attempt is recorded BEFORE it is sent (the write-ahead "pin"), and where a finished one stays on record.

A pin is ``key -> {sent_at, sig_hash, charge_id, reason, target_kind, target_id, amount}``. It is written before the POST. When a
refund exists for the key (applied, pending or failed) the pin is REPLACED by a terminal ``{"state": "completed", ...}`` record that
keeps the request signature (which names the charge) and the refund: the adapter never deletes it. It answers, after a restart, the
questions an in-memory flag cannot: "was an attempt with this key ever made?" (if so, a refusal by a guard is NOT a clean "not
applied": the refund may have applied and the refund list may lag), "what request was it?" (a retry is pinned to the original request,
its charge and the time of the first attempt, taken from HERE and never from the retry call's arguments) and "did this action already
finish?" (a different request for the same key is refused, and the same request replays the recorded result, with no send).

A refund send REQUIRES a store that declares ``durable = True`` and offers the atomic primitives ``put_if_absent`` and ``replace_if``.
:class:`SqlitePinStore` (standard library) is the persistent implementation. :class:`InMemoryPinStore` is lost on restart: it declares
``durable = False``, is refused as a ``pin_store``, and exists for tests only, behind ``ephemeral_pins_for_tests=True``, which is
available only under an EXPLICIT test profile (``AGENTIC_OS_PROFILE=test``): an unset profile counts as production.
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


def _running_in_production() -> bool:
    """True unless the kernel profile is EXPLICITLY ``test`` (``AGENTIC_OS_PROFILE=test``). An unset, development, production or
    invalid profile all count as production for the test-only opt-out: it is never available by omission."""
    return os.environ.get("AGENTIC_OS_PROFILE", "").strip().lower() != "test"


running_in_production = _running_in_production


class InMemoryPinStore:
    """Test-only: lost on restart, bounded. Never durable: usable for a refund only through ``ephemeral_pins_for_tests``."""

    durable = False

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

    def put_if_absent(self, key: str, record: dict) -> bool:
        """Record ``record`` only if there is no record for ``key`` (one atomic step). True when this call wrote it."""
        with self._lock:
            if key in self._d:
                return False
            if len(self._d) >= IN_MEMORY_LIMIT:
                raise RuntimeError("the in-memory pin store is full")
            self._d[key] = dict(record)
            return True

    def replace_if(self, key: str, expected: dict, record: dict) -> bool:
        """Replace the record only if it still equals ``expected`` (one atomic step). True when this call replaced it."""
        with self._lock:
            if self._d.get(key) != expected:
                return False
            self._d[key] = dict(record)
            return True

    def delete(self, key: str) -> None:
        with self._lock:
            self._d.pop(key, None)


class SqlitePinStore:
    """Durable (sqlite3). The pinned request and the time of the first attempt come from here after a restart. The only store this
    package ships that declares ``durable = True``."""

    durable = True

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

    def put_if_absent(self, key: str, record: dict) -> bool:
        """One atomic insert: True only for the caller that created the row (``ON CONFLICT DO NOTHING``), across threads and processes."""
        with contextlib.closing(self._conn()) as c, c:
            cur = c.execute("INSERT INTO refund_pins (key, record) VALUES (?, ?) ON CONFLICT(key) DO NOTHING", (key, _json.dumps(record)))
            return cur.rowcount == 1

    def replace_if(self, key: str, expected: dict, record: dict) -> bool:
        """Replace the row only if it still holds ``expected``: read and write inside one write transaction (``BEGIN IMMEDIATE``)."""
        with contextlib.closing(self._conn()) as c:
            c.isolation_level = None
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute("SELECT record FROM refund_pins WHERE key = ?", (key,)).fetchone()
                if row is None or _json.loads(row[0]) != expected:
                    c.execute("ROLLBACK")
                    return False
                c.execute("UPDATE refund_pins SET record = ? WHERE key = ?", (_json.dumps(record), key))
                c.execute("COMMIT")
                return True
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def delete(self, key: str) -> None:
        with contextlib.closing(self._conn()) as c, c:
            c.execute("DELETE FROM refund_pins WHERE key = ?", (key,))


#: The exact store classes accepted as durable. Filled ONLY by ``_register_durable_store_type``, which this module calls once, for
#: ``SqlitePinStore``. A subclass of it, or an in-memory store that merely sets ``durable = True``, is a different type and is refused
#: (as in the enterprise adapter). The ephemeral test opt-out is the only other way to a usable store.
_DURABLE_STORE_TYPES: set = set()


def _register_durable_store_type(cls: type) -> type:
    """Mark ``cls`` as a persistent pin store. The package uses it for ``SqlitePinStore`` and nothing else."""
    _DURABLE_STORE_TYPES.add(cls)
    return cls


_register_durable_store_type(SqlitePinStore)
