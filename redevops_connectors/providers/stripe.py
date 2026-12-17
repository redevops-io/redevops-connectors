"""Stripe — payments, via a secret key bearer token (no OAuth).

Stripe authenticates every call with a secret key sent as a bearer token
(``Authorization: Bearer sk_…``). Requests are ``application/x-www-form-urlencoded``
(NOT JSON) — Stripe reads form fields — while responses are JSON. Every call goes through
the injected transport with the key resolved at the moment of use, so the adapter is
tested against fixtures with no live account and no real key.

Capabilities:
  * ``billing.charge.find`` (tier 1, read) — look up one charge (``GET /v1/charges/{id}``)
    and report its ``amount`` / ``currency`` / ``refunded`` state.
  * ``billing.payout.read`` (tier 1, read) — retrieve one payout (``GET /v1/payouts/{id}``) or list payouts
    (cursor-paginated, never partial). Works with a RESTRICTED read-only key (``rk_…``: Payouts + Balance read).
  * ``billing.balance_transaction.list`` (tier 1, read) — the balance transactions paid out in ONE automatic payout
    (``GET /v1/balance_transactions?payout=po_…``), paginated to completion and normalised into the reconciliation
    engine's lines (charge / fee / refund / dispute / adjustment, integer minor units; anything not understood becomes an
    ``unknown`` line so a reconciler fails closed). A manual payout cannot be itemised by Stripe and is refused rather
    than returned empty. Normalisation lives in :mod:`.stripe_balance_core` (shared, byte-identical with agentic-os).
  * ``billing.refund.execute`` (tier 4, write) — refund a charge (or the charge of a payment intent), FAIL-CLOSED
    (``POST /v1/refunds``; see :mod:`.stripe_refund_core` for the rules). The request must carry an explicit integer
    ``amount`` (minor units) OR ``full_refund=True`` and an explicit ``currency`` equal to the charge's, plus the ``mission_id``
    and ``action_id`` it belongs to: the idempotency key is DERIVED from them (:func:`.stripe_refund_core.refund_idempotency_key`),
    and a caller-supplied ``idempotency_key`` is accepted only if it equals the derived one, so a fresh key per retry is
    impossible. A full refund is sent as an EXPLICIT amount, never as an omitted one (Stripe reads a missing amount as "the
    whole charge"). The attempt is recorded in the adapter's PIN STORE before it can reach Stripe (mandatory: construct the
    adapter with ``pin_store=SqlitePinStore(path)``, a store that declares ``durable = True``; the write is read back, and the first
    write is atomic; ``ephemeral_pins_for_tests=True`` is a test-only opt-out available only under ``AGENTIC_OS_PROFILE=test``). A
    finished refund leaves a permanent completed record: the same request replays it, any other for the key is refused). The charge is read first and a disputed, uncaptured, unsuccessful or fully refunded charge, a currency
    mismatch or an amount above what remains is refused with nothing sent. The refund list of the charge is read before EVERY
    send, and a refund that already carries this key is returned, never duplicated. The result's ``data["outcome"]`` is
    ``applied`` (a succeeded refund), ``not_applied``, ``unknown`` (a timeout, 5xx, 429, redirect, 409 or ambiguous answer, or
    any refusal while an earlier attempt with this key is on record; the caller must probe and reconcile) or ``pending`` /
    ``failed`` (a refund exists but is not settled); ``retryable`` is ALWAYS False. Returns a refund whose id is ``re_…``, the
    handle re-observed via ``GET /v1/refunds/{id}``.
  * ``billing.refund.probe`` (tier 1, read) — look the refund for a key up in the charge's refund list by the metadata the
    adapter wrote (the FULL idempotency key and, when the request is given, its signature). Verdict ``found``, ``absent``
    (the complete list holds none; a single-use ``probe_token`` is returned that lets ``billing.refund.execute`` re-send the
    SAME key and body once) or ``inconclusive``.

Going live: pass a ``UrllibTransport`` and put a Stripe secret key (``sk_live_…`` or
``sk_test_…``) behind a ``CredentialRef`` (material ``{"api_key": "sk_…"}``). Refunds move
real money — they are high-consequence (tier 4); the Runtime gates them (authority +
envelope + verification), and this adapter refuses anything it cannot positively verify. The ONLY write this adapter can
make is ``POST /v1/refunds`` through :meth:`StripeAdapter._post_refund`; there is no generic create/update/execute route
and no other Stripe write (cancel, payout, transfer, charge refund routes) is reachable. Nothing here calls Stripe until
the live transport is wired.
"""
from __future__ import annotations

import re
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict
from typing import Any, Dict, Mapping, Optional, Tuple

from ..base_url import path_segment
from ..adapter import (
    BaseAdapter,
    Capability,
    ConnectionState,
    Observation,
    ProviderHealth,
    ProviderResult,
)
from ..transport import Response, TransportTimeout
from . import stripe_balance_core as _bal
from . import stripe_refund_core as _rf
from . import stripe_refund_pins as _pins
from .stripe_refund_pins import InMemoryPinStore, SqlitePinStore, _DURABLE_STORE_TYPES, _running_in_production  # noqa: F401  (re-exported)
from .stripe_refund_core import Refusal, refund_idempotency_key  # noqa: F401  (re-exported: the stable key a caller derives)

_API = "https://api.stripe.com/v1/"
META_ACTION = _rf.META_ACTION_ID
_PAYOUT_ID = re.compile(r"po_[A-Za-z0-9_]{3,80}")
_CLEARANCE_LIMIT, _STARTED_LIMIT = 256, 4096


class _ListFailed(Exception):
    """A page of a list request failed; the details travel in the caller's ``problem`` dict."""


class StripeAdapter(BaseAdapter):
    provider = "stripe"

    def __init__(self, *, transport, resolver, credential_ref="", clock=time.time, pin_store: Any = None,
                 ephemeral_pins_for_tests: bool = False) -> None:
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._clock = clock
        # A DURABLE pin store is MANDATORY for any refund send (see stripe_refund_pins): the attempt is recorded there BEFORE it can
        # reach Stripe, and a finished one stays on record. Without one this adapter still READS (charges, payouts, balance
        # transactions, the refund probe) but billing.refund.execute refuses to send. A store counts only if it declares
        # ``durable = True`` (SqlitePinStore); an in-memory store, a no-op or an unmarked one is refused. ``ephemeral_pins_for_tests=True``
        # is the explicit test-only opt-out (an in-memory store lost on restart); it is available ONLY under an explicit test profile
        # (AGENTIC_OS_PROFILE=test): an unset profile counts as production.
        if ephemeral_pins_for_tests:
            if pin_store is not None:
                raise ValueError("give a pin_store OR ephemeral_pins_for_tests=True, not both")
            if _running_in_production():
                raise ValueError("ephemeral_pins_for_tests is a test-only opt-out and is available only under an explicit test profile (AGENTIC_OS_PROFILE=test): "
                                 "pass a durable pin_store (SqlitePinStore)")
            pin_store = _pins.InMemoryPinStore()
        self._pins = pin_store
        self._ephemeral = bool(ephemeral_pins_for_tests)
        self._lock = threading.RLock()
        # In memory only (lost on restart, which is safe: a token is only ever an extra step): keys being sent right now, the probe
        # tokens that clear ONE re-send, and when a send last started per key. All bounded.
        self._inflight: set = set()
        self._clearances: "OrderedDict[str, Tuple[str, str, str]]" = OrderedDict()
        self._started: "OrderedDict[str, int]" = OrderedDict()
        self._epoch = 0

    def capabilities(self) -> Tuple[Capability, ...]:
        return (
            Capability("billing.charge.find", tier=1, write=False),
            Capability("billing.refund.execute", tier=4, write=True),
            Capability("billing.refund.probe", tier=1, write=False),
            Capability("billing.payout.read", tier=1, write=False),
            Capability("billing.balance_transaction.list", tier=1, write=False),
        )

    # ── connection (a GET /v1/balance both proves the key and is a cheap health probe) ──
    def connect(self, config: Mapping[str, Any], credential_ref: str) -> ConnectionState:
        status, data, err = self._get("balance", credential_ref=credential_ref)
        if err or status >= 400:
            return ConnectionState(provider=self.provider, connected=False,
                                   detail=err or _error(data)[1] or "auth failed")
        # the refund path READS charges, payment intents and refunds before it writes: a key without those read scopes would connect
        # "healthy" and fail at refund time, so say so now (a 401/403 on a one-row list is a missing permission)
        missing = []
        for res in ("charges", "payment_intents", "refunds"):
            st, _d, e = self._get(f"{res}?limit=1", credential_ref=credential_ref, extra_headers=_version_header())
            if not e and st in (401, 403):
                missing.append(res)
        if missing:
            return ConnectionState(provider=self.provider, connected=False,
                                   detail=f"the key cannot read {', '.join(missing)}: refunds read the charge, its payment intent and its refund list before sending")
        return ConnectionState(provider=self.provider, connected=True,
                               detail="livemode" if data.get("livemode") else "testmode")

    def health(self) -> ProviderHealth:
        status, data, err = self._get("balance")
        healthy = not err and status < 400
        return ProviderHealth(healthy=healthy, detail=err or ("ok" if healthy else _error(data)[1]))

    # ── execute ───────────────────────────────────────────────────────────────
    def _do_execute(self, capability: Capability, request: Dict[str, Any],
                    envelope: Optional[object]) -> ProviderResult:
        if capability.name == "billing.charge.find":
            charge_id = str(request.get("charge_id") or request.get("charge") or request.get("id") or "")
            status, data, err = self._get(f"charges/{path_segment(charge_id)}")
            if err:
                return ProviderResult(ok=False, capability=capability.name, error=err, retryable=True)
            if status < 400 and str(data.get("id", "")) == charge_id:
                return ProviderResult(
                    ok=True, capability=capability.name, provider_object_id=str(data.get("id", "")),
                    data={"amount": data.get("amount"), "currency": data.get("currency"),
                          "refunded": data.get("refunded"), "amount_refunded": data.get("amount_refunded"),
                          "status": data.get("status")})
            return ProviderResult(ok=False, capability=capability.name,
                                  error=_error(data)[1] or "charge not found",
                                  retryable=status == 429 or status >= 500)

        if capability.name == "billing.payout.read":
            return self._payout_read(capability, request)
        if capability.name == "billing.balance_transaction.list":
            return self._balance_transactions(capability, request)

        if capability.name == "billing.refund.execute":
            return self._refund(capability.name, request)
        if capability.name == "billing.refund.probe":
            return self._probe(capability.name, request)

        return ProviderResult(ok=False, capability=capability.name, error="unhandled capability")

    # ── refunds: fail-closed (rules in stripe_refund_core, write-ahead pins in stripe_refund_pins) ───────────────────────
    # Every result carries data["outcome"], data["reason"] and data["retryable"] (always False); ProviderResult.retryable is
    # always False for a refund. ok is True only for a SUCCEEDED refund.

    @staticmethod
    def _res(cap: str, ok: bool, outcome: str, reason: str, *, error: str = "", object_id: str = "",
             extra: Optional[Mapping[str, Any]] = None) -> ProviderResult:
        data = {"outcome": outcome, "reason": reason, "retryable": False, **(extra or {})}
        return ProviderResult(ok=ok, capability=cap, data=data, provider_object_id=object_id, error=error, retryable=False)

    def _refuse(self, cap: str, reason: str, detail: str, *, prior: bool = False, key: str = "",
                extra: Optional[Mapping[str, Any]] = None) -> ProviderResult:
        """Nothing was sent by this call. When an EARLIER attempt with this key is on record (a pin), a refusal is UNKNOWN, not
        NOT_APPLIED: that attempt may have applied (and the refund list may lag), and a caller must not read "not applied"
        into it. It needs reconciliation."""
        e = dict(extra or {}, idempotency_key=key, earlier_attempt_unresolved=prior)
        if prior:
            return self._res(cap, False, _rf.UNKNOWN, reason, error=f"outcome_unknown: {reason}: {_bal.clean_text(detail)}; an earlier attempt with this key is on record and needs reconciliation", extra=e)
        return self._res(cap, False, _rf.NOT_APPLIED, reason, error=f"validation_failed: {reason}: {_bal.clean_text(detail)}", extra=e)

    def _unknown(self, cap: str, reason: str, detail: str, *, key: str, extra: Optional[Mapping[str, Any]] = None) -> ProviderResult:
        return self._res(cap, False, _rf.UNKNOWN, reason, error=f"outcome_unknown: {reason}: {_bal.clean_text(detail)}",
                         extra=dict(extra or {}, idempotency_key=key))

    def _refund_result(self, cap: str, raw: Mapping[str, Any], key: str, *, replayed: bool) -> ProviderResult:
        status = raw.get("status")
        extra = {"refund_status": status, "status": status, "amount": raw.get("amount"), "currency": raw.get("currency"),
                 "charge": raw.get("charge"), "idempotency_key": key, "replayed": replayed}
        rid = str(raw.get("id", ""))
        if status == _rf.SETTLED:
            return self._res(cap, True, _rf.APPLIED, "refund_succeeded", object_id=rid, extra=extra)
        if status in _rf.IN_PROGRESS:
            return self._res(cap, False, _rf.PENDING, "refund_not_settled", object_id=rid, extra=extra,
                             error=f"refund_pending: refund {rid} exists with status {status}; do not send another, observe it until it settles")
        if status in _rf.DEAD:
            return self._res(cap, False, _rf.FAILED, "refund_failed", object_id=rid, extra=extra,
                             error=f"refund_failed: refund {rid} has status {status}; a person decides what happens next")
        return self._res(cap, False, _rf.UNKNOWN, "unrecognised_refund_status", object_id=rid, extra=extra,
                         error=f"outcome_unknown: refund {rid} has an unrecognised status")

    # -- the pin (write-ahead record of an attempt) --
    def _record(self, key: str) -> Optional[Dict[str, Any]]:
        """The pin of an earlier, unresolved attempt with this key. A store that cannot be read is an unresolved attempt about
        which nothing is known (fail closed)."""
        try:
            rec = self._pins.get(key)
        except Exception:  # noqa: BLE001
            return {"unreadable": True}
        if rec is None:
            return None
        if not isinstance(rec, dict) or rec.get("state", "completed") != "completed":       # not a record this adapter wrote: unresolved, nothing known
            return {"unreadable": True}
        return dict(rec)

    @staticmethod
    def _tombstone_ok(rec: Mapping[str, Any]) -> bool:
        """Is this completed record whole? A damaged one cannot say what was done: it is neither replayed nor used to refuse."""
        f = rec.get("fields")
        return (isinstance(rec.get("sig_hash"), str) and bool(rec["sig_hash"])
                and isinstance(rec.get("charge_id"), str) and _rf.CHARGE_ID.fullmatch(rec["charge_id"]) is not None
                and isinstance(rec.get("refund_id"), str) and _rf.REFUND_ID.fullmatch(rec["refund_id"]) is not None
                and isinstance(rec.get("refund_status"), str) and isinstance(rec.get("reason"), str) and isinstance(f, dict))

    def _forget(self, key: str) -> None:
        """Stripe DEFINITELY refused the attempt this call just recorded (or it never left): drop that pin. Never used for a refund that
        exists: that is a completed record (:meth:`_complete`), which nothing deletes."""
        try:
            self._pins.delete(key)
        except Exception:  # noqa: BLE001
            pass

    def _complete(self, key: str, *, sig: str, charge_id: str, req, refund: Mapping[str, Any], sent_at: Any) -> None:
        """A refund exists for this key (applied, pending or failed): replace the pin with a TERMINAL ``completed`` record that keeps the
        request signature (which names the charge), the reason and the refund. Nothing deletes or expires it. A later request for the
        key with another charge, amount, currency or reason is refused from it (even after Stripe's 24 hour key memory, or with a lagging
        refund list); the same request replays it without a send. If it cannot be written the pin stays, which only makes the key more careful."""
        rec = {"state": "completed", "sig_hash": sig, "charge_id": charge_id, "refund_id": str(refund.get("id", "")),
               "refund_status": refund.get("status"), "sent_at": sent_at if isinstance(sent_at, (int, float)) and not isinstance(sent_at, bool) else None,
               "reason": req.reason,
               "fields": {"amount": refund.get("amount"), "currency": refund.get("currency"), "charge": refund.get("charge") or charge_id,
                          "action_id": req.action_id}}
        try:
            self._pins.put(key, rec)
        except Exception:  # noqa: BLE001
            pass

    def _store_usable(self) -> bool:
        p = self._pins
        if p is None:
            return False
        if self._ephemeral:
            return True
        # EXACTLY a registered persistent class (SqlitePinStore): a subclass, or a double that sets durable = True, is refused
        return (type(p) in _DURABLE_STORE_TYPES and getattr(p, "durable", False) is True
                and callable(getattr(p, "put_if_absent", None)) and callable(getattr(p, "replace_if", None)))

    def _no_pin_store(self, cap: str, key: str = "") -> ProviderResult:
        reason = "pin_store_required" if self._pins is None else "pin_store_not_durable"
        return self._res(cap, False, _rf.NOT_APPLIED, reason, extra={"idempotency_key": key},
                         error=f"validation_failed: {reason}: refunds need a durable pin_store (SqlitePinStore, which declares durable=True, with an atomic "
                               "first write): without one an attempt could be forgotten by a restart and its key re-used with another request; nothing was sent")

    def _write_pin(self, cap: str, key: str, pending: Optional[Mapping[str, Any]], pin: Dict[str, Any]) -> Optional[ProviderResult]:
        """Record the attempt BEFORE it can be sent, as one atomic step, then read it back. A first attempt is written only if no record
        exists (a second process that recorded its attempt in between wins and this one sends nothing); a retry replaces the record only
        if it is still the one that was read. A store that does not hand back what it was given (a no-op, a stale read) is not a durable
        record: nothing is sent."""
        was = pending is not None
        try:
            won = self._pins.replace_if(key, dict(pending), dict(pin)) if was else self._pins.put_if_absent(key, dict(pin))
            back = self._pins.get(key)
        except Exception:  # noqa: BLE001
            return self._refuse(cap, "pin_store_failed", "the attempt could not be recorded durably; nothing was sent", prior=was, key=key)
        if won is not True:
            return self._unknown(cap, "pin_changed_concurrently" if was else "attempt_recorded_concurrently",
                                 "the record of this key changed while the attempt was being recorded: another attempt is on record; nothing was sent", key=key)
        if not (isinstance(back, dict) and all(back.get(f) == pin[f] for f in ("sig_hash", "sent_at", "charge_id", "attempt"))):
            return self._refuse(cap, "pin_store_unverified", "the pin store did not return the attempt it was just given (not durable?); nothing was sent",
                                prior=was, key=key)
        return None

    def _refund(self, cap: str, request: Mapping[str, Any]) -> ProviderResult:
        if not self._store_usable():                                # no durable record, no refund path: before anything else
            return self._no_pin_store(cap)
        try:
            req = _rf.validate_refund_request(request)
        except Refusal as e:
            return self._refuse(cap, e.reason, e.detail)
        try:
            self._bearer()
        except Refusal as e:
            return self._refuse(cap, e.reason, e.detail, key=req.key)
        with self._lock:
            if req.key in self._inflight:
                return self._unknown(cap, "request_in_flight", "another call with this idempotency key is still running", key=req.key)
            prior = self._record(req.key)
            if prior is not None and prior.get("state") == "completed" and not self._tombstone_ok(prior):
                return self._refuse(cap, "completed_record_corrupt", "the completed record of this key is damaged: a person must reconcile it", prior=True, key=req.key)
            if prior is not None and prior.get("state") != "completed":      # a completed record needs no probe: it is final
                gate = self._gate(cap, req, prior)
                if gate is not None:
                    return gate
            self._inflight.add(req.key)
        try:
            return self._refund_flow(cap, req, prior)
        finally:
            with self._lock:
                self._inflight.discard(req.key)

    @staticmethod
    def _differs(rec: Mapping[str, Any], req, charge_id: str) -> bool:
        """Is this request another one than the one on record (a pin or a completed record)? The charge, the amount or the full intent, the
        currency and the reason must all be the same."""
        return (rec.get("sig_hash") != _rf.request_signature(charge_id, req.amount, req.currency, req.full)
                or rec.get("charge_id") != charge_id or not _rf.same_reason(rec.get("reason"), req.reason))

    def _gate(self, cap: str, req, prior: Mapping[str, Any]) -> Optional[ProviderResult]:
        """An earlier attempt with this key is on record. Re-sending needs: the SAME request as the pinned one, a probe token issued
        by an ABSENT, complete probe of this key and target AFTER that attempt ended (single use; any send since discards it), and
        Stripe's idempotency window still open (measured from the pinned time of the first attempt)."""
        if prior.get("unreadable"):
            return self._unknown(cap, "pin_store_unreadable", "the record of earlier attempts could not be read: reconcile before any send", key=req.key)
        clearance = self._clearances.pop(req.key, None)            # single use, whatever happens next
        if req.target_kind == "charge" and self._differs(prior, req, req.target_id):     # a payment intent is checked once its charge is known
            return self._refuse(cap, "request_changed", "this request differs from the earlier attempt with this key", prior=True, key=req.key)
        if not (req.probe_token and clearance and clearance == (req.probe_token, req.target_kind, req.target_id)):
            return self._unknown(cap, "probe_required", "an earlier attempt with this key is unresolved: run billing.refund.probe and retry with its probe_token", key=req.key)
        sent_at = prior.get("sent_at")
        if not isinstance(sent_at, (int, float)) or isinstance(sent_at, bool):
            return self._unknown(cap, "dispatch_time_unknown", "the time of the first attempt is not on record, so the idempotency window cannot be checked", key=req.key)
        if self._clock() - float(sent_at) >= _rf.IDEMPOTENCY_WINDOW_S:
            return self._unknown(cap, "idempotency_window_elapsed", "Stripe no longer de-duplicates this key: a person must reconcile it", key=req.key)
        return None

    def _refund_flow(self, cap: str, req, prior: Optional[Mapping[str, Any]]) -> ProviderResult:
        key, was = req.key, prior is not None
        done = prior if was and prior.get("state") == "completed" else None
        pending = None if done is not None else prior
        # 1. which charge
        if req.target_kind == "charge":
            charge_id = req.target_id
        else:
            st, pi, err = self._get_safe(f"payment_intents/{path_segment(req.target_id)}")
            latest = pi.get("latest_charge") if isinstance(pi, dict) else None
            if err or st != 200 or pi.get("id") != req.target_id or pi.get("status") != "succeeded" or not (isinstance(latest, str) and _rf.CHARGE_ID.fullmatch(latest)):
                return self._refuse(cap, "payment_intent_unusable", err or "the payment intent is unreadable, not succeeded, or does not name its charge as an id", prior=was, key=key)
            charge_id = latest
        sig = _rf.request_signature(charge_id, req.amount, req.currency, req.full)
        # 1b. the record of this key, held against the RESOLVED charge: a completed action answers from its record (it never sends); an
        # unresolved attempt may only be retried as the very same request
        if done is not None:
            if self._differs(done, req, charge_id):
                return self._res(cap, False, _rf.NOT_APPLIED, "idempotency_key_reuse", object_id=str(done.get("refund_id") or ""),
                                 error="validation_failed: idempotency_key_reuse: this key already completed a different refund request (another charge, amount, currency or reason)",
                                 extra={"idempotency_key": key, "existing_refund_id": done.get("refund_id")})
            raw = dict(done.get("fields") or {}, id=done.get("refund_id"), status=done.get("refund_status"))
            if done.get("refund_status") in _rf.IN_PROGRESS:                       # not settled yet: ask Stripe again, and settle the record when it says so
                fresh = self._read_refund(done["refund_id"], key, charge_id)
                if fresh is not None and fresh.get("status") != done.get("refund_status"):
                    raw = fresh
                    if fresh.get("status") in (_rf.SETTLED, *_rf.DEAD, *_rf.IN_PROGRESS):
                        self._complete(key, sig=sig, charge_id=charge_id, req=req, refund=fresh, sent_at=done.get("sent_at"))
            return self._refund_result(cap, raw, key, replayed=True)
        if pending is not None and self._differs(pending, req, charge_id):
            return self._refuse(cap, "request_changed", "this request differs from the earlier attempt with this key (another charge, amount, currency or reason)", prior=True, key=key)
        # 2. Stripe is the second memory: a refund that already carries this key is returned, never duplicated
        refunds, problem = self._list_refunds("charge", charge_id)
        if refunds is None:
            return self._refuse(cap, "precheck_lookup_failed", f"the refund list could not be read completely ({problem}); nothing was sent", prior=was, key=key)
        hits = [r for r in refunds if _md(r).get(_rf.META_IDEMPOTENCY_KEY) == key]
        if len(hits) > 1:
            return self._unknown(cap, "several_refunds_for_key", f"{len(hits)} refunds carry this key", key=key,
                                 extra={"refund_ids": [h["id"] for h in hits]})
        if hits:
            found = hits[0]
            # a refund in Stripe's list is matched on what Stripe stores (key, charge, currency, signature, action), NEVER on the reason: a refund
            # made by the enterprise adapter sends none. The reason stays pinned in this adapter's own records.
            fmd = _md(found)
            fcur = found.get("currency")
            if (fmd.get(_rf.META_REQUEST_SIG) != sig or found.get("charge") != charge_id
                    or not (isinstance(fcur, str) and fcur.lower() == req.currency)
                    or (META_ACTION in fmd and fmd[META_ACTION] != req.action_id)):
                return self._res(cap, False, _rf.NOT_APPLIED, "idempotency_key_reuse", object_id=str(found["id"]),
                                 error="validation_failed: idempotency_key_reuse: a refund already exists for this key and a different request",
                                 extra={"idempotency_key": key, "existing_refund_id": found["id"]})
            if not req.full and found.get("amount") != req.amount:
                return self._unknown(cap, "found_refund_differs", "the refund found for this key has another amount than requested", key=key,
                                     extra={"existing_refund_id": found["id"]})
            res = self._refund_result(cap, found, key, replayed=True)
            if res.data["outcome"] != _rf.UNKNOWN:
                self._complete(key, sig=sig, charge_id=charge_id, req=req, refund=found, sent_at=(pending or {}).get("sent_at"))
            return res
        # 3. the charge, and what it still allows
        st, ch, err = self._get_safe(f"charges/{path_segment(charge_id)}")
        if err or st != 200 or not isinstance(ch, dict):
            return self._refuse(cap, "charge_unreadable", err or f"the charge could not be read (HTTP {st})", prior=was, key=key)
        try:
            remaining = _rf.charge_facts(ch, charge_id, req.currency)
            if req.target_kind == "payment_intent" and ch.get("payment_intent") != req.target_id:
                raise Refusal("charge_mismatch", "the charge does not belong to the payment intent")
            amount = remaining if req.full else req.amount
            if amount > remaining:
                raise Refusal("amount_exceeds_remaining", f"{amount} requested but only {remaining} remains refundable")
            if req.currency in _rf.THREE_DECIMAL and amount % 10:
                raise Refusal("amount_not_valid_for_currency", f"{req.currency} is a three-decimal currency: Stripe wants a multiple of 10")
            if was and amount != (pending or {}).get("amount"):
                raise Refusal("amount_changed", "the amount to send differs from the earlier unresolved attempt")
        except Refusal as e:
            return self._refuse(cap, e.reason, e.detail, prior=was, key=key)
        # 4. write-ahead: the attempt is on record BEFORE it can reach Stripe; no record, no send
        params: Dict[str, Any] = {"charge": charge_id, "amount": amount}
        if req.reason:
            params["reason"] = req.reason
        for k, v in _rf.metadata_for(req, sig).items():
            params[f"metadata[{k}]"] = v
        sent_at = pending["sent_at"] if pending is not None and isinstance(pending.get("sent_at"), (int, float)) else self._clock()
        attempt = (pending.get("attempt") if pending is not None and _rf.is_int(pending.get("attempt")) else 0) + 1
        pin = {"sent_at": sent_at, "sig_hash": sig, "charge_id": charge_id, "reason": req.reason, "attempt": attempt,
               "target_kind": req.target_kind, "target_id": req.target_id, "amount": amount}
        refused = self._write_pin(cap, key, pending, pin)
        if refused is not None:
            return refused
        with self._lock:                                            # any token minted before this send no longer proves anything
            self._clearances.pop(key, None)
            self._epoch += 1
            self._started[key] = self._epoch
            self._started.move_to_end(key)
            while len(self._started) > _STARTED_LIMIT:
                self._started.popitem(last=False)
        # 5. send: SAME key, explicit amount, our metadata
        try:
            status, data, err = self._post_refund(params, key)
        except Refusal as e:                                        # failed before sending: nothing is unresolved by THIS call
            if not was:
                self._forget(key)
            return self._refuse(cap, e.reason, e.detail, prior=was, key=key)
        extra = {"charge": charge_id, "amount": amount, "currency": req.currency}
        if err:
            return self._unknown(cap, "no_answer", f"{err}: the refund may or may not have been applied; probe before anything else", key=key, extra=extra)
        etype, emsg = _error(data)
        if status == 200 and self._matches_request(data, charge_id, amount, req):
            res = self._refund_result(cap, data, key, replayed=False)
            if res.data["outcome"] != _rf.UNKNOWN:
                self._complete(key, sig=sig, charge_id=charge_id, req=req, refund=data, sent_at=sent_at)
            return res
        if status in _rf.DEFINITE_REJECTION_STATUSES and etype and etype != "idempotency_error":     # a parsed Stripe error object, not a proxy's page
            if was:                                                 # the earlier attempt may still have applied
                return self._unknown(cap, "rejected_after_unresolved_attempt", f"HTTP {status}: {emsg}", key=key, extra=extra)
            self._forget(key)
            return self._res(cap, False, _rf.NOT_APPLIED, "rejected_by_provider", extra=dict(extra, idempotency_key=key, http_status=status),
                             error=f"rejected: {_bal.clean_text(emsg) or 'refund failed'}")
        why = "answer_does_not_match_request" if status == 200 else ("idempotency_error" if etype == "idempotency_error" else f"http_{status}")
        return self._unknown(cap, why, f"HTTP {status}: the refund may or may not have been applied; probe before anything else", key=key,
                             extra=dict(extra, http_status=status))

    def _read_refund(self, refund_id: str, key: str, charge_id: str) -> Optional[Dict[str, Any]]:
        """Re-read ONE refund (GET only). Returned only if it is that refund, still carries this key and belongs to this charge, and
        has a status this adapter knows; anything else (unreadable, another refund, no key) is ``None`` and the recorded state stands."""
        st, data, err = self._get_safe(f"refunds/{path_segment(refund_id)}")
        if (err or st != 200 or not isinstance(data, dict) or data.get("id") != refund_id or data.get("charge") != charge_id
                or _md(data).get(_rf.META_IDEMPOTENCY_KEY) != key
                or data.get("status") not in (_rf.SETTLED, *_rf.DEAD, *_rf.IN_PROGRESS)):
            return None
        return data

    @staticmethod
    def _matches_request(data: Any, charge_id: str, amount: int, req) -> bool:
        if not isinstance(data, dict):
            return False
        rid, cur = data.get("id"), data.get("currency")
        return (isinstance(rid, str) and _rf.REFUND_ID.fullmatch(rid) is not None and data.get("charge") == charge_id
                and _rf.is_int(data.get("amount")) and data["amount"] == amount
                and isinstance(cur, str) and cur.lower() == req.currency and _rf.same_reason(data.get("reason"), req.reason)
                and _md(data).get(_rf.META_IDEMPOTENCY_KEY) == req.key)

    def _list_refunds(self, param: str, value: str):
        """Every refund of a charge (or payment intent), paged to the END (``has_more`` honoured). Returns ``(rows, "")`` only for a
        complete, well-formed list; otherwise ``(None, why)``. A partial list is never returned: it would read as absence."""
        rows: list = []
        cursor = ""
        for _ in range(_rf.PROBE_MAX_PAGES):
            q: Dict[str, Any] = {param: value, "limit": _rf.PROBE_PAGE_LIMIT}
            if cursor:
                q["starting_after"] = cursor
            st, data, err = self._get_safe("refunds?" + urllib.parse.urlencode(q))
            if err or st != 200:
                return None, err or f"HTTP {st}"
            page, more = data.get("data") if isinstance(data, dict) else None, data.get("has_more") if isinstance(data, dict) else None
            if not isinstance(page, list) or not isinstance(more, bool):
                return None, "unexpected list shape"
            for r in page:
                if not (isinstance(r, dict) and isinstance(r.get("id"), str) and _rf.REFUND_ID.fullmatch(r["id"])):
                    return None, "unexpected refund shape"
            rows.extend(page)
            if not more:
                return rows, ""
            if not page or page[-1]["id"] == cursor:
                return None, "the list does not advance"
            cursor = page[-1]["id"]
        return None, "more refunds than the page budget"

    def _probe(self, cap: str, request: Mapping[str, Any]) -> ProviderResult:
        """Look the refund for a key up at Stripe (GET only). Matches on the FULL key. Give the request (amount or full_refund, currency)
        to also check the refund is the one that request describes; without it a refund found by key is ``found_unverified`` and
        never ok."""
        def inconclusive(reason: str, detail: str, **extra: Any) -> ProviderResult:
            res = self._res(cap, False, "inconclusive", reason, error=f"inconclusive: {reason}: {_bal.clean_text(detail)}",
                            extra=dict(verdict="inconclusive", **extra))
            return ProviderResult(ok=False, capability=cap, data=res.data, error=res.error, retryable=reason == "read_failed")
        try:
            kind, target = _rf.validate_target(request)
            if any(k in request for k in ("amount", "full_refund", "currency")):
                rr = _rf.validate_refund_request(request)
                key = rr.key
            elif "mission_id" in request or "action_id" in request:
                _m, _a, key = _rf.validate_identity(request)
                rr = None
            else:
                key, rr = _rf.validate_idempotency_key(request.get("idempotency_key")), None
        except Refusal as e:
            return self._res(cap, False, _rf.NOT_APPLIED, e.reason, error=f"validation_failed: {e.reason}: {e.detail}", extra={"verdict": "inconclusive"})
        with self._lock:
            if key in self._inflight:
                return inconclusive("request_in_flight", "a send with this key is in flight: probe after it has finished", idempotency_key=key)
            epoch = self._started.get(key, 0)
        rows, problem = self._list_refunds(kind, target)
        if rows is None:
            return inconclusive("read_failed", problem, idempotency_key=key)
        hits = [r for r in rows if _md(r).get(_rf.META_IDEMPOTENCY_KEY) == key]
        if len(hits) > 1:
            return inconclusive("several_refunds_for_key", f"{len(hits)} refunds carry this key", idempotency_key=key,
                                refunds=[_rf.refund_summary(h) for h in hits])
        if not hits:
            with self._lock:
                if key in self._inflight or self._started.get(key, 0) != epoch:      # a send started or ran while this list was read
                    return inconclusive("attempt_during_probe", "a send with this key ran while the list was being read: probe again", idempotency_key=key)
                token = uuid.uuid4().hex
                self._clearances[key] = (token, kind, target)
                self._clearances.move_to_end(key)
                while len(self._clearances) > _CLEARANCE_LIMIT:
                    self._clearances.popitem(last=False)
            return self._res(cap, True, "absent", "no_refund_for_key", extra={
                "verdict": "absent", "idempotency_key": key, "complete": True, "scanned": len(rows), "probe_token": token, "refunds": []})
        found = hits[0]
        summary = _rf.refund_summary(found)
        sig, charge_id = "", ""
        if rr is not None:                                           # the signature names the RESOLVED charge
            if kind == "charge":
                charge_id = target
            else:
                st, pi, err = self._get_safe(f"payment_intents/{path_segment(target)}")
                latest = pi.get("latest_charge") if isinstance(pi, dict) else None
                if err or st != 200 or pi.get("id") != target or not (isinstance(latest, str) and _rf.CHARGE_ID.fullmatch(latest)):
                    return inconclusive("read_failed", err or "the payment intent does not name its charge", idempotency_key=key, refunds=[summary])
                charge_id = latest
            sig = _rf.request_signature(charge_id, rr.amount, rr.currency, rr.full)
        if sig and (_md(found).get(_rf.META_REQUEST_SIG) != sig or found.get("charge") != charge_id):
            return inconclusive("key_reused_for_different_request", "a refund carries this key but another request's signature",
                                idempotency_key=key, refunds=[summary])
        base = {"idempotency_key": key, "complete": True, "scanned": len(rows), "refunds": [summary], "refund_status": found.get("status")}
        if not sig:
            return self._res(cap, False, _rf.UNKNOWN, "found_unverified_request", object_id=str(found["id"]),
                             error="found_unverified_request: a refund carries this key but no request was given to confirm it is the same refund",
                             extra=dict(base, verdict="found_unverified"))
        res = self._refund_result(cap, found, key, replayed=True)
        if res.data["outcome"] != _rf.UNKNOWN:                       # the refund exists: nothing is unresolved any more, and the key is finished
            known = self._record(key) or {}
            if known.get("state") != "completed" or known.get("refund_status") != found.get("status"):      # also settles a pending record
                self._complete(key, sig=sig, charge_id=charge_id, req=rr, refund=found, sent_at=known.get("sent_at"))
        return self._res(cap, res.ok, res.data["outcome"], "refund_for_key", object_id=res.provider_object_id,
                         error=res.error, extra=dict(base, verdict="found"))

    # ── payout reads (GET only) ──────────────────────────────────────────────────
    def _list_all(self, path: str, params: Mapping[str, Any], max_pages: int):
        import urllib.parse as up
        problem: Dict[str, Any] = {}

        def fetch(cursor: str) -> Mapping:
            p = dict(params)
            if cursor:
                p["starting_after"] = cursor
            status, data, err = self._get(f"{path}?{up.urlencode(p)}", extra_headers=_version_header())
            if err or status >= 400:
                problem.update(status=status, msg=err or _error(data)[1] or "request failed")
                raise _ListFailed()
            return data
        try:
            return _bal.paginate(fetch, max_pages=max_pages), None
        except _ListFailed:
            return None, problem
        except _bal.StripeShapeError as e:
            return None, {"status": 200, "msg": _bal.clean_text(e), "shape": True}

    def _payout_read(self, cap: Capability, request: Dict[str, Any]) -> ProviderResult:
        pid = str(request.get("payout_id") or request.get("id") or "")
        if pid and not _PAYOUT_ID.fullmatch(pid):
            return _fail(cap, "validation_failed: payout id is not a po_… identifier")
        if pid:
            status, data, err = self._get(f"payouts/{path_segment(pid)}", extra_headers=_version_header())
            if err:
                return _fail(cap, err, retry=True)
            if status >= 400:
                return _fail(cap, _error(data)[1] or "payout not found", status)
            try:
                payout = _bal.normalise_payout(data)
            except _bal.StripeShapeError as e:
                return _fail(cap, f"schema_changed: {_bal.clean_text(e)}")
            if payout["id"] != pid:
                return _fail(cap, "schema_changed: provider returned a different payout")
            return ProviderResult(ok=True, capability=cap.name, provider_object_id=pid, data=payout)
        params: Dict[str, Any] = {"limit": _bal.PAGE_LIMIT}
        for k in ("status", "arrival_date", "created"):
            if request.get(k) is not None:
                params[k] = request[k]
        rows, problem = self._list_all("payouts", params, int(request.get("max_pages", _bal.DEFAULT_MAX_PAGES)))
        if problem:
            return _fail(cap, problem["msg"], problem.get("status", 0))
        try:
            return ProviderResult(ok=True, capability=cap.name, data={"payouts": [_bal.normalise_payout(r) for r in rows]})
        except _bal.StripeShapeError as e:
            return _fail(cap, f"schema_changed: {_bal.clean_text(e)}")

    def _balance_transactions(self, cap: Capability, request: Dict[str, Any]) -> ProviderResult:
        pid = str(request.get("payout_id") or request.get("payout") or "")
        if not _PAYOUT_ID.fullmatch(pid):
            return _fail(cap, "validation_failed: payout id is not a po_… identifier")
        status, data, err = self._get(f"payouts/{path_segment(pid)}", extra_headers=_version_header())
        if err:
            return _fail(cap, err, retry=True)
        if status >= 400:
            return _fail(cap, _error(data)[1] or "payout not found", status)
        try:
            payout = _bal.normalise_payout(data)
        except _bal.StripeShapeError as e:
            return _fail(cap, f"schema_changed: {_bal.clean_text(e)}")
        if payout["id"] != pid:
            return _fail(cap, "schema_changed: provider returned a different payout")
        if not payout["automatic"]:
            return _fail(cap, "validation_failed: manual payout — Stripe does not itemise manual payouts "
                              "(balance_transactions?payout= is for automatic payouts only)")
        rows, problem = self._list_all("balance_transactions", {"payout": pid, "limit": _bal.PAGE_LIMIT},
                                       int(request.get("max_pages", _bal.DEFAULT_MAX_PAGES)))
        if problem:
            return _fail(cap, problem["msg"], problem.get("status", 0))
        try:
            lines = _bal.normalise_balance_transactions(rows, payout_id=pid)
        except _bal.StripeShapeError as e:
            return _fail(cap, f"schema_changed: {_bal.clean_text(e)}")
        totals: Dict[str, int] = {}
        for ln in lines:
            totals[ln["type"]] = totals.get(ln["type"], 0) + ln["amount"]
        return ProviderResult(ok=True, capability=cap.name, provider_object_id=pid, data={
            "payout": payout, "lines": lines, "balance_transactions": [ln["id"] for ln in lines],
            "totals": totals, "currency": payout["currency"]})

    # ── observe (re-fetch the refund by its re_… id) ────────────────────────────
    def observe(self, resource_ref: str) -> Observation:
        if not resource_ref:
            return Observation(resource_ref=resource_ref, found=False)
        if resource_ref.startswith("po_"):                                   # a payout re-observes by its po_… id
            status, data, err = self._get(f"payouts/{path_segment(resource_ref)}", extra_headers=_version_header())
            found = not err and status < 400 and str(data.get("id", "")) == resource_ref
            return Observation(resource_ref=resource_ref, data=data if found else {}, found=found)
        status, data, err = self._get(f"refunds/{path_segment(resource_ref)}")
        found = not err and status < 400 and str(data.get("id", "")) == resource_ref
        return Observation(resource_ref=resource_ref, data=data if found else {}, found=found)

    # ── transport helpers (secret key resolved at use, never logged) ────────────
    def _auth_header(self, credential_ref: str = "") -> Dict[str, str]:
        mat = self._material(credential_ref)
        key = mat.get("api_key") or mat.get("access_token", "")
        return {"Authorization": f"Bearer {key}"}

    def _bearer(self) -> Dict[str, str]:
        """The Authorization header, or :class:`Refusal` when the key cannot be resolved or cannot be sent as a header. Checked
        BEFORE any refund request is built, so a credential problem is a clean refusal and never an UNKNOWN."""
        try:
            auth = self._auth_header()
        except Exception as e:  # noqa: BLE001 - nothing has been sent
            raise Refusal("credential_unavailable", f"the Stripe key could not be resolved ({type(e).__name__})") from None
        if not re.fullmatch(r"Bearer [\x21-\x7e]+", auth.get("Authorization", "")):
            raise Refusal("credential_unavailable", "the Stripe key is missing or cannot be sent as a header")
        return auth

    def _post_refund(self, params: Mapping[str, Any], key: str):
        """The ONE write this adapter can make: ``POST /v1/refunds`` with an Idempotency-Key. The path is fixed here, never taken
        from a request. Returns ``(status, json, err)``; ``err`` is non-empty when no usable answer arrived (the request may
        still have been applied). A failure BEFORE anything is sent (an unusable credential, a header that cannot be sent)
        raises :class:`Refusal`, never an UNKNOWN."""
        # defence in depth: this is the only write, so it re-checks what the caller of it already validated
        if not (_rf.is_int(params.get("amount")) and 0 < params["amount"] <= _rf.MAX_AMOUNT and isinstance(params.get("charge"), str)
                and _rf.CHARGE_ID.fullmatch(params["charge"]) and _rf.IDEMPOTENCY_KEY.fullmatch(key)):
            raise Refusal("internal_guard", "a refund needs an integer amount, a charge id and an idempotency key")
        auth = self._bearer()
        headers = {"Content-Type": "application/x-www-form-urlencoded", **auth, "Idempotency-Key": key, **_version_header()}
        body = urllib.parse.urlencode(params).encode("utf-8")
        try:
            resp: Response = self._transport.request("POST", _API + "refunds", headers=headers, body=body)
        except TransportTimeout:
            return 0, {}, "timeout"
        except Exception as e:  # noqa: BLE001 - a request may have left: ambiguous
            return 0, {}, f"transport_error ({type(e).__name__})"
        return resp.status, (resp.json or {}), ""

    def _get_safe(self, path: str):
        """A GET that never raises: ``(status, json, err)``; ``err`` is non-empty when no answer was received."""
        try:
            return self._get(path, extra_headers=_version_header())
        except Exception as e:  # noqa: BLE001
            return 0, {}, f"transport_error ({type(e).__name__})"

    def _get(self, path: str, *, credential_ref: str = "", extra_headers: Optional[Mapping[str, str]] = None):
        try:
            resp = self._transport.request("GET", _API + path,
                                           headers={**self._auth_header(credential_ref), **(extra_headers or {})})
        except TransportTimeout:
            return 0, {}, "timeout"
        return resp.status, (resp.json or {}), ""


def _md(row: Any) -> Dict[str, Any]:
    """A refund's metadata as a dict, whatever Stripe (or a proxy) sent: anything else is "no metadata"."""
    md = row.get("metadata") if isinstance(row, dict) else None
    return md if isinstance(md, dict) else {}


def _version_header() -> Dict[str, str]:
    import os
    v = os.environ.get("STRIPE_API_VERSION", _bal.STRIPE_API_VERSION)
    return {"Stripe-Version": v} if v else {}


def _fail(cap: Capability, msg: str, status: int = 0, retry: bool = False) -> ProviderResult:
    return ProviderResult(ok=False, capability=cap.name, error=msg,
                          retryable=retry or status == 429 or status >= 500 or status == 0)


def _error(data: Any) -> Tuple[str, str]:
    """Stripe wraps failures as ``{"error": {"type": …, "message": …}}`` — return
    ``(type, message)``; ``("", "")`` when the body is not a Stripe error."""
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            return str(err.get("type", "")), str(err.get("message") or err.get("code") or "error")
    return "", ""
