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
    ``amount`` (minor units) OR ``full_refund=True``, an explicit ``currency`` equal to the charge's, and an
    ``idempotency_key`` (derive it with :func:`.stripe_refund_core.refund_idempotency_key`). A full refund is sent as an
    EXPLICIT amount, never as an omitted one (Stripe reads a missing amount as "the whole charge"). The charge is read first
    and a disputed, uncaptured, unsuccessful or fully refunded charge, a currency mismatch or an amount above what remains
    is refused with nothing sent. The refund list of the charge is read before EVERY send, and a refund that already
    carries this key is returned, never duplicated. The result's ``data["outcome"]`` is ``applied`` (a succeeded refund),
    ``not_applied``, ``unknown`` (a timeout, 5xx, 429, redirect, 409 or ambiguous answer; the caller must probe) or
    ``pending`` / ``failed`` (a refund exists but is not settled); ``retryable`` is ALWAYS False. Returns a refund whose id is
    ``re_…``, the handle re-observed via ``GET /v1/refunds/{id}``.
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
from .stripe_refund_core import Refusal, refund_idempotency_key  # noqa: F401  (re-exported: the stable key a caller derives)

_API = "https://api.stripe.com/v1/"
_PAYOUT_ID = re.compile(r"^po_[A-Za-z0-9_]{3,80}$")


class _ListFailed(Exception):
    """A page of a list request failed; the details travel in the caller's ``problem`` dict."""


class StripeAdapter(BaseAdapter):
    provider = "stripe"

    def __init__(self, *, transport, resolver, credential_ref="", clock=time.time) -> None:
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._clock = clock
        self._lock = threading.RLock()
        # Refund state, in memory ONLY. A restart forgets it; what survives a restart is Stripe-side: the refund list is read
        # for the key before every send (see _refund_flow) and Stripe's own 24 h idempotency replay.
        self._inflight: set = set()           # keys being sent right now: a second concurrent call is refused
        self._unresolved: Dict[str, Dict[str, Any]] = {}   # key -> an ambiguous attempt: no re-send until probed
        self._clearances: Dict[str, Tuple[str, str, str]] = {}   # key -> (token, target kind, target id) of an ABSENT probe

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

    # ── refunds: fail-closed (rules in stripe_refund_core) ────────────────────────────────────────────────
    # Every result carries data["outcome"], data["reason"] and data["retryable"] (always False); ProviderResult.retryable is
    # always False for a refund. ok is True only for a SUCCEEDED refund.

    @staticmethod
    def _res(cap: str, ok: bool, outcome: str, reason: str, *, error: str = "", object_id: str = "",
             extra: Optional[Mapping[str, Any]] = None) -> ProviderResult:
        data = {"outcome": outcome, "reason": reason, "retryable": False, **(extra or {})}
        return ProviderResult(ok=ok, capability=cap, data=data, provider_object_id=object_id, error=error, retryable=False)

    def _refuse(self, cap: str, reason: str, detail: str, *, prior: bool = False, key: str = "",
                extra: Optional[Mapping[str, Any]] = None) -> ProviderResult:
        """Nothing was sent by this call. When an EARLIER attempt with this key was ambiguous, a refusal is UNKNOWN, not
        NOT_APPLIED: that attempt may have applied, and a caller must not read "not applied" into it."""
        e = dict(extra or {}, idempotency_key=key, earlier_attempt_unresolved=prior)
        if prior:
            return self._res(cap, False, _rf.UNKNOWN, reason, error=f"outcome_unknown: {reason}: {_bal.clean_text(detail)}", extra=e)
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

    def _refund(self, cap: str, request: Mapping[str, Any]) -> ProviderResult:
        try:
            req = _rf.validate_refund_request(request)
        except Refusal as e:
            raw_key = request.get("idempotency_key")
            return self._refuse(cap, e.reason, e.detail, key=raw_key if isinstance(raw_key, str) and _rf.IDEMPOTENCY_KEY.fullmatch(raw_key) else "")
        try:
            self._bearer()
        except Refusal as e:
            return self._refuse(cap, e.reason, e.detail, key=req.key)
        with self._lock:
            if req.key in self._inflight:
                return self._unknown(cap, "request_in_flight", "another call with this idempotency key is still running", key=req.key)
            prior = self._unresolved.get(req.key)
            if prior is not None:
                gate = self._gate(cap, req, prior)
                if gate is not None:
                    return gate
            self._inflight.add(req.key)
        try:
            return self._refund_flow(cap, req, prior)
        finally:
            with self._lock:
                self._inflight.discard(req.key)

    def _gate(self, cap: str, req, prior: Mapping[str, Any]) -> Optional[ProviderResult]:
        """An earlier attempt with this key was ambiguous. Re-sending needs: the SAME request, a probe token issued by an ABSENT,
        complete probe of this key and target (single use), and Stripe's idempotency window still open."""
        clearance = self._clearances.pop(req.key, None)            # single use, whatever happens next
        if req.sig != prior["sig"]:
            return self._unknown(cap, "request_changed", "an earlier attempt with this key is unresolved and this request differs from it", key=req.key)
        if not (req.probe_token and clearance and clearance == (req.probe_token, req.target_kind, req.target_id)):
            return self._unknown(cap, "probe_required", "an earlier attempt with this key is unresolved: run billing.refund.probe and retry with its probe_token", key=req.key)
        if self._clock() - prior["sent_at"] >= _rf.IDEMPOTENCY_WINDOW_S:
            return self._unknown(cap, "idempotency_window_elapsed", "Stripe no longer de-duplicates this key: a person must reconcile it", key=req.key)
        return None

    def _refund_flow(self, cap: str, req, prior: Optional[Mapping[str, Any]]) -> ProviderResult:
        key, was = req.key, prior is not None
        # 1. which charge
        if req.target_kind == "charge":
            charge_id = req.target_id
        else:
            st, pi, err = self._get_safe(f"payment_intents/{path_segment(req.target_id)}")
            latest = pi.get("latest_charge") if isinstance(pi, dict) else None
            if err or st != 200 or pi.get("id") != req.target_id or pi.get("status") != "succeeded" or not (isinstance(latest, str) and _rf.CHARGE_ID.fullmatch(latest)):
                return self._refuse(cap, "payment_intent_unusable", err or "the payment intent is unreadable, not succeeded, or does not name its charge as an id", prior=was, key=key)
            charge_id = latest
        # 2. Stripe is the memory: a refund that already carries this key is returned, never duplicated (survives a restart)
        refunds, problem = self._list_refunds("charge", charge_id)
        if refunds is None:
            return self._unknown(cap, "precheck_lookup_failed", f"the refund list could not be read completely ({problem}); nothing was sent by this call", key=key)
        hits = [r for r in refunds if (r.get("metadata") or {}).get(_rf.META_IDEMPOTENCY_KEY) == key]
        if len(hits) > 1:
            return self._unknown(cap, "several_refunds_for_key", f"{len(hits)} refunds carry this key", key=key,
                                 extra={"refund_ids": [h["id"] for h in hits]})
        if hits:
            found = hits[0]
            if (found.get("metadata") or {}).get(_rf.META_REQUEST_SIG) != req.sig or found.get("charge") != charge_id:
                return self._res(cap, False, _rf.NOT_APPLIED, "idempotency_key_reuse", object_id=str(found["id"]),
                                 error="validation_failed: idempotency_key_reuse: a refund already exists for this key and a different request",
                                 extra={"idempotency_key": key, "existing_refund_id": found["id"]})
            if not req.full and found.get("amount") != req.amount:
                return self._unknown(cap, "found_refund_differs", "the refund found for this key has another amount than requested", key=key,
                                     extra={"existing_refund_id": found["id"]})
            with self._lock:
                self._unresolved.pop(key, None)
            return self._refund_result(cap, found, key, replayed=True)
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
            if was and amount != prior["amount"]:
                raise Refusal("amount_changed", "the amount to send differs from the earlier unresolved attempt")
        except Refusal as e:
            return self._refuse(cap, e.reason, e.detail, prior=was, key=key)
        # 4. send: SAME key, explicit amount, our metadata
        params: Dict[str, Any] = {"charge": charge_id, "amount": amount}
        if req.reason:
            params["reason"] = req.reason
        for k, v in _rf.metadata_for(req).items():
            params[f"metadata[{k}]"] = v
        with self._lock:
            self._unresolved[key] = {"sig": req.sig, "amount": amount, "charge_id": charge_id,
                                     "sent_at": prior["sent_at"] if was else self._clock()}
        try:
            status, data, err = self._post_refund(params, key)
        except Refusal as e:                                        # failed before sending: nothing is unresolved
            with self._lock:
                if not was:
                    self._unresolved.pop(key, None)
            return self._refuse(cap, e.reason, e.detail, prior=was, key=key)
        extra = {"charge": charge_id, "amount": amount, "currency": req.currency}
        if err:
            return self._unknown(cap, "no_answer", f"{err}: the refund may or may not have been applied; probe before anything else", key=key, extra=extra)
        etype, emsg = _error(data)
        if status == 200 and self._matches_request(data, charge_id, amount, req):
            with self._lock:
                self._unresolved.pop(key, None)
            return self._refund_result(cap, data, key, replayed=False)
        if status in _rf.DEFINITE_REJECTION_STATUSES and etype != "idempotency_error":
            if was:                                                 # the earlier attempt may still have applied
                return self._unknown(cap, "rejected_after_unresolved_attempt", f"HTTP {status}: {emsg}", key=key, extra=extra)
            with self._lock:
                self._unresolved.pop(key, None)
            return self._res(cap, False, _rf.NOT_APPLIED, "rejected_by_provider", extra=dict(extra, idempotency_key=key, http_status=status),
                             error=f"rejected: {_bal.clean_text(emsg) or 'refund failed'}")
        why = "answer_does_not_match_request" if status == 200 else ("idempotency_error" if etype == "idempotency_error" else f"http_{status}")
        return self._unknown(cap, why, f"HTTP {status}: the refund may or may not have been applied; probe before anything else", key=key,
                             extra=dict(extra, http_status=status))

    @staticmethod
    def _matches_request(data: Any, charge_id: str, amount: int, req) -> bool:
        if not isinstance(data, dict):
            return False
        rid, md, cur = data.get("id"), data.get("metadata"), data.get("currency")
        return (isinstance(rid, str) and _rf.REFUND_ID.fullmatch(rid) is not None and data.get("charge") == charge_id
                and _rf.is_int(data.get("amount")) and data["amount"] == amount
                and isinstance(cur, str) and cur.lower() == req.currency
                and isinstance(md, dict) and md.get(_rf.META_IDEMPOTENCY_KEY) == req.key)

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
        """Look the refund for a key up at Stripe (GET only). Matches on the FULL key and, when the request is given, its signature."""
        def inconclusive(reason: str, detail: str, **extra: Any) -> ProviderResult:
            res = self._res(cap, False, "inconclusive", reason, error=f"inconclusive: {reason}: {_bal.clean_text(detail)}",
                            extra=dict(verdict="inconclusive", **extra))
            return ProviderResult(ok=False, capability=cap, data=res.data, error=res.error, retryable=reason == "read_failed")
        try:
            key = _rf.validate_idempotency_key(request.get("idempotency_key"))
            kind, target = _rf.validate_target(request)
            sig = _rf.validate_refund_request(request).sig if any(k in request for k in ("amount", "full_refund", "currency")) else ""
        except Refusal as e:
            return self._res(cap, False, _rf.NOT_APPLIED, e.reason, error=f"validation_failed: {e.reason}: {e.detail}", extra={"verdict": "inconclusive"})
        rows, problem = self._list_refunds(kind, target)
        if rows is None:
            return inconclusive("read_failed", problem, idempotency_key=key)
        hits = [r for r in rows if (r.get("metadata") or {}).get(_rf.META_IDEMPOTENCY_KEY) == key]
        if len(hits) > 1:
            return inconclusive("several_refunds_for_key", f"{len(hits)} refunds carry this key", idempotency_key=key,
                                refunds=[_rf.refund_summary(h) for h in hits])
        if not hits:
            token = uuid.uuid4().hex
            with self._lock:
                self._clearances[key] = (token, kind, target)
            return self._res(cap, True, "absent", "no_refund_for_key", extra={
                "verdict": "absent", "idempotency_key": key, "complete": True, "scanned": len(rows), "probe_token": token, "refunds": []})
        found = hits[0]
        if sig and (found.get("metadata") or {}).get(_rf.META_REQUEST_SIG) != sig:
            return inconclusive("key_reused_for_different_request", "a refund carries this key but another request's signature",
                                idempotency_key=key, refunds=[_rf.refund_summary(found)])
        return self._res(cap, True, "found", "refund_for_key", object_id=str(found["id"]),
                         extra={"verdict": "found", "idempotency_key": key, "complete": True, "scanned": len(rows),
                                "refunds": [_rf.refund_summary(found)]})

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
        if pid and not _PAYOUT_ID.match(pid):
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
        if not _PAYOUT_ID.match(pid):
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
        auth = self._bearer()
        headers = {"Content-Type": "application/x-www-form-urlencoded", **auth, "Idempotency-Key": key}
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
            return self._get(path)
        except Exception as e:  # noqa: BLE001
            return 0, {}, f"transport_error ({type(e).__name__})"

    def _get(self, path: str, *, credential_ref: str = "", extra_headers: Optional[Mapping[str, str]] = None):
        try:
            resp = self._transport.request("GET", _API + path,
                                           headers={**self._auth_header(credential_ref), **(extra_headers or {})})
        except TransportTimeout:
            return 0, {}, "timeout"
        return resp.status, (resp.json or {}), ""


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
