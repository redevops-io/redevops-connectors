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
  * ``billing.refund.execute`` (tier 4, write) — refund a charge or payment intent
    (``POST /v1/refunds`` with a form body ``{charge: ch_…}`` or ``{payment_intent: pi_…}``);
    returns a refund object whose id is ``re_…``, the reconcilable handle re-observed via
    ``GET /v1/refunds/{id}``.

Going live: pass a ``UrllibTransport`` and put a Stripe secret key (``sk_live_…`` or
``sk_test_…``) behind a ``CredentialRef`` (material ``{"api_key": "sk_…"}``). Refunds move
real money — they are high-consequence (tier 4); the Runtime gates them (authority +
envelope + verification), this adapter only executes what it is handed. Nothing here calls
Stripe until the live transport is wired.
"""
from __future__ import annotations

import re
import urllib.parse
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

_API = "https://api.stripe.com/v1/"
_PAYOUT_ID = re.compile(r"^po_[A-Za-z0-9_]{3,80}$")


class _ListFailed(Exception):
    """A page of a list request failed; the details travel in the caller's ``problem`` dict."""


class StripeAdapter(BaseAdapter):
    provider = "stripe"

    def capabilities(self) -> Tuple[Capability, ...]:
        return (
            Capability("billing.charge.find", tier=1, write=False),
            Capability("billing.refund.execute", tier=4, write=True),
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
            params: Dict[str, Any] = {}
            if request.get("charge"):
                params["charge"] = request["charge"]
            elif request.get("payment_intent"):
                params["payment_intent"] = request["payment_intent"]
            if request.get("amount") is not None:
                params["amount"] = request["amount"]
            if request.get("reason"):
                params["reason"] = request["reason"]
            # An Idempotency-Key makes a retried POST safe to replay against a live Stripe.
            extra = {"Idempotency-Key": str(request["idempotency_key"])} if request.get("idempotency_key") else {}
            status, data, err = self._post_form("refunds", params, extra_headers=extra)
            if err:
                return ProviderResult(ok=False, capability=capability.name, error=err, retryable=True)
            if status < 400 and str(data.get("id", "")).startswith("re_"):
                return ProviderResult(
                    ok=True, capability=capability.name, provider_object_id=str(data.get("id", "")),
                    data={"status": data.get("status"), "amount": data.get("amount"),
                          "charge": data.get("charge")})
            # A card/validation error (4xx) is a named, non-retryable failure; only a
            # rate-limit or a Stripe server error is worth retrying.
            return ProviderResult(ok=False, capability=capability.name,
                                  error=_error(data)[1] or "refund failed",
                                  retryable=status == 429 or status >= 500)

        return ProviderResult(ok=False, capability=capability.name, error="unhandled capability")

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

    def _post_form(self, path: str, params: Mapping[str, Any], *,
                   credential_ref: str = "", extra_headers: Optional[Mapping[str, str]] = None):
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   **self._auth_header(credential_ref), **(extra_headers or {})}
        body = urllib.parse.urlencode(params).encode("utf-8")
        try:
            resp: Response = self._transport.request("POST", _API + path, headers=headers, body=body)
        except TransportTimeout:
            return 0, {}, "timeout"
        return resp.status, (resp.json or {}), ""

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
