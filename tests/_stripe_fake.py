"""A stateful in-memory fake of the parts of Stripe the refund path touches. No network, no real key.

It models the behaviours that make refunds dangerous, because a fake that is too kind would let a broken adapter pass:
  * a refund POST WITHOUT an amount refunds the WHOLE remaining balance (Stripe's documented behaviour);
  * an Idempotency-Key replays the stored answer for the same body and answers 400 ``idempotency_error`` for a different
    body (and forgets a key after ``forget_keys()``, which is what 24 hours does);
  * the remaining balance is enforced (an over-refund is a 400), a fully refunded charge is a 400;
  * refunds are listable newest first with ``limit`` / ``starting_after`` / ``has_more``, filtered by charge or payment intent;
  * scripted faults: a timeout BEFORE the refund is applied, a timeout AFTER it was applied (the answer is lost), an HTTP
    status with or without the refund applied, and a failing or lagging refund list.
"""
from __future__ import annotations

import copy
import urllib.parse
from typing import Any, Dict, List, Optional

from redevops_connectors import Response
from redevops_connectors.transport import TransportTimeout


def charge(cid: str = "ch_TEST123", **over: Any) -> Dict[str, Any]:
    base = {"id": cid, "object": "charge", "amount": 1099, "amount_captured": 1099, "amount_refunded": 0, "captured": True,
            "currency": "usd", "disputed": False, "dispute": None, "paid": True, "payment_intent": "pi_TEST789",
            "refunded": False, "status": "succeeded", "livemode": False}
    base.update(over)
    return base


class FakeStripe:
    def __init__(self) -> None:
        self.charges: Dict[str, Dict[str, Any]] = {"ch_TEST123": charge()}
        self.payment_intents: Dict[str, Dict[str, Any]] = {
            "pi_TEST789": {"id": "pi_TEST789", "object": "payment_intent", "status": "succeeded", "latest_charge": "ch_TEST123"}}
        self.refunds: List[Dict[str, Any]] = []            # oldest first
        self.idem: Dict[str, tuple] = {}
        self.calls: List[Dict[str, Any]] = []
        self.script: List[tuple] = []                      # consumed by successive refund POSTs
        self.default_refund_status = "succeeded"
        self.hidden: set = set()                           # refund ids the list does not show yet (replication lag)
        self.page_cap: Optional[int] = None                # force small pages
        self.list_error: Optional[tuple] = None            # ("timeout",) or ("status", 500)
        self.get_errors: Dict[str, tuple] = {}             # url substring -> ("timeout",) / ("status", n)
        self._n = 0

    # ── test controls ────────────────────────────────────────────────────────────────────────────────────
    def forget_keys(self) -> None:
        """What Stripe does 24 hours after a key was first used."""
        self.idem.clear()

    def posts(self) -> List[Dict[str, Any]]:
        return [c for c in self.calls if c["method"] == "POST"]

    def writes(self) -> List[Dict[str, Any]]:
        return [c for c in self.calls if c["method"] != "GET"]

    # ── the transport ────────────────────────────────────────────────────────────────────────────────────
    def request(self, method, url, *, headers=None, body=None, timeout=30.0) -> Response:
        parts = urllib.parse.urlsplit(url)
        form = dict(urllib.parse.parse_qsl(body.decode() if isinstance(body, bytes) else (body or ""), keep_blank_values=True))
        call = {"method": method.upper(), "url": url, "path": parts.path, "query": dict(urllib.parse.parse_qsl(parts.query)),
                "headers": dict(headers or {}), "form": form, "body": body.decode() if isinstance(body, bytes) else body}
        self.calls.append(call)
        for sub, fault in self.get_errors.items():
            if method.upper() == "GET" and sub in url:
                return self._fault(fault)
        path = parts.path
        if method.upper() == "GET":
            if path.startswith("/v1/charges/"):
                c = self.charges.get(path.rsplit("/", 1)[1])
                return Response(200, json=copy.deepcopy(c)) if c else self._err(404, "invalid_request_error", "No such charge")
            if path.startswith("/v1/payment_intents/"):
                p = self.payment_intents.get(path.rsplit("/", 1)[1])
                return Response(200, json=copy.deepcopy(p)) if p else self._err(404, "invalid_request_error", "No such payment_intent")
            if path == "/v1/refunds":
                return self._list(call["query"])
            if path.startswith("/v1/refunds/"):
                rid = path.rsplit("/", 1)[1]
                r = next((x for x in self.refunds if x["id"] == rid), None)
                return Response(200, json=copy.deepcopy(r)) if r else self._err(404, "invalid_request_error", "No such refund")
            if path == "/v1/balance":
                return Response(200, json={"object": "balance", "livemode": False})
            return Response(404, json={})
        if method.upper() == "POST" and path == "/v1/refunds":
            return self._post_refund(call)
        return Response(404, json={"error": {"type": "invalid_request_error", "message": "unrecognized request URL"}})

    # ── internals ────────────────────────────────────────────────────────────────────────────────────────
    @staticmethod
    def _err(status: int, etype: str, msg: str, code: str = "") -> Response:
        return Response(status, json={"error": {"type": etype, "message": msg, **({"code": code} if code else {})}})

    @staticmethod
    def _fault(fault: tuple) -> Response:
        if fault[0] == "timeout":
            raise TransportTimeout("fake")
        return Response(fault[1], json=fault[2] if len(fault) > 2 else {"error": {"type": "api_error", "message": "boom"}})

    def _list(self, q: Dict[str, str]) -> Response:
        if self.list_error:
            return self._fault(self.list_error)
        rows = [r for r in reversed(self.refunds) if r["id"] not in self.hidden]
        if "charge" in q:
            rows = [r for r in rows if r["charge"] == q["charge"]]
        if "payment_intent" in q:
            rows = [r for r in rows if r.get("payment_intent") == q["payment_intent"]]
        if "starting_after" in q:
            ids = [r["id"] for r in rows]
            rows = rows[ids.index(q["starting_after"]) + 1:] if q["starting_after"] in ids else []
        limit = min(int(q.get("limit", 10)), self.page_cap or 100)
        page, more = rows[:limit], len(rows) > limit
        return Response(200, json={"object": "list", "url": "/v1/refunds", "has_more": more, "data": copy.deepcopy(page)})

    def _apply(self, form: Dict[str, str]) -> Dict[str, Any]:
        ch = self.charges[form["charge"]]
        remaining = ch["amount_captured"] - ch["amount_refunded"]
        amount = int(form["amount"]) if "amount" in form else remaining          # a MISSING amount refunds everything left
        self._n += 1
        md = {k[len("metadata["):-1]: v for k, v in form.items() if k.startswith("metadata[")}
        r = {"id": f"re_FAKE{self._n:04d}", "object": "refund", "amount": amount, "charge": ch["id"], "currency": ch["currency"],
             "payment_intent": ch.get("payment_intent"), "status": self.default_refund_status, "metadata": md, "reason": form.get("reason")}
        self.refunds.append(r)
        ch["amount_refunded"] += amount
        ch["refunded"] = ch["amount_refunded"] >= ch["amount_captured"]
        return r

    def _post_refund(self, call: Dict[str, Any]) -> Response:
        form, key = call["form"], call["headers"].get("Idempotency-Key", "")
        fault = self.script.pop(0) if self.script else None
        if fault and fault[0] == "timeout_before":
            raise TransportTimeout("fake")
        if fault and fault[0] == "status_before":
            return Response(fault[1], json=fault[2] if len(fault) > 2 else {"error": {"type": "api_error", "message": "boom"}})
        if key and key in self.idem:
            stored_form, stored = self.idem[key]
            resp = Response(400, json={"error": {"type": "idempotency_error", "message": "Keys for idempotent requests can only be used with the same parameters"}}) \
                if stored_form != form else stored
        else:
            ch = self.charges.get(form.get("charge", ""))
            if ch is None:
                resp = self._err(404, "invalid_request_error", "No such charge")
            elif ch["amount_captured"] - ch["amount_refunded"] <= 0:
                resp = self._err(400, "invalid_request_error", f"Charge {ch['id']} has already been refunded.", "charge_already_refunded")
            elif "amount" in form and int(form["amount"]) > ch["amount_captured"] - ch["amount_refunded"]:
                resp = self._err(400, "invalid_request_error", "Refund amount exceeds charge amount.")
            else:
                resp = Response(200, json=copy.deepcopy(self._apply(form)))
            if key:
                self.idem[key] = (form, resp)
        if fault and fault[0] == "timeout_after":
            raise TransportTimeout("fake")                     # applied, answer lost
        if fault and fault[0] == "status_after":
            return Response(fault[1], json=fault[2] if len(fault) > 2 else {"error": {"type": "api_error", "message": "boom"}})
        return resp
