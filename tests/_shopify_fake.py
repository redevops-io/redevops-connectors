"""A SYNTHETIC stand-in for one shop's Admin GraphQL endpoint, written from Shopify's reference pages (Admin GraphQL 2026-10).

It is not captured from a live store and proves nothing about Shopify's behaviour. Its value is that it enforces the protocol rules
the adapter must honour: POST to the shop's own host over https, the access token in ``X-Shopify-Access-Token``, a body that holds a
``query`` document and nothing that mutates, cost-based throttling (``extensions.cost.throttleStatus``), cursor pagination and the
documented error codes. Every request is recorded so a test can assert what was sent.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from redevops_connectors import Response

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "shopify"
SHOP = "synthetic-test-shop.myshopify.com"
TOKEN = "shpat_SYNTHETIC_ACCESS_TOKEN_0001"
PAYOUT = "spo_910000001"
PAYOUT_GID = "gid://shopify/ShopifyPaymentsPayout/910000001"


def load(name: str) -> Any:
    return json.loads((FIX / f"{name}.fixture.json").read_text())


def all_balance_nodes() -> List[dict]:
    return [e["node"] for n in ("balance_transactions_page1", "balance_transactions_page2")
            for e in load(n)["data"]["shopifyPaymentsAccount"]["balanceTransactions"]["edges"]]


class FakeShopify:
    def __init__(self, *, payouts: Optional[Mapping[str, dict]] = None, txns_by_payout: Optional[Mapping[str, List[dict]]] = None,
                 disputes: Optional[List[dict]] = None, token: str = TOKEN, shop: str = SHOP, page_size: Optional[int] = None,
                 script: Optional[List[Any]] = None, account: bool = True, available: float = 1996.0, ignore_filter: bool = False):
        pay, wd = load("payout_deposit_paid")["data"]["node"], load("payout_withdrawal")["data"]["node"]
        self.payouts = dict(payouts if payouts is not None else {pay["id"]: pay, wd["id"]: wd})
        self.txns = dict(txns_by_payout if txns_by_payout is not None else {PAYOUT_GID: all_balance_nodes()})
        self.disputes = list(disputes if disputes is not None else [load("disputes")["data"]["shopifyPaymentsAccount"]["disputes"]["edges"][0]["node"]])
        self.token, self.shop, self.page_size, self.script = token, shop, page_size, list(script or [])
        self.account, self.available, self.ignore_filter = account, available, ignore_filter
        self.calls: List[dict] = []

    # ── Transport protocol ──────────────────────────────────────────────────────────────────────────────
    def request(self, method, url, *, headers=None, body=None, timeout=30.0) -> Response:
        headers = dict(headers or {})
        text = body.decode("utf-8") if isinstance(body, bytes) else (body or "")
        doc = json.loads(text) if text else {}
        self.calls.append({"method": method.upper(), "url": url, "headers": headers, "body": text, "doc": doc})
        assert method.upper() == "POST", f"shopify adapter sent {method}"
        assert url == f"https://{self.shop}/admin/api/2026-10/graphql.json", f"unexpected url {url}"
        assert re.match(r"\s*query\b", doc.get("query", "")) and not re.search(r"\b(mutation|subscription)\b", doc.get("query", "")), "not a read-only query"
        if self.script:
            step = self.script.pop(0)
            if isinstance(step, BaseException):
                raise step
            if step is not None:
                return step if isinstance(step, Response) else Response(step, text="scripted", json={})
        if headers.get("X-Shopify-Access-Token") != self.token:
            return Response(401, text="unauthorized", json={"errors": f"[API] Invalid API key or access token (echo: {headers.get('X-Shopify-Access-Token')})"})
        return Response(200, text="", json=self._answer(doc))

    # ── the documents ───────────────────────────────────────────────────────────────────────────────────
    def _ext(self) -> dict:
        return {"cost": {"requestedQueryCost": 100, "actualQueryCost": 40,
                         "throttleStatus": {"maximumAvailable": 2000.0, "currentlyAvailable": self.available, "restoreRate": 100.0}}}

    def _answer(self, doc: Mapping[str, Any]) -> dict:
        q, v = doc["query"], doc.get("variables") or {}
        name = re.match(r"\s*query\s+(\w+)", q).group(1)
        acct = {"id": "gid://shopify/ShopifyPaymentsAccount/1"} if self.account else None
        if name == "ShopifyConnect":
            out = copy.deepcopy(load("connect"))
            out["data"]["shopifyPaymentsAccount"] = None if not self.account else out["data"]["shopifyPaymentsAccount"]
            return {"data": out["data"], "extensions": self._ext()}
        if name == "ShopifyPayout":
            return {"data": {"node": copy.deepcopy(self.payouts.get(v["id"]))}, "extensions": self._ext()}
        if name == "ShopifyBalanceTransaction":
            for rows in self.txns.values():
                for t in rows:
                    if t["id"] == v["id"]:
                        return {"data": {"node": copy.deepcopy(t)}, "extensions": self._ext()}
            return {"data": {"node": None}, "extensions": self._ext()}
        if name in ("ShopifyPayouts", "ShopifyBalanceTransactions", "ShopifyDisputes"):
            if acct is None:
                return {"data": {"shopifyPaymentsAccount": None}, "extensions": self._ext()}
            if name == "ShopifyPayouts":
                rows, field = list(self.payouts.values()), "payouts"
            elif name == "ShopifyDisputes":
                rows, field = self.disputes, "disputes"
            else:
                rows, field = self._txn_rows(v.get("query") or ""), "balanceTransactions"
            size = min(int(v["first"]), self.page_size or 10 ** 6)
            start = int(v["after"][1:]) + 1 if v.get("after") else 0
            page = rows[start:start + size]
            edges = [{"cursor": f"c{start + i}", "node": copy.deepcopy(n)} for i, n in enumerate(page)]
            more = start + size < len(rows)
            conn = {"edges": edges, "pageInfo": {"hasNextPage": more, "endCursor": edges[-1]["cursor"] if edges else None}}
            return {"data": {"shopifyPaymentsAccount": {**acct, field: conn}}, "extensions": self._ext()}
        raise AssertionError(f"fake has no operation {name}")

    def _txn_rows(self, query: str) -> List[dict]:
        if self.ignore_filter:                       # a Shopify that ignored the filter: every payout's rows
            return [t for rows in self.txns.values() for t in rows]
        m = re.fullmatch(r"payments_transfer_id:(\d+)", query)
        assert m, f"unexpected balance transaction filter {query!r}"
        return list(self.txns.get(f"gid://shopify/ShopifyPaymentsPayout/{m.group(1)}", []))

    # ── helpers for assertions ──────────────────────────────────────────────────────────────────────────
    def operations(self) -> List[str]:
        return [re.match(r"\s*query\s+(\w+)", c["doc"]["query"]).group(1) for c in self.calls]


def txn(n: int, typ: str, amount: str, fee: str, net: str, *, payout: str = PAYOUT_GID, cur: str = "USD", order: Optional[str] = None,
        test: bool = False, reason: Optional[str] = None) -> dict:
    def m(a):
        return {"amount": a, "currencyCode": cur}
    return {"id": f"gid://shopify/ShopifyPaymentsBalanceTransaction/{n}", "type": typ, "amount": m(amount), "fee": m(fee), "net": m(net),
            "transactionDate": "2026-11-20T10:00:00Z", "test": test, "sourceId": str(n + 7000), "sourceOrderTransactionId": None,
            "sourceType": "CHARGE", "adjustmentReason": reason,
            "associatedOrder": {"id": f"gid://shopify/Order/{n}", "name": order} if order else None,
            "associatedPayout": {"id": payout, "status": "PAID"}}
