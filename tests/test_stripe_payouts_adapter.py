"""Stripe payout reads against SYNTHETIC fixtures (hand-written from the public API documentation; no live account).

Covers billing.payout.read and billing.balance_transaction.list: retrieve/list, cursor pagination to completion,
normalisation into reconciliation lines, GET-only, restricted-key friendliness, manual-payout refusal, fail-closed
shapes, no credential leak."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redevops_connectors import FakeTransport, InMemorySecretResolver, Response
from redevops_connectors.conformance import ConformanceProbe, run_conformance
from redevops_connectors.providers.stripe import StripeAdapter

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "stripe"
KEY = "rk_test_FIXTURE_KEY_0001"


def _load(name):
    return json.loads((FIX / name).read_text())


@pytest.fixture
def resolver():
    r = InMemorySecretResolver()
    r.put("stripe:key", {"api_key": KEY})
    return r


def _t(**routes):
    t = FakeTransport()
    t.route("GET", "/v1/payouts/po_FX0001", Response(200, json=_load("payout_automatic.fixture.json")))
    t.route("GET", "/v1/payouts/po_FX0002", Response(200, json=_load("payout_manual.fixture.json")))
    # page 2 is selected by the cursor; routes match by first substring so register the more specific one first
    t.routes.insert(0, ("GET", "starting_after=txn_FX0003", Response(200, json=_load("balance_transactions_page2.fixture.json"))))
    t.route("GET", "/v1/balance_transactions", Response(200, json=_load("balance_transactions_page1.fixture.json")))
    t.route("GET", "/v1/payouts?", Response(200, json={"object": "list", "has_more": False, "data": [_load("payout_automatic.fixture.json")]}))
    return t


def _a(t, resolver):
    return StripeAdapter(transport=t, resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)   # test-only pin store


def test_new_capabilities_are_tier1_read_only_and_old_ones_unchanged(resolver):
    caps = {c.name: c for c in _a(_t(), resolver).capabilities()}
    assert not caps["billing.payout.read"].write and caps["billing.payout.read"].tier == 1
    assert not caps["billing.balance_transaction.list"].write and caps["billing.balance_transaction.list"].tier == 1
    assert caps["billing.refund.execute"].tier == 4 and caps["billing.charge.find"].tier == 1
    assert caps["billing.refund.probe"].tier == 1 and not caps["billing.refund.probe"].write   # new, read-only (E2b)


def test_payout_retrieve_and_list(resolver):
    a = _a(_t(), resolver)
    r = a.execute("billing.payout.read", {"payout_id": "po_FX0001"})
    assert r.ok and r.data["amount"] == 14808 and r.data["automatic"] is True and r.provider_object_id == "po_FX0001"
    ls = a.execute("billing.payout.read", {})
    assert ls.ok and [p["id"] for p in ls.data["payouts"]] == ["po_FX0001"]


def test_balance_transactions_paginate_and_normalise_to_engine_lines(resolver):
    t = _t()
    r = _a(t, resolver).execute("billing.balance_transaction.list", {"payout_id": "po_FX0001"})
    assert r.ok
    assert r.data["totals"] == {"charge": 38000, "fee": 2692, "refund": 2500, "dispute": 18000}
    assert len(r.data["lines"]) == 9 and r.data["currency"] == "usd"
    assert sum({"charge": 1, "fee": -1, "refund": -1, "dispute": -1, "adjustment": 1}[k] * v for k, v in r.data["totals"].items()) == 14808
    bt = [c for c in t.calls if "/v1/balance_transactions" in c["url"]]
    assert len(bt) == 2 and "payout=po_FX0001" in bt[0]["url"] and "starting_after=txn_FX0003" in bt[1]["url"]
    assert all(isinstance(l["amount"], int) for l in r.data["lines"])


def test_get_only_bearer_pinned_version_and_no_writes(resolver):
    t = _t()
    a = _a(t, resolver)
    a.execute("billing.payout.read", {"payout_id": "po_FX0001"})
    a.execute("billing.balance_transaction.list", {"payout_id": "po_FX0001"})
    assert t.calls and all(c["method"] == "GET" for c in t.calls)
    assert all(c["headers"]["Authorization"] == f"Bearer {KEY}" and c["headers"]["Stripe-Version"] for c in t.calls)
    assert all(c["url"].startswith("https://api.stripe.com/v1/") for c in t.calls)


def test_manual_payout_is_refused_not_returned_empty(resolver):
    r = _a(_t(), resolver).execute("billing.balance_transaction.list", {"payout_id": "po_FX0002"})
    assert not r.ok and "manual payout" in r.error


def test_truncation_malformed_data_and_unknown_types_fail_closed(resolver):
    r = _a(_t(), resolver).execute("billing.balance_transaction.list", {"payout_id": "po_FX0001", "max_pages": 1})
    assert not r.ok and "refusing a partial list" in r.error
    bad = _load("balance_transactions_page1.fixture.json")
    bad["data"][0]["amount"] = "12000"
    bad["has_more"] = False
    t = _t()
    t.routes.insert(0, ("GET", "/v1/balance_transactions?payout=po_FX0001&limit=100", Response(200, json=bad)))
    r = _a(t, resolver).execute("billing.balance_transaction.list", {"payout_id": "po_FX0001"})
    assert not r.ok and "schema_changed" in r.error
    odd = _load("balance_transactions_page2.fixture.json")
    odd["data"][0].update(type="reserve_transaction", reporting_category="reserve", source="")
    t2 = _t()
    t2.routes.insert(0, ("GET", "starting_after=txn_FX0003", Response(200, json=odd)))
    r = _a(t2, resolver).execute("billing.balance_transaction.list", {"payout_id": "po_FX0001"})
    assert r.ok and r.data["totals"].get("unknown") == -2500


def test_errors_map_to_retryable_flags_and_never_echo_the_key(resolver):
    t = FakeTransport().route("GET", "/v1/payouts/po_FX0001",
                              Response(403, json=_load("error_permission.fixture.json")))
    r = _a(t, resolver).execute("billing.payout.read", {"payout_id": "po_FX0001"})
    assert not r.ok and not r.retryable and KEY not in r.error
    t2 = FakeTransport().route("GET", "/v1/payouts/po_FX0001", Response(429, json={"error": {"message": "slow"}}))
    assert _a(t2, resolver).execute("billing.payout.read", {"payout_id": "po_FX0001"}).retryable
    t3 = FakeTransport()
    t3.timeouts = ("/v1/payouts",)
    r3 = _a(t3, resolver).execute("billing.payout.read", {"payout_id": "po_FX0001"})
    assert not r3.ok and r3.retryable


def test_id_is_one_path_segment(resolver):
    t = _t()
    r = _a(t, resolver).execute("billing.payout.read", {"payout_id": "po_FX0001/../customers"})
    assert not r.ok and t.calls == []


def test_observe_a_payout_and_conformance_still_passes(resolver):
    t = _t()
    t.route("GET", "/v1/balance", Response(200, json=_load("balance.json")))
    # the refund leg of the conformance probe runs against a stateful fake Stripe (it echoes the refund's metadata, as Stripe does)
    from _stripe_fake import FakeStripe
    fake = FakeStripe()
    _inner = t.request

    def routed(method, url, **kw):
        return fake.request(method, url, **kw) if ("/v1/refunds" in url or "/v1/charges/" in url) else _inner(method, url, **kw)
    t.request = routed
    a = _a(t, resolver)
    assert a.observe("po_FX0001").found and not a.observe("po_NOPE").found
    probe = ConformanceProbe(write_capability="billing.refund.execute", write_request={  # hardened (E2b): an explicit amount, currency and key; a bare {"charge": ...} is refused
        "charge": "ch_TEST123", "amount": 1099, "currency": "usd", "mission_id": "mission-1", "action_id": "conformance"},
                             observe_ref="re_FAKE0001")
    assert run_conformance(a, probe=probe, resolver=resolver).passed
