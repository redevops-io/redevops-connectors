"""Shopify read-only payout adapter — contract tests against SYNTHETIC fixtures and a synthetic GraphQL endpoint.

Nothing here was captured from, or run against, a Shopify store. Shopify does not generate payouts on development stores, so the
payout paths below are CONTRACT-tested only; see docs/SHOPIFY_PAYOUTS_INTEGRATION.md in agentic-os.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from pathlib import Path

import pytest

from redevops_connectors import (FakeTransport, InMemorySecretResolver, OAuthError, Response, SetupState, setup_guide, verify_setup)
from redevops_connectors.adapter import UnsupportedCapability
from redevops_connectors.providers import ShopifyAdapter, ShopifyOAuthFlow, shopify_oauth_config, verify_shopify_callback
from redevops_connectors.providers import shopify_payments_core as core
from redevops_connectors.transport import RedirectNotFollowed, TransportTimeout
from _shopify_fake import FIX, PAYOUT, PAYOUT_GID, SHOP, TOKEN, FakeShopify, all_balance_nodes, load, txn

SECRET = "shopify-client-secret-SYNTHETIC"


def _adapter(fake, *, sleeps=None, shop=SHOP, token=TOKEN, **kw) -> ShopifyAdapter:
    r = InMemorySecretResolver()
    r.put("shopify:token", {"access_token": token, "shop": shop})
    return ShopifyAdapter(transport=fake, resolver=r, credential_ref="shopify:token",
                          sleep=(sleeps.append if sleeps is not None else (lambda s: None)), **kw)


def _list(a, payout=PAYOUT, **kw):
    return a.execute("billing.balance_transaction.list", {"payout_id": payout, **kw})


# ── the surface: read-only, honest ──────────────────────────────────────────────────────────────────────────
def test_every_capability_is_a_tier_one_read_and_there_is_no_write_capability():
    caps = ShopifyAdapter(transport=FakeTransport(), resolver=InMemorySecretResolver()).capabilities()
    assert {c.name for c in caps} == {"billing.payout.read", "billing.balance_transaction.list", "billing.dispute.read"}
    assert all(c.tier == 1 and c.write is False and c.automatable for c in caps)


@pytest.mark.parametrize("cap", ["billing.refund.execute", "order.cancel", "order.refund", "orders.update", "billing.payout.create",
                                 "customer.delete", "shopify.graphql", "definitely.not.a.capability"])
def test_no_write_or_arbitrary_capability_can_be_executed_and_nothing_is_sent(cap):
    fake = FakeShopify()
    with pytest.raises(UnsupportedCapability):
        _adapter(fake).execute(cap, {"query": "mutation { orderCancel(orderId: \"x\") { job { id } } }"}, envelope=object())
    assert fake.calls == []


def test_scopes_asked_for_are_read_only_and_exclude_orders_and_customers():
    assert all(s.startswith("read_") for s in core.REQUIRED_SCOPES + core.OPTIONAL_SCOPES)
    assert not [s for s in core.REQUIRED_SCOPES + core.OPTIONAL_SCOPES if "order" in s or "customer" in s]
    assert set(setup_guide("shopify").required_scopes) == set(core.REQUIRED_SCOPES)
    assert set(setup_guide("shopify").optional_scopes) == set(core.OPTIONAL_SCOPES)
    assert setup_guide("shopify").test_mode_available is False


def test_every_document_is_a_query_and_the_guard_refuses_anything_else():
    assert set(core.QUERIES) == {"connect", "payout", "payouts", "balance_transactions", "balance_transaction", "disputes"}
    for doc in core.QUERIES.values():
        core.assert_read_only(doc)
    for bad in ("mutation { orderCancel(orderId: \"x\") { job { id } } }", "subscription { x }", "{ shop { id } }",
                "query Q { shop { id } } mutation M { x }", "mutation\nQ { x }", "query Q { a } # fine\nmutation { b }"):
        with pytest.raises(core.ShopifyApiError):
            core.assert_read_only(bad)
    # a mutation word inside a string or a comment is not an operation
    core.assert_read_only('query Q { shop(name: "mutation") { id } } # mutation')
    with pytest.raises(core.ShopifyApiError):
        core.request_body("orderCancel")


def test_caller_values_never_enter_a_document_they_travel_as_variables_or_are_refused():
    evil = '"}) { id } } mutation { orderCancel(orderId: "gid://shopify/Order/1") { job { id } } } #'
    fake = FakeShopify()
    a = _adapter(fake)
    for cap, req in (("billing.payout.read", {"payout_id": evil}), ("billing.balance_transaction.list", {"payout_id": evil}),
                     ("billing.payout.read", {"status": evil}), ("billing.payout.read", {"currency": evil}),
                     ("billing.payout.read", {"issued_since": evil})):
        r = a.execute(cap, req)
        assert not r.ok, (cap, req)
    assert fake.calls == [], "a refused value must not reach the wire"
    _list(a)
    assert all(c["doc"]["query"] in core.QUERIES.values() for c in fake.calls)
    assert all("mutation" not in c["body"] for c in fake.calls)


def test_every_request_is_a_post_of_a_known_query_to_the_shops_own_https_host_with_the_token_header():
    fake = FakeShopify()
    a = _adapter(fake)
    _list(a)
    a.execute("billing.payout.read", {})
    a.execute("billing.dispute.read", {})
    assert fake.calls
    for c in fake.calls:
        assert c["method"] == "POST" and c["url"] == f"https://{SHOP}/admin/api/2026-10/graphql.json"
        assert c["headers"]["X-Shopify-Access-Token"] == TOKEN and c["doc"]["query"] in core.QUERIES.values()


# ── payouts ────────────────────────────────────────────────────────────────────────────────────────────────
def test_payout_read_and_list():
    fake = FakeShopify()
    r = _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert r.ok and r.provider_object_id == PAYOUT
    assert r.data["amount"] == 38901 and r.data["currency"] == "usd" and r.data["status"] == "paid" and r.data["itemisable"] is True
    assert r.data["settled"] is True and r.data["summary"]["chargesGross"] == 51000
    lst = _adapter(FakeShopify()).execute("billing.payout.read", {})
    assert lst.ok and [p["id"] for p in lst.data["payouts"]] == [PAYOUT, "spo_910000002"]


def test_unknown_payout_is_not_found():
    r = _adapter(FakeShopify()).execute("billing.payout.read", {"payout_id": "spo_999"})
    assert not r.ok and r.error.startswith("object_not_found")


def test_withdrawal_and_failed_payouts_are_refused_not_itemised_as_empty():
    r = _list(_adapter(FakeShopify()), "spo_910000002")
    assert not r.ok and "withdrawal" in r.error and "no bank deposit" in r.error
    wd = load("payout_deposit_paid")["data"]["node"]
    failed = dict(wd, id="gid://shopify/ShopifyPaymentsPayout/910000003", status="FAILED")
    fake = FakeShopify(payouts={failed["id"]: failed})
    r = _list(_adapter(fake), "spo_910000003")
    assert not r.ok and "failed" in r.error


# ── balance transactions ──────────────────────────────────────────────────────────────────────────────────
def test_balance_transactions_paginate_and_normalise_into_engine_lines():
    fake = FakeShopify(page_size=3)
    r = _list(_adapter(fake))
    assert r.ok
    d = r.data
    assert d["totals"] == {"charge": 51000, "fee": 3099, "refund": 3000, "dispute": 6000}
    sign = {"charge": 1, "fee": -1, "refund": -1, "dispute": -1, "adjustment": 1}
    assert sum(sign[ln["type"]] * ln["amount"] for ln in d["lines"]) == d["payout"]["amount"] == 38901
    assert d["balance_transactions"] == ["sbt_5001", "sbt_5001:fee", "sbt_5002", "sbt_5002:fee", "sbt_5003", "sbt_5003:fee", "sbt_5004",
                                        "sbt_5005", "sbt_5005:fee", "sbt_5006", "sbt_5007"]            # the payout's own TRANSFER is not a line
    assert [ln["order"] for ln in d["lines"] if ln["id"] == "sbt_5004"] == ["#1002"]
    assert all(isinstance(ln["amount"], int) and not isinstance(ln["amount"], bool) for ln in d["lines"])
    assert d["summary_check"] == {"result": "consistent", "mismatches": []} and d["contains_test_transactions"] is False
    pages = [c for c in fake.calls if "ShopifyBalanceTransactions" in c["body"]]
    assert len(pages) == 3 and pages[0]["doc"]["variables"]["after"] is None and pages[1]["doc"]["variables"]["after"] == "c2"
    assert pages[0]["doc"]["variables"]["query"] == "payments_transfer_id:910000001"


def test_summary_disagreement_is_reported_beside_the_lines_not_hidden():
    nodes = all_balance_nodes()
    nodes[0]["fee"]["amount"], nodes[0]["net"]["amount"] = "3.79", "116.21"                 # one fee differs from Shopify's own summary
    payout = load("payout_deposit_paid")["data"]["node"]
    payout["net"]["amount"] = "389.00"
    fake = FakeShopify(payouts={payout["id"]: payout}, txns_by_payout={PAYOUT_GID: nodes})
    d = _list(_adapter(fake)).data
    assert d["summary_check"]["result"] == "mismatch" and d["summary_check"]["mismatches"][0]["field"] == "chargesFee"


def test_unknown_types_and_lines_that_do_not_rebuild_fail_closed_as_unknown_lines():
    nodes = all_balance_nodes()[:7] + [txn(6001, "RESERVED_FUNDS", "-50.00", "0.00", "-50.00"),
                                       txn(6002, "CHARGE", "10.00", "0.30", "9.00"),              # net != amount - fee
                                       txn(6003, "CHARGE", "-10.00", "0.00", "-10.00")]           # a charge with an impossible sign
    payout = load("payout_deposit_paid")["data"]["node"]
    fake = FakeShopify(payouts={payout["id"]: payout}, txns_by_payout={PAYOUT_GID: nodes})
    lines = _list(_adapter(fake)).data["lines"]
    unknown = {ln["id"]: ln for ln in lines if ln["type"] == "unknown"}
    assert set(unknown) == {"sbt_6001", "sbt_6002", "sbt_6003"}
    assert unknown["sbt_6001"]["amount"] == -5000 and "unsupported" in unknown["sbt_6001"]["description"]
    assert "net does not equal" in unknown["sbt_6002"]["description"] and "impossible sign" in unknown["sbt_6003"]["description"]


@pytest.mark.parametrize("typ,amount,fee,net,expect", [
    ("REFUND_ADJUSTMENT", "-5.00", "0.00", "-5.00", ("refund", 500)), ("REFUND_ADJUSTMENT", "5.00", "0.00", "5.00", ("adjustment", 500)),
    ("ADJUSTMENT", "-2.00", "0.00", "-2.00", ("adjustment", -200)), ("CHARGE_ADJUSTMENT", "2.00", "0.00", "2.00", ("adjustment", 200)),
    ("DISPUTE_REVERSAL", "60.00", "0.00", "60.00", ("adjustment", 6000)), ("CHARGEBACK_FEE_REFUND", "15.00", "0.00", "15.00", ("adjustment", 1500)),
    ("STRIPE_FEE", "-1.00", "0.00", "-1.00", ("fee", 100)), ("REFERRAL_FEE", "-1.00", "0.00", "-1.00", ("fee", 100))])
def test_documented_types_map_to_engine_types(typ, amount, fee, net, expect):
    lines = core.normalise_balance_transaction(txn(7001, typ, amount, fee, net))
    assert (lines[0]["type"], lines[0]["amount"]) == expect


def test_a_fee_returned_to_the_balance_is_a_signed_adjustment():
    lines = core.normalise_balance_transaction(txn(7002, "REFUND", "-30.00", "-0.90", "-29.10"))
    assert [(ln["type"], ln["amount"]) for ln in lines] == [("refund", 3000), ("adjustment", 90)]


def test_a_filter_shopify_ignored_is_an_error_not_a_payout_with_foreign_lines():
    other = txn(8001, "CHARGE", "10.00", "0.59", "9.41", payout="gid://shopify/ShopifyPaymentsPayout/910000099")
    fake = FakeShopify(txns_by_payout={PAYOUT_GID: all_balance_nodes(), "gid://shopify/ShopifyPaymentsPayout/910000099": [other]},
                       ignore_filter=True)
    r = _list(_adapter(fake))
    assert not r.ok and r.error.startswith("schema_changed") and "another payout" in r.error


@pytest.mark.parametrize("mutate,msg", [
    (lambda t: t["amount"].update(amount=120.0), "decimal string"), (lambda t: t["amount"].update(amount="120.005"), "more decimals"),
    (lambda t: t["amount"].update(currencyCode="usd"), "upper-case"), (lambda t: t["fee"].update(currencyCode="EUR"), "mixes currencies"),
    (lambda t: t.update(id="gid://shopify/Order/1"), "gid"), (lambda t: t.pop("test"), "boolean 'test'"),
    (lambda t: t.update(type="charge"), "enum value")])
def test_malformed_provider_data_is_schema_changed(mutate, msg):
    nodes = all_balance_nodes()
    mutate(nodes[0])
    fake = FakeShopify(txns_by_payout={PAYOUT_GID: nodes})
    r = _list(_adapter(fake))
    assert not r.ok and r.error.startswith("schema_changed") and msg in r.error


def test_zero_and_three_decimal_currencies_use_the_right_exponent():
    assert core.minor_units({"amount": "1200", "currencyCode": "JPY"}) == (1200, "jpy")
    assert core.minor_units({"amount": "1.234", "currencyCode": "KWD"}) == (1234, "kwd")
    assert core.minor_units({"amount": "-0.05", "currencyCode": "USD"}) == (-5, "usd")
    with pytest.raises(core.ShopifyShapeError):
        core.minor_units({"amount": "12.5", "currencyCode": "JPY"})


def test_provider_text_is_untrusted_control_characters_and_length_are_stripped():
    t = txn(7003, "ADJUSTMENT", "1.00", "0.00", "1.00", order="#1\x00\x1b[31m" + "A" * 500, reason="why\x07" + "B" * 500)
    ln = core.normalise_balance_transaction(t)[0]
    assert len(ln["description"]) <= 200 and "\x00" not in ln["description"] + ln["order"] and "\x07" not in ln["description"]
    assert len(ln["order"]) <= 40


def test_test_mode_transactions_are_flagged():
    nodes = all_balance_nodes()
    nodes[0]["test"] = True
    fake = FakeShopify(txns_by_payout={PAYOUT_GID: nodes})
    d = _list(_adapter(fake)).data
    assert d["contains_test_transactions"] is True and d["lines"][0]["test"] is True


def test_a_payout_in_another_currency_than_its_lines_is_refused():
    payout = load("payout_deposit_paid")["data"]["node"]
    for k in ("net",) + tuple(payout["summary"]):
        (payout["net"] if k == "net" else payout["summary"][k]).update(currencyCode="EUR")
    fake = FakeShopify(payouts={payout["id"]: payout})
    r = _list(_adapter(fake))
    assert not r.ok and "another currency" in r.error


# ── pagination: never partial ────────────────────────────────────────────────────────────────────────────
def test_truncated_list_is_refused_never_partial():
    r = _list(_adapter(FakeShopify(page_size=3)), max_pages=1)
    assert not r.ok and r.error.startswith("partial_success")


def test_a_cursor_that_does_not_advance_is_refused():
    page = load("balance_transactions_page1")
    page["data"]["shopifyPaymentsAccount"]["balanceTransactions"]["pageInfo"] = {"hasNextPage": True, "endCursor": None}
    fake = FakeShopify(script=[None, Response(200, json=page)])
    r = _list(_adapter(fake))
    assert not r.ok and r.error.startswith("schema_changed") and "cursor" in r.error


def test_a_shop_without_a_payments_account_says_so_it_is_not_an_empty_payout():
    fake = FakeShopify(account=False)
    r = _list(_adapter(fake))
    assert not r.ok and r.error.startswith("no_payments_account")      # the payout lookup finds nothing first on a real dev store; either way, never "reconciled"
    lst = _adapter(FakeShopify(account=False)).execute("billing.payout.read", {})
    assert not lst.ok and lst.error.startswith("no_payments_account")
    empty = _adapter(FakeShopify(payouts={})).execute("billing.payout.read", {})
    assert empty.ok and empty.data == {"payouts": []}                  # a real account with no payouts IS legitimately empty


# ── rate limits and failures ──────────────────────────────────────────────────────────────────────────────
def test_throttled_waits_for_the_bucket_then_retries_and_succeeds():
    sleeps: list = []
    throttled = Response(200, json=load("error_throttled"))
    fake = FakeShopify(script=[throttled, throttled])
    r = _adapter(fake, sleeps=sleeps).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert r.ok and len(fake.calls) == 3
    # currentlyAvailable 100, restoreRate 100/s, estimated cost 16 -> the bucket already pays for it; the documented floor is 0s.
    assert all(0.0 <= s <= core.MAX_WAIT_SECONDS for s in sleeps) and len(sleeps) == 2


def test_throttled_forever_is_a_retryable_rate_limit_error():
    throttled = Response(200, json=load("error_throttled"))
    fake = FakeShopify(script=[throttled] * 10)
    r = _adapter(fake, sleeps=[]).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and r.error.startswith("rate_limited") and r.retryable and len(fake.calls) == core.MAX_ATTEMPTS


def test_an_empty_bucket_is_waited_for_before_the_next_page_is_sent():
    sleeps: list = []
    fake = FakeShopify(page_size=4, available=50.0)       # every answer reports 50 points left, refill 100/s; a page is estimated at 305
    r = _list(_adapter(fake, sleeps=sleeps))
    assert r.ok
    assert any(abs(s - (305 - 50.0) / 100.0) < 1e-6 for s in sleeps), sleeps          # (needed - available) / restoreRate


def test_a_too_costly_page_is_retried_with_half_the_page_size():
    maxcost = Response(200, json=load("error_max_cost"))
    fake = FakeShopify(script=[None, maxcost, maxcost])   # the payout lookup passes, the first two balance pages are too costly
    r = _list(_adapter(fake))
    assert r.ok
    sizes = [c["doc"]["variables"]["first"] for c in fake.calls if "ShopifyBalanceTransactions" in c["body"]]
    assert sizes[:3] == [50, 25, 12]


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "permission"), (402, "permission"), (404, "not_found"), (423, "permission")])
def test_http_errors_map_to_named_non_retryable_failures(status, kind):
    fake = FakeShopify(script=[status])
    r = _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and r.error.startswith(kind) and not r.retryable


def test_5xx_and_429_and_no_response_are_retried_then_surface_as_retryable():
    fake = FakeShopify(script=[500, 429, 599, None])
    assert _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT}).ok
    fake = FakeShopify(script=[503] * 10)
    r = _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and r.retryable and r.error.startswith("unavailable")


def test_timeouts_are_retried_then_surface_as_retryable():
    fake = FakeShopify(script=[TransportTimeout("x"), None])
    assert _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT}).ok
    fake = FakeShopify(script=[TransportTimeout("x")] * 10)
    r = _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and r.retryable and r.error.startswith("timeout")


def test_a_redirect_is_not_followed_and_the_token_goes_nowhere_else():
    fake = FakeShopify(script=[RedirectNotFollowed(302, "https://evil.example/")])
    r = _adapter(fake).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and len(fake.calls) == 1 and "evil.example" not in r.error


def test_graphql_access_denied_is_a_permission_failure():
    denied = Response(200, json=load("connect_scope_denied"))
    r = _adapter(FakeShopify(script=[denied])).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and r.error.startswith("permission")


# ── credentials ───────────────────────────────────────────────────────────────────────────────────────────
def test_token_never_appears_in_results_errors_or_health_even_when_the_server_echoes_it():
    fake = FakeShopify(token="shpat_SOMETHING_ELSE")             # server rejects ours and echoes what it was sent
    a = _adapter(fake)
    for res in (a.execute("billing.payout.read", {"payout_id": PAYOUT}), _list(a)):
        assert not res.ok and TOKEN not in repr(res)
    h = a.health()
    assert not h.healthy and TOKEN not in repr(h)
    state = a.connect({}, "shopify:token")
    assert not state.connected and TOKEN not in repr(state)
    echo = Response(200, json={"errors": [{"message": f"boom {TOKEN} boom", "extensions": {"code": "INTERNAL_SERVER_ERROR"}}]})
    r = _adapter(FakeShopify(script=[echo])).execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and TOKEN not in repr(r)
    ok = _list(_adapter(FakeShopify()))
    assert TOKEN not in json.dumps(ok.data, default=str)


@pytest.mark.parametrize("shop", ["evil.example", "x.myshopify.com.evil.example", "https://x.myshopify.com", "x.myshopify.com/../y",
                                  "x@evil.example#.myshopify.com", "", "-x.myshopify.com", "x y.myshopify.com"])
def test_the_token_is_only_ever_sent_to_a_myshopify_host(shop):
    fake = FakeShopify()
    a = _adapter(fake, shop=shop)
    r = a.execute("billing.payout.read", {"payout_id": PAYOUT})
    assert not r.ok and fake.calls == []
    assert not a.connect({}, "shopify:token").connected and fake.calls == []


def test_observe_roundtrips_payouts_and_lines_and_ignores_garbage_references():
    fake = FakeShopify()
    a = _adapter(fake)
    assert a.observe(PAYOUT).found and a.observe("sbt_5001").data["type"] == "charge" and a.observe("sbt_5001:fee").data["type"] == "fee" and a.observe("sbt_9999").found is False
    n = len(fake.calls)
    for bad in ("", "spo_1/../x", "gid://shopify/Order/1", "sbt_x"):
        assert a.observe(bad).found is False
    assert len(fake.calls) == n


def test_disputes_are_normalised():
    r = _adapter(FakeShopify()).execute("billing.dispute.read", {})
    d = r.data["disputes"][0]
    assert r.ok and (d["id"], d["amount"], d["currency"], d["status"], d["type"], d["reason"]) == (
        "sdp_920000001", 6000, "usd", "needs_response", "chargeback", "fraudulent")


# ── connect ───────────────────────────────────────────────────────────────────────────────────────────────
def test_connect_reports_what_it_can_and_cannot_see():
    s = _adapter(FakeShopify()).connect({}, "shopify:token")
    assert s.connected and s.account_ref == SHOP and set(core.REQUIRED_SCOPES) <= set(s.scopes) and "Payments account visible" in s.detail
    s = _adapter(FakeShopify(account=False)).connect({}, "shopify:token")
    assert s.connected and "no Shopify Payments account" in s.detail and "development store" in s.detail
    s = _adapter(FakeShopify(script=[Response(200, json=load("connect_scope_denied"))])).connect({}, "shopify:token")
    assert s.connected and "scopes were not granted" in s.detail and s.scopes == ()
    s = _adapter(FakeShopify(token="other")).connect({}, "shopify:token")
    assert not s.connected and s.detail.startswith("auth")


def test_verify_setup_grades_the_read_smoke_and_never_writes():
    fake = FakeShopify()
    res = verify_setup(_adapter(fake), credential_ref="shopify:token")
    assert res.state is SetupState.VERIFIED_READ and res.account_ref == SHOP
    assert set(res.capabilities) == {"billing.payout.read", "billing.balance_transaction.list", "billing.dispute.read"}
    assert fake.operations() == ["ShopifyConnect"]


# ── OAuth (authorization code grant) ───────────────────────────────────────────────────────────────────────
def _flow(transport):
    r = InMemorySecretResolver()
    r.put("shopify:client", {"client_secret": SECRET})
    cfg = shopify_oauth_config(shop=SHOP, client_id="CLIENT-ID", redirect_uri="http://127.0.0.1:8123/callback")
    return ShopifyOAuthFlow(config=cfg, resolver=r, transport=transport)


def test_authorize_url_is_the_shops_own_and_asks_for_comma_separated_read_scopes():
    url = _flow(FakeTransport()).authorize_url(state="st")
    parts = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(parts.query))
    assert (parts.scheme, parts.netloc, parts.path) == ("https", SHOP, "/admin/oauth/authorize")
    assert q["scope"] == "read_shopify_payments_payouts,read_shopify_payments_accounts" and q["state"] == "st" and "client_secret" not in q


def test_oauth_config_refuses_write_scopes_and_foreign_hosts():
    with pytest.raises(ValueError):
        shopify_oauth_config(shop=SHOP, client_id="c", redirect_uri="http://127.0.0.1/cb", scopes=("read_orders", "write_orders"))
    with pytest.raises(core.ShopifyShapeError):
        shopify_oauth_config(shop="evil.example", client_id="c", redirect_uri="http://127.0.0.1/cb")


def test_exchange_requests_an_expiring_token_and_splits_the_comma_separated_scope():
    t = FakeTransport().route("POST", "/admin/oauth/access_token", Response(200, json={
        "access_token": "shpat_NEW", "scope": "read_shopify_payments_payouts,read_shopify_payments_accounts", "expires_in": 3600,
        "refresh_token": "shprt_NEW", "refresh_token_expires_in": 7776000}))
    g = _flow(t).exchange_code("CODE", now=1000.0)
    call = t.calls[0]
    form = dict(urllib.parse.parse_qsl(call["body"]))
    assert call["url"] == f"https://{SHOP}/admin/oauth/access_token" and form["expiring"] == "1" and form["code"] == "CODE"
    assert g.scopes == ("read_shopify_payments_payouts", "read_shopify_payments_accounts") and g.expires_at == 4600.0
    assert g.refresh_token == "shprt_NEW" and g.account_ref == SHOP


def test_a_token_answer_without_a_token_is_not_a_grant():
    t = FakeTransport().route("POST", "/admin/oauth/access_token", Response(200, json={"scope": "x"}))
    with pytest.raises(OAuthError):
        _flow(t).exchange_code("CODE")


def _signed(params: dict, secret: str = SECRET) -> dict:
    msg = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
    return {**params, "hmac": hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()}


def test_callback_verification_accepts_a_signed_redirect_and_refuses_everything_else():
    base = {"code": "CODE", "shop": SHOP, "state": "NONCE", "timestamp": "1000"}
    ok = _signed(base)
    assert verify_shopify_callback(ok, client_secret=SECRET, expected_state="NONCE", expected_shop=SHOP, now=1100.0) == SHOP
    bad = [
        (dict(ok, code="OTHER"), {}), (dict(ok, hmac="00" * 32), {}), (dict(ok, state="X"), {}), (_signed(dict(base, shop="evil.example")), {}),
        (_signed(dict(base, shop="x.myshopify.com.evil.example")), {}), (ok, {"expected_shop": "other.myshopify.com"}),
        (ok, {"now": 99999.0}), ({k: v for k, v in ok.items() if k != "hmac"}, {}), (_signed(base, "another-secret"), {})]
    for params, extra in bad:
        kw = {"client_secret": SECRET, "expected_state": "NONCE", "expected_shop": SHOP, "now": 1100.0, **extra}
        with pytest.raises(OAuthError):
            verify_shopify_callback(params, **kw)
    with pytest.raises(OAuthError):
        verify_shopify_callback(ok, client_secret=SECRET, expected_state="", now=1100.0)


# ── the shared core and the fixtures ───────────────────────────────────────────────────────────────────────
def test_core_file_is_pinned():
    digest = hashlib.sha256(Path(core.__file__).read_bytes()).hexdigest()
    pins = {name: sha for sha, name in (ln.split() for ln in (FIX / "CORE_SHA256").read_text().splitlines() if ln.strip())}
    assert pins["shopify_payments_core.py"] == digest, "shopify_payments_core.py changed: update the copy in agentic-os and the pin"


def test_every_fixture_is_labelled_synthetic():
    files = sorted(FIX.glob("*.fixture.json"))
    assert len(files) >= 11
    for f in files:
        note = json.loads(f.read_text()).get("_note", "")
        assert note.startswith("SYNTHETIC FIXTURE") and "not run against" in note, f.name


def test_fixtures_hold_no_real_looking_credentials_or_customer_data():
    blob = "".join(f.read_text() for f in FIX.glob("*.fixture.json"))
    assert not re.search(r"shp(at|ss|ca|pa)_[0-9a-f]{20,}", blob) and "@" not in blob
