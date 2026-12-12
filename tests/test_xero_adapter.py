"""Xero adapter: FIXTURE-VERIFIED against SYNTHETIC fixtures and a stateful fake of Xero's documented protocol. Nothing here ran
against a live Xero organisation or the Demo Company. It proves the contract (advertise-only-implemented, envelope-gating, idempotency,
observe round-trip, no credential leak, token rotation, rate-limit handling) and the central design decision: Xero's Accounting API cannot
reconcile a bank statement line, so the adapter posts RECONCILIATION-READY entries, never sends ``IsReconciled`` and READS the human's
confirmation. Live behaviour is listed in agentic-os docs/XERO_INTEGRATION.md as to-be-verified."""
from __future__ import annotations

import hashlib
import json
import threading
import urllib.parse
import urllib.request
from decimal import Decimal
from pathlib import Path

import pytest

from _xero_fake import BANK_ACCT_ID, TENANT, FakeXeroTransport, _gid, load
from redevops_connectors import InMemorySecretResolver, UnsupportedCapability
from redevops_connectors.conformance import ConformanceProbe, run_conformance
from redevops_connectors.connect_flow import InMemoryCredentialBroker, LoopbackConnect
from redevops_connectors.providers import XeroAdapter, XeroOAuthFlow, list_tenants, xero_oauth_config
from redevops_connectors.providers import xero_core as xc
from redevops_connectors.setup import SETUP_GUIDES, SetupState, verify_setup
from redevops_connectors.transport import Response

ACC = xc.Accounts(bank=BANK_ACCT_ID, clearing="610", fees="404", refunds="611", dispute_hold="612", adjustment="613")
SECRETS = ("FIXTURE-CLIENT-SECRET", "FIXTURE-REFRESH-TOKEN-0", "FIXTURE-REFRESH-TOKEN-1", "FIXTURE-REFRESH-TOKEN-2",
           "FIXTURE-ACCESS-TOKEN-1", "FIXTURE-ACCESS-TOKEN-2")
COMPONENTS = [
    {"id": "txn_FX0001", "type": "charge", "amount": 12000, "invoice_ref": "1001"},
    {"id": "txn_FX0002", "type": "charge", "amount": 8000, "invoice_ref": "1002"},
    {"id": "txn_FX0003", "type": "charge", "amount": 18000, "invoice_ref": "1003"},
    {"id": "txn_FX0001:fee", "type": "fee", "amount": 378, "invoice_ref": ""},
    {"id": "txn_FX0002:fee", "type": "fee", "amount": 262, "invoice_ref": ""},
    {"id": "txn_FX0003:fee", "type": "fee", "amount": 552, "invoice_ref": ""},
    {"id": "txn_FX0004", "type": "refund", "amount": 2500, "invoice_ref": "1001"},
    {"id": "txn_FX0005", "type": "dispute", "amount": 18000, "invoice_ref": "1003"},
    {"id": "txn_FX0005:fee", "type": "fee", "amount": 1500, "invoice_ref": ""}]
REQ = {"payout": "po_FX0001", "amount": 14808, "currency": "usd", "components": COMPONENTS}
INV_ID = "e2222222-2222-4222-8222-222222222222"
CONTACT = "c3333333-3333-4333-8333-333333333333"
PAY = {"invoice_id": INV_ID, "account": BANK_ACCT_ID, "amount": 5000, "date": "2026-03-05", "reference": "Synthetic receipt"}
JNL = {"narration": "Reclass processor suspense", "date": "2026-03-10",
       "lines": [{"account_code": "613", "amount": 2500}, {"account_code": "611", "amount": -2500}]}
CN = {"type": "ACCREC", "contact_id": CONTACT, "date": "2026-03-10", "amount": 2500, "account_code": "200", "description": "Refund",
      "reference": "Synthetic refund"}


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


def seed_invoice(fake, status="AUTHORISED"):
    fake.data["Invoices"][INV_ID] = {
        "InvoiceID": INV_ID, "InvoiceNumber": "INV-0001", "Type": "ACCREC", "Status": status, "Contact": {"ContactID": CONTACT, "Name": "x"},
        "CurrencyCode": "USD", "Total": Decimal("120.00"), "AmountDue": Decimal("120.00"), "AmountPaid": Decimal("0.00"),
        "DateString": "2026-03-01T00:00:00", "Date": "/Date(1772323200000+0000)/", "UpdatedDateUTC": "/Date(1772323200000+0000)/"}


def make(fake=None, *, accounts=ACC, refresh="FIXTURE-REFRESH-TOKEN-0", **kw):
    fake = fake or FakeXeroTransport()
    resolver = InMemorySecretResolver()
    resolver.put("xero:token", {"refresh_token": refresh, "tenant_id": fake.tenant})
    resolver.put("xero:client", {"client_secret": fake.client_secret})
    clock, sleeps = Clock(), []
    ad = XeroAdapter(transport=fake, resolver=resolver, credential_ref="xero:token", client_id=fake.client_id, accounts=accounts,
                     clock=clock, sleep=sleeps.append, **kw)
    ad.sleeps, ad.clock = sleeps, clock
    return ad, fake, resolver


ENV = object()


def test_advertises_only_what_it_implements_with_honest_tiers_and_no_reconcile_capability():
    ad, *_ = make()
    caps = {c.name: c for c in ad.capabilities()}
    assert set(caps) == {f"accounting.{k}.read" for k in xc.READ_ENTITIES} | {"accounting.reconciliation.status.read",
                                                                               "accounting.bank_transaction.create", "accounting.payment.create",
                                                                               "accounting.manual_journal.create", "accounting.credit_note.create"}
    assert all(c.tier == 1 and not c.write for n, c in caps.items() if n.endswith(".read"))
    assert all(caps[n].tier == 3 and caps[n].write for n in caps if n.endswith(".create"))
    assert not [n for n in caps if "reconcil" in n and not n.endswith("status.read")]
    for name in ("accounting.bank_reconciliation.execute", "accounting.bank_transaction.delete", "accounting.invoice.update"):
        with pytest.raises(UnsupportedCapability):
            ad.execute(name, {}, envelope=ENV)


def test_passes_conformance_with_a_write():
    ad, fake, resolver = make()
    probe = ConformanceProbe(write_capability="accounting.bank_transaction.create", write_request=dict(REQ), observe_ref=_gid("bt", 1))   # the id the fake gives the first bank transaction
    report = run_conformance(ad, probe=probe, resolver=resolver)
    assert report.passed, [(c.name, c.detail) for c in report.failures()]
    assert len(fake.data["BankTransactions"]) == 1                      # three identical writes, one entry


def test_every_write_refuses_without_an_envelope_and_calls_nothing():
    ad, fake, _ = make()
    seed_invoice(fake)
    for cap, req in (("accounting.bank_transaction.create", REQ), ("accounting.payment.create", PAY), ("accounting.manual_journal.create", JNL),
                     ("accounting.credit_note.create", CN)):
        r = ad.execute(cap, dict(req), envelope=None)
        assert not r.ok and "envelope" in r.error.lower()
    assert fake.puts == [] and fake.calls == []


# ── the payout entry ────────────────────────────────────────────────────────────────────────────────────
def test_payout_entry_is_one_balanced_receive_transaction_with_exact_decimals_and_an_idempotency_key_and_never_is_reconciled():
    ad, fake, _ = make()
    r = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert r.ok and r.data["created"] is True and r.data["amount"] == 14808 and r.data["balanced"] is True and r.data["is_reconciled"] is False
    assert r.data["reconciliation"]["state"] == xc.AWAITING and r.data["reconciliation"]["human_action_required"]
    (coll, body), = fake.puts
    assert body["Type"] == "RECEIVE" and body["Reference"] == "redevops:payout=po_FX0001;" and "IsReconciled" not in json.dumps(body, default=str)
    assert sorted((l["AccountCode"], Decimal(str(l["UnitAmount"]))) for l in body["LineItems"]) == sorted(
        [("610", Decimal("380.00")), ("404", Decimal("-3.78")), ("404", Decimal("-2.62")), ("404", Decimal("-5.52")), ("404", Decimal("-15.00")),
         ("611", Decimal("-25.00")), ("612", Decimal("-180.00"))])
    put = [c for c in fake.calls if c[0] == "PUT"][0]
    assert put[2]["Idempotency-Key"].startswith("rd-bt-") and put[2]["xero-tenant-id"] == TENANT and b'"UnitAmount":-3.78' in put[3]
    assert r.data["open_items"][0]["amount"] == 18000 and r.data["fingerprint"]


def test_rerun_does_not_duplicate_and_edited_or_deleted_twins_are_never_overwritten():
    ad, fake, _ = make()
    a = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    b = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert a.provider_object_id == b.provider_object_id and b.data["created"] is False and len(fake.puts) == 1
    stored = next(iter(fake.data["BankTransactions"].values()))
    stored["LineItems"][0]["LineAmount"] = Decimal("380.01")
    c = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert not c.ok and "conflict" in c.error and len(fake.puts) == 1
    stored["Status"] = "DELETED"
    assert not ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV).ok and len(fake.puts) == 1


def test_silent_drop_is_caught_by_read_back_and_unknown_outcome_is_resolved():
    ad, fake, _ = make()
    fake.drop_writes = True
    r = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert not r.ok and "cannot be read back" in r.error
    ad2, fake2, _ = make()
    ad2._client()._retries = 0
    fake2.timeout_after_commit = 1
    r2 = ad2.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert r2.ok and len(fake2.data["BankTransactions"]) == 1 and len(fake2.puts) == 1


def test_invalid_figures_other_currency_unmapped_accounts_and_missing_mapping_are_refused_before_posting():
    ad, fake, _ = make()
    no_inv_refund = [({**c, "invoice_ref": ""} if c["type"] == "refund" else c) for c in COMPONENTS]
    for mut in ({"amount": 14807}, {"currency": "eur"}, {"components": COMPONENTS + [{"id": "x", "type": "mystery", "amount": 1}]}, {"components": no_inv_refund}):
        r = ad.execute("accounting.bank_transaction.create", {**REQ, **mut}, envelope=ENV)
        assert not r.ok and "validation_failed" in r.error
    assert fake.puts == []
    bad, f2, _ = make(accounts=xc.Accounts(bank=BANK_ACCT_ID, clearing="610", fees="404", refunds="800", dispute_hold="612"))   # 800 = system account
    r = bad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert not r.ok and "account mapping refused" in r.error and f2.puts == []
    noacc, f3, _ = make(accounts=None)
    assert not noacc.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV).ok and f3.puts == []


def test_is_reconciled_is_refused_even_though_xero_would_honour_it():
    fake = FakeXeroTransport()
    st, _h, resp = fake._put("BankTransactions", "k", json.dumps({"BankTransactions": [{
        "Type": "RECEIVE", "BankAccount": {"Code": "090"}, "IsReconciled": True,
        "LineItems": [{"Description": "x", "UnitAmount": 5, "Quantity": 1, "AccountCode": "610"}]}]}).encode())
    assert resp["BankTransactions"][0]["IsReconciled"] is True                     # control: the API would take it
    ad, fake2, _ = make()
    for body in ({"IsReconciled": True}, {"LineItems": [{"IsReconciled": False}]}):
        with pytest.raises(xc.XeroError, match="never marks anything reconciled"):
            ad._client().put("bank_transaction", body, idempotency_key="k-1")
    assert fake2.puts == []


# ── the human-confirmation step ─────────────────────────────────────────────────────────────────────────
def test_human_confirmation_is_a_read_a_say_so_never_reconciles_and_xero_reporting_it_does():
    ad, fake, _ = make()
    r = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=None if False else ENV)
    n_puts = len(fake.puts)
    s = ad.execute("accounting.reconciliation.status.read", {"bank_transaction_id": r.provider_object_id, "confirmed_by": "a.accountant"})
    assert s.ok and s.data["state"] == xc.AWAITING and s.data["attestation_unverified"] and s.data["written_by_connector"] is False
    fake.human_reconcile("BankTransactions", r.provider_object_id)
    s2 = ad.execute("accounting.reconciliation.status.read", {"bank_transaction_id": r.provider_object_id, "confirmed_by": "a.accountant"})
    assert s2.data["state"] == xc.RECONCILED and not s2.data["attestation_unverified"] and len(fake.puts) == n_puts
    assert ad.observe(r.provider_object_id).data["reconciliation"]["state"] == xc.RECONCILED
    fake.data["BankTransactions"][r.provider_object_id]["LineItems"][1]["AccountCode"] = "612"        # edited after posting
    plan = xc.plan_from_fields(REQ, home_currency="usd")
    assert xc.confirm_human_reconciliation(ad._client(), ACC, r.provider_object_id, plan=plan)["drift"] is True


# ── payments, journals, credit notes ────────────────────────────────────────────────────────────────────
def test_payment_is_idempotent_read_back_twice_not_reconciled_and_refused_on_a_non_authorised_invoice():
    ad, fake, _ = make()
    seed_invoice(fake)
    r = ad.execute("accounting.payment.create", dict(PAY), envelope=ENV)
    assert r.ok and r.data["created"] and r.data["amount"] == 5000 and r.data["is_reconciled"] is False and r.data["invoice_amount_due_after"] == 7000
    assert "IsReconciled" not in fake.puts[0][1]
    again = ad.execute("accounting.payment.create", dict(PAY), envelope=ENV)
    assert again.ok and again.data["created"] is False and len(fake.puts) == 1
    for bad in ({"amount": 12001}, {"date": "05/03/2026"}, {"invoice_id": "x"}):
        assert not ad.execute("accounting.payment.create", {**PAY, **bad}, envelope=ENV).ok
    paid, f2, _ = make()
    seed_invoice(f2, status="PAID")
    assert not paid.execute("accounting.payment.create", dict(PAY), envelope=ENV).ok and f2.puts == []


def test_manual_journal_is_balanced_non_bank_only_and_idempotent_and_credit_note_is_idempotent():
    ad, fake, _ = make()
    j = ad.execute("accounting.manual_journal.create", dict(JNL), envelope=ENV)
    assert j.ok and j.data["balanced"] and j.data["status"] == "POSTED"
    assert ad.execute("accounting.manual_journal.create", dict(JNL), envelope=ENV).data["created"] is False
    bank = {**JNL, "lines": [{"account_code": "090", "amount": 2500}, {"account_code": "611", "amount": -2500}]}
    assert "bank account" in ad.execute("accounting.manual_journal.create", bank, envelope=ENV).error
    unb = {**JNL, "lines": [{"account_code": "613", "amount": 2500}, {"account_code": "611", "amount": -2400}]}
    assert "does not balance" in ad.execute("accounting.manual_journal.create", unb, envelope=ENV).error
    c = ad.execute("accounting.credit_note.create", dict(CN), envelope=ENV)
    assert c.ok and c.data["created"] and c.data["amount"] == 2500
    assert ad.execute("accounting.credit_note.create", dict(CN), envelope=ENV).data["created"] is False
    assert len(fake.puts) == 2


# ── reads ───────────────────────────────────────────────────────────────────────────────────────────────
def test_fixture_shapes_are_minor_units_and_whitelisted_and_requests_carry_tenant_and_bearer():
    ad, fake, _ = make()
    fake.data["Invoices"][INV_ID] = load("invoice_authorised.fixture.json")["Invoices"][0]
    r = ad.execute("accounting.invoice.read", {"id": INV_ID})
    assert r.ok and r.data["amount"] == 12000 and r.data["date"] == "2026-03-01" and "SomeNewField" not in r.data and r.provider_object_id == INV_ID
    call = [c for c in fake.calls if "/Invoices/" in c[1]][0]
    assert call[0] == "GET" and call[2]["Authorization"].startswith("Bearer ") and call[2]["xero-tenant-id"] == TENANT
    assert urllib.parse.urlsplit(call[1]).netloc == "api.xero.com"
    bt = xc.normalise_bank_transaction(load("bank_transaction_receive.fixture.json")["BankTransactions"][0], accounts=ACC)
    assert bt["balanced"] and bt["amount"] == 14808
    assert xc.list_connections(lambda m, u, h, b: (200, {}, load("connections.fixture.json")), "t")[0]["tenant_name"] == "Synthetic Demo Co"


def test_listing_paginates_and_filters_are_typed_and_injection_never_reaches_the_wire():
    ad, fake, _ = make()
    for i in range(1, 251):
        fake.data["Invoices"][f"{i:08x}-0000-4000-8000-000000000000"] = {
            "InvoiceID": f"{i:08x}-0000-4000-8000-000000000000", "InvoiceNumber": f"INV-{i}", "Total": Decimal("1.00"), "AmountDue": Decimal("1.00")}
    r = ad.execute("accounting.invoice.read", {"all_pages": True})
    assert r.ok and r.data["count"] == 250
    pages = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(c[1]).query)) for c in fake.calls if "/Invoices" in c[1]]
    assert [p["page"] for p in pages] == ["1", "2", "3"] and all(p["pageSize"] == "100" for p in pages)
    n = len(fake.calls)
    for bad in ({"id": "1' or 1=1"}, {"where": {"Id; drop": "1"}}, {"where": {"Status": 'x" OR 1==1 OR Status=="'}}):
        assert not ad.execute("accounting.invoice.read", bad).ok
    assert len(fake.calls) == n                                         # rejected before any API call


@pytest.mark.parametrize("kind", sorted(xc.READ_ENTITIES))
def test_every_required_entity_reads(kind):
    ad, fake, _ = make()
    coll, idf, _ = xc.READ_ENTITIES[kind]
    rid = "a1111111-1111-4111-8111-111111111111"
    fake.data[coll][rid] = {idf: rid, "Status": "ACTIVE", "Code": "001", "Type": "BANK", "Class": "ASSET", "Total": Decimal("1.50"), "LineItems": [],
                            "BankAccount": {"Code": "090"}}
    r = ad.execute(f"accounting.{kind}.read", {"id": rid})
    assert r.ok and r.data["id"] == rid
    assert not ad.execute(f"accounting.{kind}.read", {"id": "b2222222-2222-4222-8222-222222222222"}).ok


def test_observe_roundtrips_and_refuses_odd_refs():
    ad, fake, _ = make()
    created = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    obs = ad.observe(created.provider_object_id)
    assert obs.found and obs.data["payout"] == "po_FX0001"
    assert ad.observe(f"bank_transaction:{created.provider_object_id}").found
    assert not ad.observe("b2222222-2222-4222-8222-222222222222").found and not ad.observe("vendor:1").found and not ad.observe("../x").found


# ── OAuth ───────────────────────────────────────────────────────────────────────────────────────────────
def test_refresh_token_rotation_is_persisted_and_used_for_the_next_refresh_and_basic_auth_is_used():
    ad, fake, resolver = make()
    assert ad.health().healthy and fake.refresh_count == 1
    assert resolver.resolve("xero:token")["refresh_token"] == "FIXTURE-REFRESH-TOKEN-1"
    ad.clock.t += 7200
    assert ad.health().healthy and fake.refresh_count == 2                  # the fake rejects the old token, so this proves it
    assert resolver.resolve("xero:token")["refresh_token"] == "FIXTURE-REFRESH-TOKEN-2"
    call = [c for c in fake.calls if c[1] == xc.TOKEN_URL][0]
    assert call[2]["Authorization"] == xc.basic_auth_header("FIXTURE-CLIENT-ID", "FIXTURE-CLIENT-SECRET")
    assert b"FIXTURE-CLIENT-SECRET" not in call[3] and b"client_id" not in call[3]


def test_a_read_only_resolver_fails_loudly_instead_of_losing_the_rotated_token_and_a_stale_token_is_not_connected():
    class RO:
        def resolve(self, ref):
            return {"client_secret": "FIXTURE-CLIENT-SECRET"} if ref.endswith("client") else {"refresh_token": "FIXTURE-REFRESH-TOKEN-0", "tenant_id": TENANT}
    fake = FakeXeroTransport()
    ad = XeroAdapter(transport=fake, resolver=RO(), credential_ref="xero:token", client_id=fake.client_id, accounts=ACC, clock=Clock(), sleep=lambda s: None)
    r = ad.execute("accounting.account.read", {})
    assert not r.ok and "could not be persisted" in r.error and "FIXTURE-REFRESH-TOKEN" not in r.error
    stale, *_ = make(refresh="FIXTURE-REFRESH-TOKEN-OLD")
    s = stale.connect({}, "xero:token")
    assert not s.connected and s.detail == "auth_revoked"


def test_authorize_url_and_code_exchange_with_basic_auth_record_the_single_tenant():
    fake = FakeXeroTransport()
    resolver = InMemorySecretResolver()
    resolver.put("xero:client", {"client_secret": fake.client_secret})
    flow = XeroOAuthFlow(config=xero_oauth_config(client_id=fake.client_id, redirect_uri="http://localhost:8765/callback"), resolver=resolver, transport=fake)
    url = urllib.parse.urlparse(flow.authorize_url(state="S1"))
    q = dict(urllib.parse.parse_qsl(url.query))
    assert f"{url.scheme}://{url.netloc}{url.path}" == xc.AUTHORIZE_URL
    assert "offline_access" in q["scope"].split() and q["response_type"] == "code" and q["state"] == "S1"
    ro = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(xero_oauth_config(client_id="c", redirect_uri="http://localhost/cb", read_only=True).authorize_url).query))
    assert "accounting.banktransactions" not in xero_oauth_config(client_id="c", redirect_uri="x", read_only=True).scopes
    grant = flow.exchange_code("CODE-1", now=1000.0)
    assert grant.refresh_token == "FIXTURE-REFRESH-TOKEN-1" and grant.expires_at == 2800.0 and grant.account_ref == TENANT
    assert list_tenants(fake, grant.access_token)[0]["tenant_id"] == TENANT


def test_loopback_connect_stores_the_tenant_and_the_adapter_needs_nothing_else_typed():
    fake = FakeXeroTransport()
    resolver = InMemorySecretResolver()
    resolver.put("xero:client", {"client_secret": fake.client_secret})
    flow = XeroOAuthFlow(config=xero_oauth_config(client_id=fake.client_id, redirect_uri="http://127.0.0.1:8794/callback"), resolver=resolver, transport=fake)

    def browser(url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        cb = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": "CODE-1", "state": q["state"]})
        threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=5).read(), daemon=True).start()
    broker = InMemoryCredentialBroker()
    res = LoopbackConnect(flow=flow, broker=broker, open_browser=browser, timeout=10).run()
    assert res.account_ref == TENANT
    broker.resolver.put("xero:client", {"client_secret": fake.client_secret})
    ad = XeroAdapter(transport=fake, resolver=broker.resolver, credential_ref=res.credential_ref, client_id=fake.client_id, accounts=ACC, sleep=lambda s: None)
    state = verify_setup(ad, credential_ref=res.credential_ref)
    assert state.state is SetupState.VERIFIED_READ and state.account_ref == TENANT


def test_setup_guide_is_registered_and_offers_no_safe_write():
    g = SETUP_GUIDES["xero"]
    assert "offline_access" in g.required_scopes and g.safe_write_capability == "" and g.smoke_capability == "accounting.account.read"
    assert "cannot reconcile" in g.used_for.lower() or "never does" in g.used_for.lower()


# ── rate limits ─────────────────────────────────────────────────────────────────────────────────────────
def test_a_minute_429_waits_retry_after_then_succeeds_and_the_daily_limit_stops_without_sleeping():
    ad, fake, _ = make()
    ad.health()
    fake.script = [(429, {"Retry-After": "7", "X-Rate-Limit-Problem": "minute"})]
    assert ad.execute("accounting.invoice.read", {"id": INV_ID}).error == "object_not_found"
    assert ad.sleeps == [7.0] and ad._client().limits.throttled == 1 and ad._client().limits.day_remaining == 4999
    fake.script = [(429, {"Retry-After": "3600", "X-Rate-Limit-Problem": "day"})]
    r = ad.execute("accounting.invoice.read", {"id": INV_ID})
    assert not r.ok and r.retryable and "rate_limited" in r.error and ad.sleeps == [7.0]
    n = len(fake.calls)
    assert not ad.execute("accounting.invoice.read", {"id": INV_ID}).ok and len(fake.calls) == n          # no network call after the day limit


def test_a_429_on_a_write_retries_with_the_same_idempotency_key_and_posts_once():
    ad, fake, _ = make()
    fake.script = [(200, {}), (200, {}), (200, {}), (429, {"Retry-After": "2", "X-Rate-Limit-Problem": "minute"})]
    r = ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    assert r.ok and len(fake.data["BankTransactions"]) == 1
    assert len({c[2]["Idempotency-Key"] for c in fake.calls if c[0] == "PUT"}) == 1 and 2.0 in ad.sleeps


def test_errors_are_normalised_and_retryable_flags_are_right():
    ad, fake, _ = make()
    ad.health()
    fake.script = [(403, {})]
    r = ad.execute("accounting.invoice.read", {"id": INV_ID})
    assert not r.ok and "permission_denied" in r.error and not r.retryable
    fake.script = [(429, {"Retry-After": "1"})] * 10
    r = ad.execute("accounting.invoice.read", {"id": INV_ID})
    assert not r.ok and r.retryable and "rate_limited" in r.error


# ── no credential leak ──────────────────────────────────────────────────────────────────────────────────
def test_no_credential_in_any_result_error_observation_or_repr():
    ad, fake, resolver = make()
    seed_invoice(fake)
    outs = [repr(ad.execute("accounting.invoice.read", {"id": INV_ID})), repr(ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)),
            repr(ad.execute("accounting.bank_transaction.create", {**REQ, "amount": 1}, envelope=ENV)), repr(ad.execute("accounting.payment.create", dict(PAY), envelope=ENV)),
            repr(ad.observe("a1111111-1111-4111-8111-111111111111")), repr(ad.connect({}, "xero:token")), repr(ad.health())]
    bad, *_ = make(refresh="FIXTURE-REFRESH-TOKEN-OLD")
    outs += [repr(bad.connect({}, "xero:token")), repr(bad.execute("accounting.invoice.read", {"id": INV_ID}))]
    text = "\n".join(outs)
    for s in SECRETS + ("FIXTURE-REFRESH-TOKEN-OLD",):
        assert s not in text
    assert resolver.resolve("xero:token")["refresh_token"].startswith("FIXTURE-REFRESH-TOKEN-")


def test_provider_data_is_not_written_anywhere(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ad, fake, _ = make()
    ad.execute("accounting.bank_transaction.create", dict(REQ), envelope=ENV)
    ad.execute("accounting.account.read", {"all_pages": True})
    assert [f for f in tmp_path.rglob("*") if f.is_file()] == []


def test_the_transport_captures_response_headers(tmp_path):
    from redevops_connectors.transport import UrllibTransport
    import http.server, socketserver

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(429)
            self.send_header("Retry-After", "9")
            self.send_header("X-Rate-Limit-Problem", "minute")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass
    with socketserver.TCPServer(("127.0.0.1", 0), H) as srv:
        threading.Thread(target=srv.handle_request, daemon=True).start()
        r = UrllibTransport().request("GET", f"http://127.0.0.1:{srv.server_address[1]}/x")
    assert r.status == 429 and r.headers["retry-after"] == "9" and r.headers["x-rate-limit-problem"] == "minute"


# ── the shared core is byte-identical to agentic-os's copy ─────────────────────────────────────────────────
def test_core_files_are_pinned():
    pin = Path(__file__).resolve().parent.parent / "fixtures" / "CORE_SHA256"
    pins = {name: sha for sha, name in (line.split() for line in pin.read_text().splitlines() if line.strip())}
    assert pins["xero_core.py"] == hashlib.sha256(Path(xc.__file__).read_bytes()).hexdigest(), "xero_core.py changed: sync agentic-os and the pin"
