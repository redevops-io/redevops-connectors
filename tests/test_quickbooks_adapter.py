"""QuickBooks Online adapter against SYNTHETIC fixtures and a stateful fake of Intuit's documented protocol. Nothing here
ran against a live Intuit account: it proves the contract (advertise-only-implemented, envelope-gating, idempotency,
observe round-trip, no credential leak, token rotation), not live behaviour."""
from __future__ import annotations

import hashlib
import threading
import urllib.parse
import urllib.request
from decimal import Decimal
from pathlib import Path

import pytest

from _qbo_fake import FakeQuickBooks, load
from redevops_connectors import InMemorySecretResolver, UnsupportedCapability
from redevops_connectors.conformance import ConformanceProbe, run_conformance
from redevops_connectors.connect_flow import InMemoryCredentialBroker, LoopbackConnect
from redevops_connectors.providers import QuickBooksAdapter, QuickBooksOAuthFlow, quickbooks_oauth_config
from redevops_connectors.providers import quickbooks_core as qc
from redevops_connectors.setup import SETUP_GUIDES, SetupState, verify_setup

ACC = qc.Accounts(bank="35", clearing="36", fees="80", refunds="81", dispute_hold="82", adjustment="83")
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
REQ = {"payout": "po_FX0001", "amount": 14808, "currency": "usd", "components": COMPONENTS,
       "lines": {"charge": 38000, "fee": 2692, "refund": 2500, "dispute": 18000}}


def _seed_invoices(fake):
    fake.entities.setdefault("Invoice", {
        "11": {"Id": "11", "SyncToken": "0", "DocNumber": "1001", "TotalAmt": Decimal("120.00"), "Balance": Decimal("0"), "CustomerRef": {"value": "58"}},
        "12": {"Id": "12", "SyncToken": "0", "DocNumber": "1002", "TotalAmt": Decimal("80.00"), "Balance": Decimal("0"), "CustomerRef": {"value": "59"}},
        "13": {"Id": "13", "SyncToken": "0", "DocNumber": "1003", "TotalAmt": Decimal("180.00"), "Balance": Decimal("0"), "CustomerRef": {"value": "60"}}})


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


def make(fake=None, *, accounts=ACC, refresh="FIXTURE-REFRESH-TOKEN-0", **kw):
    fake = fake or FakeQuickBooks()
    _seed_invoices(fake)
    resolver = InMemorySecretResolver()
    resolver.put("quickbooks:token", {"refresh_token": refresh, "realm_id": fake.realm})
    resolver.put("quickbooks:client", {"client_secret": fake.client_secret})
    clock = Clock()
    ad = QuickBooksAdapter(transport=fake, resolver=resolver, credential_ref="quickbooks:token", client_id=fake.client_id,
                           environment=fake.env, accounts=accounts, clock=clock, sleep=lambda s: None, **kw)
    return ad, fake, resolver, clock


def test_advertises_only_what_it_implements_with_honest_tiers():
    ad, *_ = make()
    caps = {c.name: c for c in ad.capabilities()}
    assert set(caps) == {f"accounting.{k}.read" for k in qc.READ_ENTITIES} | {"accounting.journal_entry.create"}
    assert all(c.tier == 1 and not c.write for n, c in caps.items() if n.endswith(".read"))
    assert caps["accounting.journal_entry.create"].tier == 3 and caps["accounting.journal_entry.create"].write
    with pytest.raises(UnsupportedCapability):
        ad.execute("accounting.journal_entry.delete", {}, envelope=object())


def test_passes_conformance_with_a_write():
    ad, fake, resolver, _ = make()
    probe = ConformanceProbe(write_capability="accounting.journal_entry.create", write_request=dict(REQ), observe_ref="101")
    report = run_conformance(ad, probe=probe, resolver=resolver)
    assert report.passed, [(c.name, c.detail) for c in report.failures()]
    assert len(fake.entities["JournalEntry"]) == 1                      # three identical writes, one entry


def test_write_refuses_without_envelope_and_posts_nothing():
    ad, fake, *_ = make()
    r = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=None)
    assert not r.ok and "envelope" in r.error.lower() and fake.posts == [] and fake.calls == []


# ── rotation ────────────────────────────────────────────────────────────────────────────────────────────
def test_refresh_token_rotation_is_persisted_and_used_for_the_next_refresh():
    ad, fake, resolver, clock = make()
    assert ad.health().healthy and fake.refresh_count == 1
    assert resolver.resolve("quickbooks:token")["refresh_token"] == "FIXTURE-REFRESH-TOKEN-1"
    clock.t += 7200
    assert ad.health().healthy and fake.refresh_count == 2              # fake rejects the old token, so this proves it
    assert resolver.resolve("quickbooks:token")["refresh_token"] == "FIXTURE-REFRESH-TOKEN-2"


def test_a_read_only_resolver_fails_loudly_instead_of_losing_the_rotated_token():
    class RO:
        def resolve(self, ref):
            return {"client_secret": "FIXTURE-CLIENT-SECRET"} if ref.endswith("client") else {
                "refresh_token": "FIXTURE-REFRESH-TOKEN-0", "realm_id": "9130350000000001"}
    fake = FakeQuickBooks()
    ad = QuickBooksAdapter(transport=fake, resolver=RO(), credential_ref="quickbooks:token", client_id=fake.client_id,
                           accounts=ACC, clock=Clock(), sleep=lambda s: None)
    r = ad.execute("accounting.account.read", {"id": "1"})
    assert not r.ok and "could not be persisted" in r.error and "FIXTURE-REFRESH-TOKEN" not in r.error


def test_stale_refresh_token_means_not_connected_not_a_crash():
    ad, *_ = make(refresh="FIXTURE-REFRESH-TOKEN-OLD")
    s = ad.connect({}, "quickbooks:token")
    assert not s.connected and s.detail == "auth_revoked"


def test_token_call_uses_basic_auth_and_keeps_secret_out_of_the_body():
    ad, fake, *_ = make()
    ad.health()
    call = [c for c in fake.calls if c["url"] == qc.TOKEN_URL][0]
    assert call["headers"]["Authorization"] == qc.basic_auth_header("FIXTURE-CLIENT-ID", "FIXTURE-CLIENT-SECRET")
    assert b"FIXTURE-CLIENT-SECRET" not in call["body"] and b"client_id" not in call["body"]


# ── OAuth connect (authorization code) ──────────────────────────────────────────────────────────────────
def _flow(fake, resolver, redirect):
    cfg = quickbooks_oauth_config(client_id=fake.client_id, redirect_uri=redirect)
    return QuickBooksOAuthFlow(config=cfg, resolver=resolver, transport=fake)


def test_authorize_url_and_code_exchange_with_basic_auth():
    fake = FakeQuickBooks()
    resolver = InMemorySecretResolver()
    resolver.put("quickbooks:client", {"client_secret": fake.client_secret})
    flow = _flow(fake, resolver, "http://localhost:8765/callback")
    url = urllib.parse.urlparse(flow.authorize_url(state="S1"))
    q = dict(urllib.parse.parse_qsl(url.query))
    assert f"{url.scheme}://{url.netloc}{url.path}" == qc.AUTHORIZE_URL
    assert q["scope"] == "com.intuit.quickbooks.accounting" and q["response_type"] == "code" and q["state"] == "S1"
    grant = flow.exchange_code("CODE-1", now=1000.0)
    assert grant.refresh_token == "FIXTURE-REFRESH-TOKEN-1" and grant.expires_at == 4600.0


def test_loopback_connect_carries_the_realm_id_from_the_redirect_into_the_stored_grant():
    fake = FakeQuickBooks()
    resolver = InMemorySecretResolver()
    resolver.put("quickbooks:client", {"client_secret": fake.client_secret})
    flow = _flow(fake, resolver, "http://127.0.0.1:8793/callback")

    def browser(url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        cb = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": "CODE-1", "state": q["state"], "realmId": fake.realm})
        threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=5).read(), daemon=True).start()
    broker = InMemoryCredentialBroker()
    res = LoopbackConnect(flow=flow, broker=broker, open_browser=browser, timeout=10).run()
    assert res.account_ref == fake.realm
    mat = broker.resolver.resolve(res.credential_ref)
    assert mat["account_ref"] == fake.realm and mat["refresh_token"] == "FIXTURE-REFRESH-TOKEN-1" and mat["expires_at"]
    # the adapter built on that ref needs nothing else typed: realm comes from the grant, secret from the resolver
    broker.resolver.put("quickbooks:client", {"client_secret": fake.client_secret})
    ad = QuickBooksAdapter(transport=fake, resolver=broker.resolver, credential_ref=res.credential_ref,
                           client_id=fake.client_id, accounts=ACC, sleep=lambda s: None)
    state = verify_setup(ad, credential_ref=res.credential_ref)
    assert state.state is SetupState.VERIFIED_READ and state.account_ref == fake.realm


def test_setup_guide_is_registered():
    g = SETUP_GUIDES["quickbooks"]
    assert g.required_scopes == ("com.intuit.quickbooks.accounting",) and g.safe_write_capability == ""


# ── reads ───────────────────────────────────────────────────────────────────────────────────────────────
def test_request_shape_sandbox_and_production_hosts_and_pinned_minorversion():
    ad, fake, *_ = make()
    fake.entities["Invoice"] = {"9": load("quickbooks", "invoice_query.fixture.json")["QueryResponse"]["Invoice"][0]}
    r = ad.execute("accounting.invoice.read", {"id": "9"})
    assert r.ok and r.data["amount"] == 12000 and r.data["customer"] == "58" and r.provider_object_id == "9"
    call = [c for c in fake.calls if "/query" in c["url"]][0]
    sp = urllib.parse.urlsplit(call["url"])
    assert sp.netloc == "sandbox-quickbooks.api.intuit.com" and sp.path == f"/v3/company/{fake.realm}/query"
    assert dict(urllib.parse.parse_qsl(sp.query))["minorversion"] == "75"
    assert call["headers"]["Authorization"].startswith("Bearer ") and call["method"] == "GET"
    prod = FakeQuickBooks(environment="production")
    ad2, *_ = make(prod)
    ad2.health()
    assert urllib.parse.urlsplit([c for c in prod.calls if "/query" in c["url"]][0]["url"]).netloc == "quickbooks.api.intuit.com"


def test_listing_paginates_with_startposition():
    ad, fake, *_ = make()
    fake.entities["Customer"] = {str(i): {"Id": str(i), "DisplayName": f"c{i}"} for i in range(1, 251)}
    r = ad.execute("accounting.customer.read", {"all_pages": True})
    assert r.ok and r.data["count"] == 250
    pos = [urllib.parse.parse_qs(urllib.parse.urlsplit(c["url"]).query)["query"][0].split("startposition ")[1].split()[0]
           for c in fake.calls if "/query" in c["url"]]
    assert pos == ["1", "101", "201"]


@pytest.mark.parametrize("key", sorted(qc.READ_ENTITIES))
def test_every_required_entity_reads(key):
    ad, fake, *_ = make()
    fake.entities[qc.READ_ENTITIES[key]] = {"7": {"Id": "7", "SyncToken": "0", "TotalAmt": Decimal("10.50"), "Line": []}}
    r = ad.execute(f"accounting.{key}.read", {"id": "7"})
    assert r.ok and r.data["id"] == "7"
    assert not ad.execute(f"accounting.{key}.read", {"id": "8"}).ok


def test_injection_in_ids_and_filters_never_reaches_the_wire():
    ad, fake, *_ = make()
    assert not ad.execute("accounting.invoice.read", {"id": "1' or Id != '"}).ok
    assert not ad.execute("accounting.invoice.read", {"where": {"Id; drop": "1"}}).ok
    assert fake.calls == []                                             # rejected before any token or API call


def test_normalised_fixture_shapes_are_minor_units_and_whitelisted():
    inv = qc.normalise_entity("Invoice", load("quickbooks", "invoice_query.fixture.json")["QueryResponse"]["Invoice"][0])
    assert inv["amount"] == 12000 and "domain" not in inv and "_note" not in inv


# ── the write ───────────────────────────────────────────────────────────────────────────────────────────
def test_clearing_entry_balanced_dispute_left_open_exact_decimals_requestid():
    ad, fake, *_ = make()
    r = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    assert r.ok and r.data["created"] is True and r.data["amount"] == 14808 and r.data["balanced"] is True
    (entry,) = fake.posts
    lines = [(l["JournalEntryLineDetail"]["PostingType"], l["JournalEntryLineDetail"]["AccountRef"]["value"], l["Amount"])
             for l in entry["Line"]]
    assert sorted(lines) == sorted([
        ("Debit", "35", Decimal("148.08")), ("Debit", "80", Decimal("3.78")), ("Debit", "80", Decimal("2.62")),
        ("Debit", "80", Decimal("5.52")), ("Debit", "80", Decimal("15.00")), ("Debit", "81", Decimal("25.00")),
        ("Debit", "82", Decimal("180.00")), ("Credit", "36", Decimal("380.00"))])
    dispute = [l for l in entry["Line"] if l["JournalEntryLineDetail"]["AccountRef"]["value"] == "82"][0]
    assert dispute["JournalEntryLineDetail"]["Entity"]["EntityRef"]["value"] == "60"          # linked to the invoice's customer
    assert "[inv=1003 src=txn_FX0005]" in dispute["Description"]
    assert "not written off" in entry["PrivateNote"]            # an open ASSET item, never an expense or write-off
    assert r.data["open_items"][0]["amount"] == 18000
    post = [c for c in fake.calls if c["method"] == "POST" and "/journalentry" in c["url"]][0]
    qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(post["url"]).query))
    assert qs["requestid"].startswith("rd-je-") and qs["minorversion"] == "75"
    assert b'"Amount":148.08' in post["body"]


def test_rerun_does_not_duplicate_and_conflicting_content_is_never_overwritten():
    ad, fake, *_ = make()
    a = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    b = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    assert a.provider_object_id == b.provider_object_id and b.data["created"] is False and len(fake.posts) == 1
    next(iter(fake.entities["JournalEntry"].values()))["Line"][0]["Amount"] = Decimal("148.09")
    c = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    assert not c.ok and "conflict" in c.error and len(fake.posts) == 1


def test_silent_drop_is_caught_by_read_back_and_unknown_outcome_is_resolved():
    ad, fake, *_ = make()
    fake.drop_writes = True
    r = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    assert not r.ok and "cannot be read back" in r.error
    ad2, fake2, *_ = make()
    ad2._client()._retries = 0
    fake2.timeout_after_commit = 1
    r2 = ad2.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    assert r2.ok and len(fake2.entities["JournalEntry"]) == 1 and len(fake2.posts) == 1


def test_invalid_figures_adjustments_and_other_currency_are_refused_before_posting():
    ad, fake, *_ = make()
    no_inv_refund = [({**c, "invoice_ref": ""} if c["type"] == "refund" else c) for c in COMPONENTS]
    for mut in ({"amount": 14807}, {"currency": "eur"}, {"components": COMPONENTS + [{"id": "x", "type": "mystery", "amount": 1}]},
                {"components": no_inv_refund}, {"components": [{**c, "invoice_ref": "9999"} if c["id"] == "txn_FX0005" else c for c in COMPONENTS]}):
        r = ad.execute("accounting.journal_entry.create", {**REQ, **mut}, envelope=object())
        assert not r.ok and "validation_failed" in r.error
    assert fake.posts == []
    adj = {"amount": 14708, "components": COMPONENTS + [{"id": "a1", "type": "adjustment", "amount": -100, "invoice_ref": ""}]}
    no_suspense, fake4, *_ = make(accounts=qc.Accounts(bank="35", clearing="36", fees="80", refunds="81", dispute_hold="82"))
    assert not no_suspense.execute("accounting.journal_entry.create", {**REQ, **adj}, envelope=object()).ok and fake4.posts == []
    assert ad.execute("accounting.journal_entry.create", {**REQ, **adj}, envelope=object()).ok        # suspense account present
    noacc, fake3, *_ = make(accounts=None)
    assert not noacc.execute("accounting.journal_entry.create", dict(REQ), envelope=object()).ok and fake3.posts == []


def test_observe_roundtrips_by_entity_id():
    ad, fake, *_ = make()
    created = ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    obs = ad.observe(created.provider_object_id)
    assert obs.found and obs.data["payout"] == "po_FX0001"
    assert ad.observe(f"JournalEntry:{created.provider_object_id}").found
    assert not ad.observe("JournalEntry:999").found and not ad.observe("Vendor:1").found and not ad.observe("../x").found


def test_errors_are_normalised_and_retryable_flags_are_right():
    ad, fake, *_ = make()
    ad.health()
    fake.script = [403]
    r = ad.execute("accounting.invoice.read", {"id": "1"})
    assert not r.ok and "permission_denied" in r.error and not r.retryable
    fake.script = [429] * 10
    r = ad.execute("accounting.invoice.read", {"id": "1"})
    assert not r.ok and r.retryable and "rate_limited" in r.error


# ── no credential leak ──────────────────────────────────────────────────────────────────────────────────
def test_no_credential_in_any_result_error_or_observation():
    ad, fake, resolver, _ = make()
    outs = [repr(ad.execute("accounting.invoice.read", {"id": "1"})), repr(ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())),
            repr(ad.execute("accounting.journal_entry.create", {**REQ, "amount": 1}, envelope=object())),
            repr(ad.observe("101")), repr(ad.connect({}, "quickbooks:token")), repr(ad.health())]
    bad, *_ = make(refresh="FIXTURE-REFRESH-TOKEN-OLD")
    outs += [repr(bad.connect({}, "quickbooks:token")), repr(bad.execute("accounting.invoice.read", {"id": "1"}))]
    text = "\n".join(outs)
    for s in SECRETS + ("FIXTURE-REFRESH-TOKEN-OLD",):
        assert s not in text
    # and the token record in the resolver is the only place a token lives
    assert resolver.resolve("quickbooks:token")["refresh_token"].startswith("FIXTURE-REFRESH-TOKEN-")


def test_provider_data_is_not_written_anywhere(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ad, fake, *_ = make()
    ad.execute("accounting.journal_entry.create", dict(REQ), envelope=object())
    ad.execute("accounting.customer.read", {"all_pages": True})
    assert [f for f in tmp_path.rglob("*") if f.is_file()] == []


# ── the shared core is byte-identical to agentic-os's copy ─────────────────────────────────────────────────
def test_core_files_are_pinned():
    pin = Path(__file__).resolve().parent.parent / "fixtures" / "CORE_SHA256"
    pins = {name: sha for sha, name in (line.split() for line in pin.read_text().splitlines() if line.strip())}
    d = Path(qc.__file__).parent
    for name in ("quickbooks_core.py", "stripe_balance_core.py"):
        assert pins[name] == hashlib.sha256((d / name).read_bytes()).hexdigest(), f"{name} changed: sync agentic-os and the pin"
