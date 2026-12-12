"""HubSpot deal-to-cash surface against SYNTHETIC fixtures: deals (search, read), line items, invoices + payments, pipelines,
the write-back capabilities (deal property update, task, draft invoice), idempotency, independent read-back (observe),
rate-limit handling, error normalization and the no-credential-leak guarantees.

Fixture-verified only: nothing here has touched a HubSpot account (fixtures/hubspot/manifest.json says so).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List

import pytest

from redevops_connectors import FakeTransport, InMemorySecretResolver, OAuthFlow, Response, UnsupportedCapability
from redevops_connectors.conformance import ConformanceProbe, run_conformance
from redevops_connectors.providers.hubspot import (
    SCOPES_READ, SCOPES_WRITEBACK, HubSpotAdapter, hubspot_oauth_config)

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "hubspot"
TOKEN = "pat-na1-synthetic-deal-to-cash-secret"
ENV = object()


def load(name):
    return json.loads((FIX / name).read_text())


def R(status, name=None, headers=None, body=None):
    return Response(status, json=(load(name) if name else body), headers=headers or {})


class Seq(FakeTransport):
    """A FakeTransport whose route may answer a list of responses in order (the last one repeats)."""

    def request(self, method, url, *, headers=None, body=None, timeout=30.0):
        self.calls.append({"method": method.upper(), "url": url, "headers": dict(headers or {}),
                           "body": body.decode("utf-8") if isinstance(body, bytes) else body})
        for m, sub, resp in self.routes:
            if m == method.upper() and sub in url:
                if isinstance(resp, list):
                    return resp.pop(0) if len(resp) > 1 else resp[0]
                return resp
        return Response(status=404, text=f"no fake route for {method} {url}")

    def sent(self, method, sub):
        return [c for c in self.calls if c["method"] == method and sub in c["url"]]


@pytest.fixture
def resolver():
    r = InMemorySecretResolver()
    r.put("hubspot:token", {"access_token": TOKEN})
    return r


class Clock:
    def __init__(self):
        self.t, self.slept = 0.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def adapter(transport, resolver, clock=None, **kw):
    clock = clock or Clock()
    return HubSpotAdapter(transport=transport, resolver=resolver, credential_ref="hubspot:token",
                          sleep=clock.sleep, clock=clock.now, **kw), clock


# ── honest surface ───────────────────────────────────────────────────────────────
def test_capabilities_are_declared_with_honest_tiers_and_write_flags(resolver):
    a, _ = adapter(Seq(), resolver)
    caps = {c.name: c for c in a.capabilities()}
    reads = {"crm.deal.search", "crm.deal.read", "crm.contact.read", "crm.company.read", "crm.pipeline.read",
             "crm.property.read", "commerce.invoice.read"}
    for n in reads:
        assert caps[n].tier == 1 and not caps[n].write
    assert caps["crm.deal.update"].tier == 3 and caps["crm.deal.update"].write
    assert caps["commerce.invoice.draft.create"].tier == 3 and caps["commerce.invoice.draft.create"].write
    assert caps["crm.task.create"].write and caps["crm.contact.upsert"].write and caps["crm.note.create"].write
    # what the official docs say the API cannot do (or what was not built) is not advertised
    for n in ("commerce.payment.record", "crm.deal.stage.update", "commerce.invoice.open", "commerce.quote.publish"):
        assert n not in caps
        with pytest.raises(UnsupportedCapability):
            a.execute(n, {}, ENV)


def test_every_write_refuses_without_an_envelope(resolver):
    a, _ = adapter(Seq(), resolver)
    for n in ("crm.deal.update", "crm.task.create", "commerce.invoice.draft.create", "crm.note.create"):
        r = a.execute(n, {"deal_id": "501"}, None)
        assert not r.ok and "envelope" in r.error.lower()


# ── deal search: filters, paging, throttle, truncation ────────────────────────────
def test_deal_search_pages_and_sends_the_documented_filters(resolver):
    t = Seq().route("POST", "/crm/v3/objects/deals/search", [R(200, "deals_search_page1.json"), R(200, "deals_search_page2.json")])
    a, clock = adapter(t, resolver)
    r = a.execute("crm.deal.search", {"close_date_from": "2026-09-01", "close_date_to": "2026-12-12"}, None)
    assert r.ok and [d["id"] for d in r.data["deals"]] == ["501", "502", "503"] and r.data["pages"] == 2
    assert r.data["truncated"] is False
    first, second = [json.loads(c["body"]) for c in t.sent("POST", "/deals/search")]
    flt = {(f["propertyName"], f["operator"]): f["value"] for f in first["filterGroups"][0]["filters"]}
    assert flt[("hs_is_closed_won", "EQ")] == "true"
    assert flt[("closedate", "GTE")] == "1788220800000"          # 2026-09-01T00:00:00Z
    assert flt[("closedate", "LTE")] == "1797119999999"          # end of 2026-12-12 UTC
    assert first["sorts"] == [{"propertyName": "closedate", "direction": "ASCENDING"}] and "after" not in first
    assert second["after"] == "2"
    # the Search API allows 5 requests per second: the second page waited
    assert clock.slept and clock.slept[0] >= 0.2


def test_deal_search_reports_truncation_when_the_page_budget_runs_out(resolver):
    t = Seq().route("POST", "/deals/search", R(200, "deals_search_page1.json"))      # always another page
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.search", {"max_pages": 2}, None)
    assert r.ok and r.data["pages"] == 2 and r.data["truncated"] is True


def test_deal_search_rejects_a_bad_date_without_calling(resolver):
    t = Seq()
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.search", {"close_date_from": "yesterday"}, None)
    assert not r.ok and "close_date_from" in r.error and not t.calls


# ── deal read, contacts, companies, pipelines, properties ─────────────────────────
def test_deal_read_returns_associated_ids_and_line_items(resolver):
    t = (Seq().route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_read.json"))
         .route("POST", "/crm/v3/objects/line_items/batch/read", R(200, "line_items_batch.json")))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert r.ok and r.provider_object_id == "deals/501"
    assert r.data["associations"] == {"contacts": ["801"], "companies": ["901"], "line_items": ["1001", "1002"], "invoices": ["7001"]}
    assert [li["id"] for li in r.data["line_items"]] == ["1001", "1002"]
    url = t.sent("GET", "/deals/501")[0]["url"]
    assert "associations=contacts%2Ccompanies%2Cline_items%2Cinvoices" in url


def test_deal_read_handles_the_association_shape_seen_in_a_live_test_account(resolver):
    """Recorded SHAPE (not content) from the developer test account on 2026-12-12: the line-items key is ``"line items"`` (a space)
    and a company associated under two types is listed twice. The synthetic fixtures had neither."""
    live_shape = {"id": "501", "properties": {"dealname": "x"}, "associations": {
        "companies": {"results": [{"id": "901", "type": "deal_to_company"}, {"id": "901", "type": "deal_to_company_unlabeled"}]},
        "line items": {"results": [{"id": "1001", "type": "deal_to_line_item"}]},
        "contacts": {"results": [{"id": "801", "type": "deal_to_contact"}]}}}
    t = (Seq().route("GET", "/crm/v3/objects/deals/501", Response(200, json=live_shape))
         .route("POST", "/crm/v3/objects/line_items/batch/read", R(200, "line_items_batch.json")))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert r.ok
    assert r.data["associations"] == {"companies": ["901"], "line_items": ["1001"], "contacts": ["801"]}
    assert t.sent("POST", "/line_items/batch/read"), "line items must be read when the key has a space"


def test_deal_read_refuses_an_id_that_is_not_a_hubspot_object_id(resolver):
    t = Seq()
    a, _ = adapter(t, resolver)
    for bad in ("501/../contacts", "5?x=1", "", "abc"):
        r = a.execute("crm.deal.read", {"deal_id": bad}, None)
        assert not r.ok and not r.retryable
    assert not t.calls


def test_deal_read_detects_a_response_for_another_object(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(200, "deal_other_id.json"))
    a, _ = adapter(t, resolver)
    assert not a.execute("crm.deal.read", {"deal_id": "501"}, None).ok


def test_contact_and_company_batch_read(resolver):
    t = (Seq().route("POST", "/crm/v3/objects/contacts/batch/read", R(200, "contacts_batch.json"))
         .route("POST", "/crm/v3/objects/companies/batch/read", R(200, "companies_batch.json")))
    a, _ = adapter(t, resolver)
    c = a.execute("crm.contact.read", {"contact_ids": ["801", "999"]}, None)
    assert c.ok and c.data["results"][0]["properties"]["email"] == "dana@northwind.example" and c.data["missing"] == ["999"]
    assert a.execute("crm.company.read", {"company_ids": ["901"]}, None).data["results"][0]["properties"]["domain"] == "northwind.example"


def test_batch_read_chunks_at_one_hundred_ids(resolver):
    t = Seq().route("POST", "/contacts/batch/read", R(200, body={"results": []}))
    a, _ = adapter(t, resolver)
    a.execute("crm.contact.read", {"contact_ids": [str(i) for i in range(1, 251)]}, None)
    sizes = [len(json.loads(c["body"])["inputs"]) for c in t.sent("POST", "/contacts/batch/read")]
    assert sizes == [100, 100, 50]


def test_pipeline_closed_won_is_decided_by_metadata_never_by_label(resolver):
    t = Seq().route("GET", "/crm/v3/pipelines/deals", R(200, "pipelines_deals.json"))
    a, _ = adapter(t, resolver)
    stages = {s["id"]: s for s in a.execute("crm.pipeline.read", {}, None).data["pipelines"][0]["stages"]}
    assert stages["closedwon"]["is_won"] is True
    assert stages["closedlost"]["is_won"] is False
    assert stages["tricky"]["label"] == "Closed won" and stages["tricky"]["is_won"] is False


def test_property_preflight_distinguishes_missing_from_error(resolver):
    t = Seq().route("GET", "/crm/v3/properties/deals/redevops_payment_status", R(200, "property_exists.json"))
    a, _ = adapter(t, resolver)
    assert a.execute("crm.property.read", {"name": "redevops_payment_status"}, None).data["exists"] is True
    t2 = Seq().route("GET", "/crm/v3/properties/deals/", R(404, "property_missing.json"))
    a2, _ = adapter(t2, resolver)
    r = a2.execute("crm.property.read", {"name": "redevops_payment_status"}, None)
    assert r.ok and r.data["exists"] is False
    assert not a2.execute("crm.property.read", {"name": "Bad Name"}, None).ok


# ── invoices + payments ───────────────────────────────────────────────────────────
def _invoice_routes(assoc=None):
    return (Seq().route("POST", "/crm/v3/objects/invoices/batch/read", R(200, "invoices_batch.json"))
            .route("POST", "/crm/v4/associations/invoices/commerce_payments/batch/read", assoc or R(200, "invoice_payment_assoc_batch.json"))
            .route("POST", "/crm/v3/objects/commerce_payments/batch/read", R(200, "commerce_payments_batch.json")))


def test_invoice_read_walks_to_the_payments(resolver):
    a, _ = adapter(_invoice_routes(), resolver)
    r = a.execute("commerce.invoice.read", {"invoice_ids": ["7001"]}, None)
    assert r.ok and r.data["invoices"][0]["properties"]["hs_invoice_status"] == "paid"
    assert r.data["payments"][0]["properties"]["hs_latest_status"] == "succeeded"
    assert r.data["payment_links"] == {"7001": ["8001"]}


def test_invoice_read_without_the_payments_scope_reports_it_and_keeps_the_invoices(resolver):
    a, _ = adapter(_invoice_routes(R(403, "invoice_payment_assoc_forbidden.json")), resolver)
    r = a.execute("commerce.invoice.read", {"invoice_ids": ["7001"]}, None)
    assert r.ok and r.data["payments"] == [] and "crm.objects.commercepayments.read" in r.data["payments_unavailable"]


# ── writes: deal property update ───────────────────────────────────────────────────
def test_deal_update_patches_only_redevops_properties(resolver):
    t = Seq().route("PATCH", "/crm/v3/objects/deals/501", R(200, "deal_501_patched.json"))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_payment_status": "paid", "redevops_invoice_ref": "INV-0001"}}, ENV)
    assert r.ok and r.provider_object_id == "deals/501"
    assert json.loads(t.sent("PATCH", "/deals/501")[0]["body"]) == {"properties": {"redevops_payment_status": "paid", "redevops_invoice_ref": "INV-0001"}}


@pytest.mark.parametrize("prop", ["dealstage", "amount", "closedate", "hubspot_owner_id", "pipeline", "REDEVOPS_x", "redevops-x"])
def test_deal_update_refuses_standard_properties(resolver, prop):
    t = Seq()
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.update", {"deal_id": "501", "properties": {prop: "x"}}, ENV)
    assert not r.ok and not r.retryable and "not allowed" in r.error and not t.calls


def test_deal_update_can_be_given_an_explicit_allowlist(resolver):
    t = Seq().route("PATCH", "/crm/v3/objects/deals/501", R(200, "deal_501_patched.json"))
    a, _ = adapter(t, resolver, extra_writable_properties=["custom_payment_flag"])
    assert a.execute("crm.deal.update", {"deal_id": "501", "properties": {"custom_payment_flag": "1"}}, ENV).ok


def test_deal_update_precondition_refuses_to_overwrite_a_changed_value(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_patched.json")).route("PATCH", "/deals/501", R(200, "deal_501_patched.json"))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_payment_status": "overdue"},
                                      "expected": {"redevops_payment_status": ""}}, ENV)
    assert not r.ok and "precondition" in r.error and not t.sent("PATCH", "/deals/501")
    ok = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_payment_status": "overdue"},
                                       "expected": {"redevops_payment_status": "paid"}}, ENV)
    assert ok.ok


def test_deal_update_rejects_non_scalar_values(resolver):
    a, _ = adapter(Seq(), resolver)
    assert not a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": {"a": 1}}}, ENV).ok
    assert not a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": True}}, ENV).ok


def test_write_is_read_back_independently_through_observe(resolver):
    t = (Seq().route("PATCH", "/crm/v3/objects/deals/501", R(200, "deal_501_patched.json"))
         .route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_read_after_update.json")))
    a, _ = adapter(t, resolver)
    w = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_payment_status": "paid"}}, ENV)
    obs = a.observe(w.provider_object_id)
    assert obs.found and obs.data["properties"]["redevops_payment_status"] == "paid"
    assert obs.data["associations"]["contacts"] == ["801"]
    assert t.sent("GET", "/deals/501")           # a separate GET, not the PATCH reply
    assert not a.observe("deals/12345").found      # unknown id: 404 from the fake
    assert not a.observe("deals/../contacts/1").found


# ── writes: tasks + notes, idempotent ──────────────────────────────────────────────
def _task_routes(assoc, batch=None, create=True):
    t = Seq().route("GET", "/crm/v4/objects/deals/502/associations/tasks", assoc)
    if batch is not None:
        t.route("POST", "/crm/v3/objects/tasks/batch/read", batch)
    if create:
        t.route("POST", "/crm/v3/objects/tasks", R(201, "task_created.json"))
    return t


def test_task_create_is_created_once_per_key(resolver):
    t = _task_routes(R(200, "deal_tasks_assoc_empty.json"))
    a, _ = adapter(t, resolver)
    req = {"deal_id": "502", "subject": "Create the invoice for Contoso Annual", "body": "Won on 2026-11-02, no invoice found.",
           "due": "2026-12-14", "priority": "HIGH", "idempotency_key": "KEY-A"}
    r = a.execute("crm.task.create", req, ENV)
    assert r.ok and r.provider_object_id == "tasks/9001"
    body = json.loads(t.sent("POST", "/crm/v3/objects/tasks")[0]["body"])
    assert body["properties"]["hs_task_body"].endswith("[rdo:KEY-A]") and body["properties"]["hs_task_status"] == "NOT_STARTED"
    assert body["associations"] == [{"to": {"id": "502"}, "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 216}]}]

    # the same key again: the deal already has a task carrying the marker → no second create
    t2 = _task_routes(R(200, "deal_tasks_assoc.json"), R(200, "tasks_batch_marked.json"))
    again, _ = adapter(t2, resolver)
    r2 = again.execute("crm.task.create", req, ENV)
    assert r2.ok and r2.provider_object_id == "tasks/9001" and r2.data["deduplicated"] is True
    assert not t2.sent("POST", "/crm/v3/objects/tasks") or all("batch" in c["url"] for c in t2.sent("POST", "/crm/v3/objects/tasks"))


def test_task_with_a_different_key_is_not_a_duplicate(resolver):
    t = _task_routes(R(200, "deal_tasks_assoc.json"), R(200, "tasks_batch_unmarked.json"))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.task.create", {"deal_id": "502", "subject": "s", "idempotency_key": "KEY-B"}, ENV)
    assert r.ok and not r.data.get("deduplicated")


def test_task_create_fails_closed_when_the_duplicate_check_cannot_be_read(resolver):
    t = _task_routes(R(500, body={"status": "error", "message": "boom"}))
    a, _ = adapter(t, resolver, max_retries=1)
    r = a.execute("crm.task.create", {"deal_id": "502", "subject": "s", "idempotency_key": "KEY-A"}, ENV)
    assert not r.ok and r.retryable
    assert not [c for c in t.calls if c["method"] == "POST" and c["url"].endswith("/crm/v3/objects/tasks")]


def test_task_requires_an_idempotency_key_and_a_deal(resolver):
    t = Seq()
    a, _ = adapter(t, resolver)
    assert not a.execute("crm.task.create", {"deal_id": "502", "subject": "s"}, ENV).ok
    assert not a.execute("crm.task.create", {"deal_id": "x", "subject": "s", "idempotency_key": "k"}, ENV).ok
    assert not t.calls


def test_note_on_a_deal_with_a_key_is_created_once(resolver):
    t = (Seq().route("GET", "/crm/v4/objects/deals/501/associations/notes", R(200, "deal_notes_assoc_empty.json"))
         .route("POST", "/crm/v3/objects/notes", R(201, "note_on_deal_created.json")))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.note.create", {"deal_id": "501", "body": "ReDevOps reconciliation", "idempotency_key": "KEY-N"}, ENV)
    assert r.ok and r.provider_object_id == "notes/6001"
    sent = json.loads(t.sent("POST", "/crm/v3/objects/notes")[0]["body"])
    assert sent["associations"][0]["types"][0]["associationTypeId"] == 214 and "[rdo:KEY-N]" in sent["properties"]["hs_note_body"]
    assert not a.execute("crm.note.create", {"body": "x", "idempotency_key": "k"}, ENV).ok       # key without a deal


# ── writes: draft invoice ──────────────────────────────────────────────────────────
def test_invoice_draft_is_a_draft_associated_to_the_deal_and_never_opened(resolver):
    t = (Seq().route("GET", "/crm/v4/objects/deals/502/associations/invoices", R(200, "deal_invoices_assoc_empty.json"))
         .route("POST", "/crm/v3/objects/invoices", R(201, "invoice_draft_created.json")))
    a, _ = adapter(t, resolver)
    r = a.execute("commerce.invoice.draft.create", {"deal_id": "502", "currency": "usd", "contact_id": "801"}, ENV)
    assert r.ok and r.provider_object_id == "invoices/7002"
    body = json.loads(t.sent("POST", "/crm/v3/objects/invoices")[0]["body"])
    assert body["properties"] == {"hs_currency": "USD"}                       # no status set: HubSpot creates it as draft
    assert [x["types"][0]["associationTypeId"] for x in body["associations"]] == [175, 177]


def test_invoice_draft_is_not_created_for_a_deal_that_already_has_a_live_invoice(resolver):
    t = (Seq().route("GET", "/crm/v4/objects/deals/501/associations/invoices", R(200, "deal_invoices_assoc.json"))
         .route("POST", "/crm/v3/objects/invoices/batch/read", R(200, "invoices_batch.json"))
         .route("POST", "/crm/v3/objects/invoices", R(201, "invoice_draft_created.json")))
    a, _ = adapter(t, resolver)
    r = a.execute("commerce.invoice.draft.create", {"deal_id": "501", "currency": "USD"}, ENV)
    assert r.ok and r.provider_object_id == "invoices/7001" and r.data["deduplicated"] is True
    assert not [c for c in t.calls if c["url"].endswith("/crm/v3/objects/invoices")]


def test_invoice_draft_validates_currency(resolver):
    a, _ = adapter(Seq(), resolver)
    assert not a.execute("commerce.invoice.draft.create", {"deal_id": "502", "currency": "dollars"}, ENV).ok


# ── rate limits and errors ─────────────────────────────────────────────────────────
def test_ten_secondly_429_is_retried_with_backoff_then_succeeds(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", [R(429, "error_rate_limited_ten_secondly.json"), R(429, "error_rate_limited_ten_secondly.json"),
                                                         R(200, "deal_501_read.json")])
    t.route("POST", "/line_items/batch/read", R(200, "line_items_batch.json"))
    a, clock = adapter(t, resolver)
    assert a.execute("crm.deal.read", {"deal_id": "501"}, None).ok
    assert clock.slept == [1.0, 2.0]


def test_retry_after_header_is_honoured_and_capped(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", [R(429, "error_rate_limited_ten_secondly.json", headers={"retry-after": "3"}),
                                                         R(429, "error_rate_limited_ten_secondly.json", headers={"retry-after": "9999"}),
                                                         R(200, "deal_501_read.json")])
    t.route("POST", "/line_items/batch/read", R(200, "line_items_batch.json"))
    a, clock = adapter(t, resolver, max_backoff_s=10)
    a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert clock.slept == [3.0, 10.0]


def test_daily_limit_is_not_retried(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(429, "error_rate_limited_daily.json"))
    a, clock = adapter(t, resolver)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert not r.ok and not r.retryable and "DAILY" in r.error and not clock.slept and len(t.calls) == 1


def test_retries_are_bounded(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(429, "error_rate_limited_ten_secondly.json"))
    a, clock = adapter(t, resolver, max_retries=2)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert not r.ok and r.retryable and len(t.calls) == 3


def test_a_5xx_on_a_write_is_not_replayed_but_a_429_is(resolver):
    t = Seq().route("PATCH", "/crm/v3/objects/deals/501", R(502, body={"status": "error", "message": "bad gateway"}))
    a, clock = adapter(t, resolver)
    r = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV)
    assert not r.ok and r.retryable and len(t.calls) == 1               # unknown whether it was applied: the caller reads it back
    t2 = Seq().route("PATCH", "/crm/v3/objects/deals/501", [R(429, "error_rate_limited_ten_secondly.json"), R(200, "deal_501_patched.json")])
    a2, _ = adapter(t2, resolver)
    assert a2.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV).ok and len(t2.calls) == 2


def test_a_transport_with_no_response_is_a_retryable_failure_for_reads(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", Response(599, text="transport failure"))
    a, _ = adapter(t, resolver, max_retries=1)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert not r.ok and r.retryable and len(t.calls) == 2


def test_rate_limit_headers_are_recorded(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_read.json", headers={"x-hubspot-ratelimit-remaining": "42", "x-hubspot-ratelimit-max": "190"}))
    t.route("POST", "/line_items/batch/read", R(200, "line_items_batch.json"))
    a, _ = adapter(t, resolver)
    a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert a.last_rate_limit["x-hubspot-ratelimit-remaining"] == "42" and a.last_rate_limit["x-hubspot-ratelimit-max"] == "190"


def test_missing_scopes_are_named_and_not_retried(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(403, "error_missing_scopes.json"))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert not r.ok and not r.retryable and "crm.objects.deals.read" in r.error and r.data["missing_scopes"] == ["crm.objects.deals.read"]


def test_an_expired_token_is_a_clear_non_retryable_error(resolver):
    t = Seq().route("GET", "/crm/v3/objects/deals/501", R(401, "error_unauthorized.json"))
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    assert not r.ok and not r.retryable and "expired or revoked" in r.error
    assert not a.connect({}, "hubspot:token").connected


# ── no credential leak ─────────────────────────────────────────────────────────────
def test_the_token_is_sent_but_never_returned_or_logged(resolver):
    echo = {"status": "error", "message": f"bad request near {TOKEN}", "category": "VALIDATION_ERROR"}
    t = (Seq().route("PATCH", "/crm/v3/objects/deals/501", Response(400, json=echo))
         .route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_read.json")).route("POST", "/line_items/batch/read", R(200, "line_items_batch.json")))
    a, _ = adapter(t, resolver)
    bad = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV)
    good = a.execute("crm.deal.read", {"deal_id": "501"}, None)
    for res in (bad, good):
        assert TOKEN not in json.dumps({"e": res.error, "d": dict(res.data), "id": res.provider_object_id})
    assert t.calls[0]["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in repr(a) and TOKEN not in str(a.last_rate_limit)
    obs = a.observe("deals/501")
    assert TOKEN not in json.dumps(dict(obs.data))
    # the token is in no URL and no request body
    assert all(TOKEN not in c["url"] and TOKEN not in (c["body"] or "") for c in t.calls)


def test_conformance_for_the_deal_update_write(resolver):
    t = (Seq().route("PATCH", "/crm/v3/objects/deals/501", R(200, "deal_501_patched.json"))
         .route("GET", "/crm/v3/objects/deals/501", R(200, "deal_501_read_after_update.json")))
    a, _ = adapter(t, resolver)
    probe = ConformanceProbe(write_capability="crm.deal.update", write_request={"deal_id": "501", "properties": {"redevops_payment_status": "paid"}},
                             observe_ref="deals/501")
    report = run_conformance(a, probe=probe, resolver=resolver)
    assert report.passed, [c.name for c in report.failures()]


# ── fixtures are synthetic and say so ──────────────────────────────────────────────
def test_fixture_manifest_declares_every_file_synthetic():
    m = json.loads((FIX / "manifest.json").read_text())
    assert m["synthetic"] is True and "FIXTURE-VERIFIED only" in m["statement"]
    on_disk = sorted(p.name for p in FIX.glob("*.json") if p.name != "manifest.json")
    assert m["files"] == on_disk


def test_fixtures_hold_no_credentials_and_only_example_addresses():
    for p in FIX.glob("*.json"):
        text = p.read_text()
        assert not re.search(r"pat-[a-z0-9]+-[0-9a-f-]{8,}|xox[bp]-|sk_(live|test)_|Bearer [A-Za-z0-9._-]{12,}", text), p.name
        for email in re.findall(r"[\w.+-]+@([\w.-]+)", text):
            assert email.split(".")[-1] in {"example", "com"} and (email.endswith(".example") or email == "b.com"), (p.name, email)


# ── OAuth: minimum scopes, optional scopes, the grant HubSpot returns ──────────────
def test_oauth_config_is_minimum_scope_and_separates_write_back():
    read = hubspot_oauth_config(client_id="cid", client_secret_ref="hubspot:client", redirect_uri="http://localhost:8765/callback")
    assert read.scopes == SCOPES_READ and "write" not in " ".join(read.scopes)
    assert "crm.objects.deals.write" not in read.extra_authorize_params["optional_scope"]
    wb = hubspot_oauth_config(client_id="cid", client_secret_ref="hubspot:client", redirect_uri="http://localhost:8765/callback", write_back=True)
    assert set(SCOPES_WRITEBACK) <= set(wb.scopes)
    assert read.authorize_url == "https://app.hubspot.com/oauth/authorize"


def test_oauth_exchange_reads_hubspots_scopes_list_and_hub_id():
    r = InMemorySecretResolver()
    r.put("hubspot:client", {"client_secret": "synthetic-client-secret"})
    token = Response(200, json={"access_token": "synthetic-access", "refresh_token": "synthetic-refresh", "token_type": "bearer", "expires_in": 1800,
                                "hub_id": 12345, "scopes": ["crm.objects.deals.read", "crm.objects.contacts.read"]})
    t = FakeTransport().route("POST", "/oauth/v3/token", token)
    flow = OAuthFlow(config=hubspot_oauth_config(client_id="cid", client_secret_ref="hubspot:client", redirect_uri="http://localhost:8765/callback"),
                     resolver=r, transport=t)
    url = flow.authorize_url(state="s1")
    assert "optional_scope=" in url and "scope=crm.objects.deals.read" in url
    g = flow.exchange_code("the-code", now=1_000.0)
    assert g.account_ref == "12345" and g.scopes == ("crm.objects.deals.read", "crm.objects.contacts.read") and g.expires_at == 2_800.0


def test_urllib_transport_responses_carry_lowercased_headers():
    from redevops_connectors.transport import _lower_headers
    assert _lower_headers({"X-HubSpot-RateLimit-Max": "190"}) == {"x-hubspot-ratelimit-max": "190"}
    assert _lower_headers(None) == {}


def test_setup_guide_and_connect_descriptor_ask_for_the_read_scopes_only():
    from redevops_connectors import connect_descriptor, setup_guide
    g = setup_guide("hubspot")
    assert tuple(g.required_scopes) == SCOPES_READ
    assert not any(s.endswith(".write") for s in g.required_scopes)
    assert tuple(connect_descriptor("hubspot").scopes) == SCOPES_READ
    assert g.safe_write_capability == ""         # no write is offered as a "safe test" on a customer's CRM


# ═══ second live pass (2026-12-12, developer test account): pagination, the 10,000 cap, uncertain writes, recovery lookups ═══════════════
def _page(n_from, n, *, total, after=None):
    body = {"total": total, "results": [{"id": str(i), "properties": {"dealname": f"d{i}"}} for i in range(n_from, n_from + n)]}
    if after:
        body["paging"] = {"next": {"after": str(after)}}
    return Response(200, json=body)


def test_deal_search_pages_past_one_hundred_results_and_follows_the_cursor(resolver):
    t = Seq().route("POST", "/crm/v3/objects/deals/search", [_page(1, 100, total=108, after=100), _page(101, 8, total=108)])
    a, clock = adapter(t, resolver)
    r = a.execute("crm.deal.search", {}, None)
    assert r.ok and len(r.data["deals"]) == 108 and r.data["pages"] == 2 and r.data["truncated"] is False
    bodies = [json.loads(c["body"]) for c in t.sent("POST", "/deals/search")]
    assert bodies[0]["limit"] == 100 and "after" not in bodies[0] and bodies[1]["after"] == "100"
    assert clock.slept and clock.slept[0] >= 0.2                       # the 5-per-second pacing between pages


def test_the_ten_thousand_result_cap_is_reported_not_silently_dropped(resolver):
    pages = [_page(i * 200 + 1, 200, total=25_000, after=(i + 1) * 200) for i in range(60)]
    t = Seq().route("POST", "/crm/v3/objects/deals/search", pages)
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.search", {"limit": 200, "max_pages": 100}, None)
    assert r.ok and len(r.data["deals"]) == 10_000 and r.data["pages"] == 50 and r.data["truncated"] is True
    assert len(t.sent("POST", "/deals/search")) == 50                  # it stopped at the cap: no 51st request, which HubSpot would reject


def test_a_result_set_larger_than_what_was_returned_is_truncated_even_without_a_next_cursor(resolver):
    t = Seq().route("POST", "/crm/v3/objects/deals/search", _page(1, 100, total=10_001))          # the last page carries no cursor, but total says more
    a, _ = adapter(t, resolver)
    r = a.execute("crm.deal.search", {}, None)
    assert r.ok and r.data["truncated"] is True and r.data["total"] == 10_001
    full = adapter(Seq().route("POST", "/crm/v3/objects/deals/search", _page(1, 100, total=100)), resolver)[0].execute("crm.deal.search", {}, None)
    assert full.data["truncated"] is False


def test_the_limit_is_capped_at_the_documented_page_size(resolver):
    t = Seq().route("POST", "/crm/v3/objects/deals/search", _page(1, 1, total=1))
    a, _ = adapter(t, resolver)
    assert a.execute("crm.deal.search", {"limit": 5000}, None).ok and json.loads(t.sent("POST", "/deals/search")[0]["body"])["limit"] == 200


def test_a_write_that_got_no_usable_answer_is_flagged_uncertain_and_a_refusal_is_not(resolver):
    for status, body, unknown in ((502, {"message": "bad gateway"}, True), (500, {"message": "x"}, True), (400, {"message": "bad"}, False),
                                  (403, {"message": "no"}, False), (404, {"message": "gone"}, False)):
        t = Seq().route("PATCH", "/crm/v3/objects/deals/501", Response(status, json=body))
        a, _ = adapter(t, resolver)
        r = a.execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV)
        assert not r.ok and bool(r.data.get("outcome_unknown")) is unknown, status
    lost = Seq().route("PATCH", "/crm/v3/objects/deals/501", Response(599, text="transport failure"))
    r = adapter(lost, resolver)[0].execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV)
    assert not r.ok and r.data.get("outcome_unknown") is True and len(lost.calls) == 1             # never replayed by the adapter
    # a 429 that exhausted its retries was NOT processed: a definite failure, not an uncertain one
    limited = Seq().route("PATCH", "/crm/v3/objects/deals/501", R(429, "error_rate_limited_ten_secondly.json"))
    r2 = adapter(limited, resolver, max_retries=1)[0].execute("crm.deal.update", {"deal_id": "501", "properties": {"redevops_x": "1"}}, ENV)
    assert not r2.ok and not r2.data.get("outcome_unknown") and r2.retryable
    # a failed READ is never flagged (nothing was written)
    rd = adapter(Seq().route("GET", "/crm/v3/objects/deals/501", Response(500, json={"message": "x"})), resolver, max_retries=0)[0]
    assert not rd.execute("crm.deal.read", {"deal_id": "501"}, None).data.get("outcome_unknown")


def test_daily_limit_on_a_write_is_a_definite_failure_with_the_policy_named(resolver):
    t = Seq().route("POST", "/crm/v3/objects/notes", R(429, "error_rate_limited_daily.json"))
    a, clock = adapter(t, resolver)
    r = a.execute("crm.note.create", {"body": "x", "contact_id": "1"}, ENV)
    assert not r.ok and "DAILY" in r.error and len(t.calls) == 1 and not clock.slept and not r.data.get("outcome_unknown")


# ── locate: the read-only recovery lookup ─────────────────────────────────────────
def test_locate_finds_a_task_by_its_marker_and_says_when_it_is_absent(resolver):
    key = "rdo-abc123"
    marked = {"results": [{"id": "9001", "properties": {"hs_task_body": f"text\n\n[rdo:{key}]"}}]}
    t = (Seq().route("GET", "/crm/v4/objects/deals/501/associations/tasks", Response(200, json={"results": [{"toObjectId": 9001}]}))
         .route("POST", "/crm/v3/objects/tasks/batch/read", Response(200, json=marked))
         .route("GET", "/crm/v3/objects/tasks/9001", Response(200, json={"id": "9001", "properties": {"hs_task_body": f"[rdo:{key}]"}})))
    a, _ = adapter(t, resolver)
    hit = a.locate("crm.task.create", {"deal_id": "501", "idempotency_key": key})
    assert hit.found and hit.resource_ref == "tasks/9001" and hit.data["authoritative"] is True
    miss = a.locate("crm.task.create", {"deal_id": "501", "idempotency_key": "rdo-other"})
    assert not miss.found and miss.data["authoritative"] is True
    assert not [c for c in t.calls if c["method"] in ("POST",) and "batch/read" not in c["url"]]    # a lookup never writes


def test_locate_is_not_authoritative_when_the_walk_cannot_be_read(resolver):
    t = Seq().route("GET", "/crm/v4/objects/deals/501/associations/tasks", Response(500, json={"message": "down"}))
    a, _ = adapter(t, resolver, max_retries=1)
    o = a.locate("crm.task.create", {"deal_id": "501", "idempotency_key": "rdo-x"})
    assert not o.found and o.data["authoritative"] is False and o.data["error"]
    assert a.locate("crm.task.create", {"deal_id": "501"}).data["authoritative"] is False         # no key: cannot look
    assert a.locate("crm.deal.update", {"deal_id": "501"}).data["authoritative"] is False         # no marker to look for: the caller compares the deal


def test_locate_finds_a_live_invoice_on_the_deal_but_not_a_voided_one(resolver):
    def routes(status):
        return (Seq().route("GET", "/crm/v4/objects/deals/501/associations/invoices", Response(200, json={"results": [{"toObjectId": 7001}]}))
                .route("POST", "/crm/v3/objects/invoices/batch/read", Response(200, json={"results": [{"id": "7001", "properties": {"hs_invoice_status": status}}]}))
                .route("GET", "/crm/v3/objects/invoices/7001", Response(200, json={"id": "7001", "properties": {"hs_invoice_status": status}})))
    assert adapter(routes("draft"), resolver)[0].locate("commerce.invoice.draft.create", {"deal_id": "501"}).resource_ref == "invoices/7001"
    gone = adapter(routes("voided"), resolver)[0].locate("commerce.invoice.draft.create", {"deal_id": "501"})
    assert not gone.found and gone.data["authoritative"] is True


# ── real invoice shapes (recorded 2026-12-12 on the developer test account; synthetic data, ids and addresses replaced) ──────────────────
REAL_INVOICE_OPEN = {"id": "7101", "properties": {
    "hs_amount_billed": "4200.00", "hs_amount_paid": "0.00", "hs_balance_due": "4200.00", "hs_currency": "USD", "hs_discounts_total": "0.00",
    "hs_due_date": "2026-12-28T00:00:00Z", "hs_invoice_billable": "true", "hs_invoice_date": "2026-11-20T00:00:00Z",
    "hs_invoice_latest_contact_email": "rdo-demo-a@example.com", "hs_invoice_payment_collection_method": "none", "hs_invoice_status": "open",
    "hs_number": "INV-1001", "hs_purchase_order_number": "RDO-SEED-INV-A", "hs_subtotal": "4200.00", "hs_taxes_total": "0.00"}}
REAL_INVOICE_DRAFT_LAGGING = {"id": "7102", "properties": {                 # a fresh draft: hs_amount_billed is not filled in yet (seen for several seconds)
    "hs_balance_due": "0.00", "hs_currency": "USD", "hs_due_date": "2027-01-05T00:00:00Z", "hs_invoice_date": "2026-11-25T00:00:00Z",
    "hs_invoice_status": "draft", "hs_number": "INV-DRAFT", "hs_subtotal": "0.00"}}


def test_invoice_read_returns_the_real_shapes_unchanged_and_the_default_properties_ask_for_what_matters(resolver):
    from redevops_connectors.providers.hubspot import INVOICE_PROPERTIES
    for needed in ("hs_amount_billed", "hs_balance_due", "hs_amount_paid", "hs_invoice_status_details", "hs_due_date", "hs_invoice_status", "hs_currency", "hs_number"):
        assert needed in INVOICE_PROPERTIES
    t = (Seq().route("POST", "/crm/v3/objects/invoices/batch/read", Response(200, json={"results": [REAL_INVOICE_OPEN, REAL_INVOICE_DRAFT_LAGGING]}))
         .route("POST", "/crm/v4/associations/invoices/commerce_payments/batch/read", Response(200, json={"results": []})))
    a, _ = adapter(t, resolver)
    r = a.execute("commerce.invoice.read", {"invoice_ids": ["7101", "7102"]}, None)
    assert r.ok and [i["id"] for i in r.data["invoices"]] == ["7101", "7102"] and r.data["payments"] == []
    assert r.data["invoices"][0]["properties"]["hs_balance_due"] == "4200.00" and "hs_amount_billed" not in r.data["invoices"][1]["properties"]
    body = json.loads(t.sent("POST", "/invoices/batch/read")[0]["body"])
    assert "hs_amount_paid" in body["properties"] and "hs_invoice_status_details" in body["properties"]
