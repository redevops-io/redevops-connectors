"""Stripe adapter against fixtures — connect, charge lookup, refund execute (+ an
already-refunded card/validation error), observe, the two invariants, and conformance.
No live account, no real key. Stripe requests are form-encoded; responses are JSON."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redevops_connectors import FakeTransport, InMemorySecretResolver, Response, UnsupportedCapability
from redevops_connectors.conformance import ConformanceProbe, run_conformance
from redevops_connectors.providers.stripe import StripeAdapter
from _stripe_fake import FakeStripe

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "stripe"
API_KEY = "sk_test_stripe_secret"


def _load(name):
    return json.loads((FIX / name).read_text())


@pytest.fixture
def resolver():
    r = InMemorySecretResolver()
    r.put("stripe:key", {"api_key": API_KEY})
    return r


@pytest.fixture
def transport():
    t = FakeTransport()
    t.route("GET", "/v1/balance", Response(200, json=_load("balance.json")))
    t.route("GET", "/v1/charges/ch_TEST123", Response(200, json=_load("charge.json")))
    t.route("GET", "/v1/refunds?", Response(200, json={"object": "list", "data": [], "has_more": False}))  # the pre-send lookup
    t.route("POST", "/v1/refunds", Response(200, json=_load("refund_created.json")))
    t.route("GET", "/v1/refunds/re_TEST456", Response(200, json=_load("refund_get.json")))
    return t


def _adapter(transport, resolver):
    # the refund path needs a pin store; the in-memory one is the explicit TEST-ONLY opt-out
    return StripeAdapter(transport=transport, resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)


def test_connect_verifies_the_key_via_balance(transport, resolver):
    s = _adapter(transport, resolver).connect({}, "stripe:key")
    assert s.connected and s.detail == "testmode"


def test_health_ok(transport, resolver):
    assert _adapter(transport, resolver).health().healthy


def test_charge_find_returns_the_charge(transport, resolver):
    r = _adapter(transport, resolver).execute("billing.charge.find", {"charge": "ch_TEST123"})
    assert r.ok and r.provider_object_id == "ch_TEST123"
    assert r.data["amount"] == 1099 and r.data["refunded"] is False


# ── billing.refund.execute ───────────────────────────────────────────────────────────────────────────────────────────
# E2b HARDENING (rAIls Retail Policy & Claims). The tests below used to PIN the dangerous defaults: a request with no amount
# (Stripe then refunds the WHOLE charge), no idempotency key, and a timeout answered with retryable=True. Those requests are
# now refused or reported as UNKNOWN, so each test states the intent and sends an explicit amount, currency and key. The
# full rule set, the fake Stripe and the mutation-style tests live in tests/test_stripe_refund_hardening.py.
from redevops_connectors.providers.stripe_refund_core import refund_idempotency_key
KEY = refund_idempotency_key("mission-1", "action-1")           # derived from the mission and the action, not chosen by a caller
REFUND = {"charge": "ch_TEST123", "amount": 1099, "currency": "usd", "mission_id": "mission-1", "action_id": "action-1"}


def _refund(adapter, **over):
    return adapter.execute("billing.refund.execute", {**REFUND, **over}, envelope=object())


@pytest.fixture
def stripe():
    """A stateful fake Stripe (tests/_stripe_fake.py): it echoes the metadata a refund was created with, enforces the remaining
    balance and idempotency keys, and refunds the WHOLE charge when an amount is missing, like the real API."""
    return FakeStripe()


def test_refund_execute_returns_the_refund_id(stripe, resolver):
    r = _refund(_adapter(stripe, resolver))
    assert r.ok and r.provider_object_id.startswith("re_")
    assert r.data["status"] == "succeeded" and r.data["charge"] == "ch_TEST123"
    assert r.data["outcome"] == "applied" and r.retryable is False


def test_refund_is_form_encoded_not_json(stripe, resolver):
    _refund(_adapter(stripe, resolver))
    sent = stripe.posts()
    assert len(sent) == 1
    assert sent[0]["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert sent[0]["headers"]["Idempotency-Key"] == KEY            # was optional: now always sent
    assert sent[0]["form"]["charge"] == "ch_TEST123" and sent[0]["form"]["amount"] == "1099"   # the amount is ALWAYS explicit now
    assert sent[0]["form"]["metadata[agentic_idempotency_key]"] == KEY
    assert not sent[0]["body"].startswith("{")


def test_refund_by_payment_intent(stripe, resolver):
    r = _adapter(stripe, resolver).execute(
        "billing.refund.execute", {"payment_intent": "pi_TEST789", "amount": 1099, "currency": "usd", "mission_id": "mission-1", "action_id": "action-1"},
        envelope=object())
    assert r.ok
    # the payment intent is resolved to its charge, and the refund is sent against THAT charge (never as payment_intent=)
    assert stripe.posts()[0]["form"]["charge"] == "ch_TEST123" and "payment_intent" not in stripe.posts()[0]["form"]


def test_already_refunded_is_a_named_non_retryable_failure(stripe, resolver):
    # Stripe says "already refunded" although the charge read looked refundable (a race): a definite rejection.
    stripe.script.append(("status_before", 400, _load("refund_already_refunded.json")))
    r = _refund(_adapter(stripe, resolver))
    assert not r.ok and not r.retryable and r.data["outcome"] == "not_applied"
    assert "already been refunded" in r.error


def test_rate_limit_is_unknown_and_never_retryable(stripe, resolver):
    # WAS: test_rate_limit_is_retryable. A 429 is not proof that the request did not reach Stripe: UNKNOWN, never retryable.
    stripe.script.append(("status_before", 429, {"error": {"type": "api_error", "message": "slow down"}}))
    r = _refund(_adapter(stripe, resolver))
    assert not r.ok and r.retryable is False and r.data["outcome"] == "unknown"


def test_timeout_is_unknown_and_never_retryable(stripe, resolver):
    # WAS: test_timeout_is_retryable, which pinned retryable=True. A timeout may have applied the refund: UNKNOWN, retryable=False,
    # and the same key is not sent again until a probe has been consulted (see test_stripe_refund_hardening.py).
    stripe.script.append(("timeout_after",))
    a = _adapter(stripe, resolver)
    r = _refund(a)
    assert not r.ok and r.retryable is False and r.data["outcome"] == "unknown" and "timeout" in r.error
    again = _refund(a)
    assert again.data["outcome"] == "unknown" and again.data["reason"] == "probe_required"
    assert len(stripe.posts()) == 1


def test_observe_roundtrips_a_refund(transport, resolver):
    assert _adapter(transport, resolver).observe("re_TEST456").found


def test_write_refuses_without_envelope(stripe, resolver):
    r = _adapter(stripe, resolver).execute("billing.refund.execute", dict(REFUND), envelope=None)
    assert not r.ok and "envelope" in r.error.lower()
    assert not stripe.calls


def test_secret_key_is_sent_but_never_in_the_result(stripe, resolver):
    a = _adapter(stripe, resolver)
    r = _refund(a)
    sent = [c for c in stripe.calls if "/v1/refunds" in c["url"] and c["method"] == "POST"]
    assert sent and API_KEY in sent[0]["headers"]["Authorization"]  # key on the wire
    assert API_KEY not in f"{r.provider_object_id}{r.error}{dict(r.data)}"  # never in the result


def test_unadvertised_capability_raises(transport, resolver):
    with pytest.raises(UnsupportedCapability):
        _adapter(transport, resolver).execute("billing.payout.execute", {}, envelope=object())


def test_stripe_passes_conformance(stripe, resolver):
    probe = ConformanceProbe(write_capability="billing.refund.execute",
                             write_request=dict(REFUND), observe_ref="re_FAKE0001")
    report = run_conformance(_adapter(stripe, resolver), probe=probe, resolver=resolver)
    assert report.passed, [c.name for c in report.failures()]
