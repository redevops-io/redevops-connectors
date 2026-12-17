"""Fail-closed Stripe refunds (E2b): every rule has a named test that fails when its guard is removed.

All offline: a stateful fake Stripe (tests/_stripe_fake.py), a fake key, no network. The fake models the behaviours that make
refunds dangerous (a missing amount refunds the whole charge, a lost answer may mean the refund was applied, an idempotency key
is forgotten after 24 hours), so a broken adapter cannot pass by luck.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import urllib.parse
from pathlib import Path

import pytest
from _stripe_fake import FakeStripe, charge

from redevops_connectors import InMemorySecretResolver, Response, UnsupportedCapability
from redevops_connectors.providers import stripe as stripe_module
from redevops_connectors.providers.stripe import InMemoryPinStore, SqlitePinStore, StripeAdapter
from redevops_connectors.providers.stripe_refund_core import refund_idempotency_key, request_signature
from redevops_connectors.transport import TransportTimeout

from redevops_connectors.providers import stripe_refund_pins as _pins_module

_register_durable = getattr(_pins_module, "_register_durable_store_type", lambda cls: cls)


class DurableMem(InMemoryPinStore):
    """A TEST DOUBLE that declares itself durable, so a test can share one store between 'processes' and inject faults into it.
    The adapter accepts only an instance of EXACTLY a registered persistent class (SqlitePinStore): this double, and every test
    subclass of it, is registered here, by the private registration helper, for the tests that need one. Production code registers only
    SqlitePinStore (a test below checks that an unregistered double or subclass is refused)."""
    durable = True

    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        _register_durable(cls)


_register_durable(DurableMem)


API_KEY = "sk_test_NOT_A_REAL_KEY_hardening"
KEY = refund_idempotency_key("mission-1", "action-1")          # the key is DERIVED from the mission and the action
BASE = {"charge": "ch_TEST123", "amount": 400, "currency": "usd", "mission_id": "mission-1", "action_id": "action-1"}


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def resolver():
    r = InMemorySecretResolver()
    r.put("stripe:key", {"api_key": API_KEY})
    return r


@pytest.fixture
def fake():
    return FakeStripe()


@pytest.fixture
def clock():
    return Clock()


def make(fake, resolver, clock=None, pins=None):
    """An adapter. ``pins`` shares one pin store between adapters (what a durable store does across a restart); by default each
    adapter gets its own in-memory store through the explicit test-only opt-out."""
    kw = {"pin_store": pins} if pins is not None else {"ephemeral_pins_for_tests": True}
    return StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", **kw, **({"clock": clock} if clock else {}))


def ex(a, **over):
    req = {**BASE, **over}
    req = {k: v for k, v in req.items() if v is not _DROP}
    return a.execute("billing.refund.execute", req, envelope=object())


def probe(a, **over):
    req = {**BASE, **over}
    req = {k: v for k, v in req.items() if v is not _DROP}
    return a.execute("billing.refund.probe", req)


_DROP = object()          # a request field that is left out


def a_key_only_probe(a, key):
    return a.execute("billing.refund.probe", {"idempotency_key": key, "charge": "ch_TEST123"})


def outcome(r):
    return r.data["outcome"]


def refund_count(fake):
    return len(fake.refunds)


# ═════════════════════════ 1. explicit amount or explicit full-refund intent ═════════════════════════════════════════
def test_missing_amount_and_no_full_refund_intent_is_refused_without_any_call(fake, resolver):
    # THE hazard: Stripe treats a missing amount as "refund the whole charge".
    r = ex(make(fake, resolver), amount=_DROP)
    assert not r.ok and outcome(r) == "not_applied" and r.data["reason"] == "amount_required" and fake.calls == []


def test_old_style_request_with_only_a_charge_is_refused(fake, resolver):
    # what a consumer pinned to v0.1.2 sends: {"charge": "ch_..."}
    r = make(fake, resolver).execute("billing.refund.execute", {"charge": "ch_TEST123"}, envelope=object())
    assert not r.ok and fake.calls == [] and refund_count(fake) == 0


def test_both_amount_and_full_refund_is_refused(fake, resolver):
    r = ex(make(fake, resolver), full_refund=True)
    assert r.data["reason"] == "amount_and_full_refund" and fake.calls == []


@pytest.mark.parametrize("bad", [0, -5, 12.5, 400.0, "400", True, False, [400], {"a": 1}, float("nan")])
def test_amount_must_be_a_positive_integer_in_minor_units(fake, resolver, bad):
    r = ex(make(fake, resolver), amount=bad)
    assert not r.ok and r.data["outcome"] == "not_applied" and fake.calls == []


@pytest.mark.parametrize("bad", ["yes", 1, 0, "true", [True]])
def test_full_refund_must_be_a_real_boolean(fake, resolver, bad):
    r = ex(make(fake, resolver), amount=_DROP, full_refund=bad)
    assert r.data["reason"] == "invalid_full_refund" and fake.calls == []


@pytest.mark.parametrize("bad", [_DROP, "", None, "us", "usdd", "$$$", "840", "usd\n", " usd", 5])
def test_currency_is_required_and_must_look_like_a_currency(fake, resolver, bad):
    r = ex(make(fake, resolver), currency=bad)
    assert r.data["reason"] == "currency_required" and fake.calls == []


def test_full_refund_is_sent_as_an_explicit_amount_never_omitted(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, amount=_DROP, full_refund=True).ok
    sent = fake.posts()[0]["form"]
    assert sent["amount"] == "1099"                                     # the remaining balance, explicit
    assert fake.charges["ch_TEST123"]["amount_refunded"] == 1099


def test_full_refund_after_a_partial_one_sends_only_what_remains(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, action_id="k-partial").ok
    assert ex(a, amount=_DROP, full_refund=True, action_id="k-full").ok
    assert [p["form"]["amount"] for p in fake.posts()] == ["400", "699"]


# ═════════════════════════ 2. mandatory, stable idempotency key ═════════════════════════════════════════════════════
@pytest.mark.parametrize("bad", ["", "   ", None, 0, 12, "k\n", "k\r\nX-Evil: 1", "a b", "é", "x" * 256, "\t", "fresh-key-on-retry", KEY + "\n", KEY + "0"])
def test_a_blank_or_invented_idempotency_key_is_refused_without_any_call(fake, resolver, bad):
    # a caller does not choose the key: only the one derived from mission and action is accepted
    r = ex(make(fake, resolver), idempotency_key=bad)
    assert not r.ok and r.data["reason"] == "idempotency_key_not_derived" and outcome(r) == "not_applied" and fake.calls == []


@pytest.mark.parametrize("drop", ["mission_id", "action_id"])
def test_without_a_mission_and_action_there_is_no_key_and_no_refund(fake, resolver, drop):
    r = ex(make(fake, resolver), **{drop: _DROP})
    assert r.data["reason"] == f"{drop}_required" and fake.calls == []
    r = ex(make(fake, resolver), **{drop: _DROP}, idempotency_key=KEY)           # a key alone cannot be checked against anything
    assert not r.ok and fake.calls == []


@pytest.mark.parametrize("bad", ["", "a b", "x\n", "x" * 201, None, 5])
def test_mission_and_action_ids_are_matched_in_full(fake, resolver, bad):
    assert not ex(make(fake, resolver), mission_id=bad).ok and not ex(make(fake, resolver), action_id=bad).ok and fake.calls == []


def test_the_key_is_derived_when_omitted_and_a_matching_supplied_key_is_accepted(fake, resolver):
    a = make(fake, resolver)
    assert ex(a).ok and fake.posts()[0]["headers"]["Idempotency-Key"] == KEY
    assert ex(a, idempotency_key=KEY).data["replayed"] is True                  # the same key, supplied, is fine


def test_a_fresh_key_on_retry_is_impossible_so_one_action_cannot_refund_twice(fake, resolver):
    # was: attempt applied but the answer was lost; a retry under a NEW key produced a second refund
    fake.script.append(("timeout_after",))
    a = make(fake, resolver)
    assert outcome(ex(a)) == "unknown"
    again = ex(a, idempotency_key="a-brand-new-key")
    assert again.data["reason"] == "idempotency_key_not_derived" and len(fake.posts()) == 1 and refund_count(fake) == 1
    other_amount = ex(a, amount=401)                                               # same action, other amount: same key, other request
    assert other_amount.data["reason"] == "request_changed" and len(fake.posts()) == 1


def test_every_refund_is_sent_with_the_key_in_the_header_and_in_the_metadata(fake, resolver):
    ex(make(fake, resolver))
    p = fake.posts()[0]
    assert p["headers"]["Idempotency-Key"] == KEY
    assert p["form"]["metadata[agentic_idempotency_key]"] == KEY and "metadata[agentic_request_sig]" in p["form"]
    assert p["path"] == "/v1/refunds" and set(p["form"]) <= {"charge", "amount", "reason", "metadata[agentic_idempotency_key]",
                                                              "metadata[agentic_request_sig]", "metadata[agentic_action_id]"}


def test_the_key_is_derived_deterministically_from_mission_and_action():
    k = refund_idempotency_key("mission-1", "action-1")
    assert k == refund_idempotency_key("mission-1", "action-1")
    assert k != refund_idempotency_key("mission-1", "action-2") and k != refund_idempotency_key("mission-2", "action-1")
    assert k.startswith("refund-") and len(k) == 47
    # the same formula as the enterprise adapter, so a key derived in either repo is the same key
    assert refund_idempotency_key("m", "a") == "refund-5db0040dce527dd27c5198c163b43b2f79b2aac0"   # a pinned vector
    for blank in ("", "  ", None):
        with pytest.raises(ValueError):
            refund_idempotency_key(blank, "a")
        with pytest.raises(ValueError):
            refund_idempotency_key("m", blank)
    assert refund_idempotency_key("a,b", "c") != refund_idempotency_key("a", "b,c")      # no separator collision


def test_the_same_request_with_the_same_key_never_creates_a_second_refund(fake, resolver):
    a = make(fake, resolver)
    first, again = ex(a), ex(a)
    assert first.ok and again.ok and again.provider_object_id == first.provider_object_id and again.data["replayed"] is True
    assert refund_count(fake) == 1 and len(fake.posts()) == 1           # the second call found the refund and sent nothing


def test_the_same_key_for_a_different_request_is_refused(fake, resolver):
    a = make(fake, resolver)
    assert ex(a).ok
    r = ex(a, amount=500)
    assert not r.ok and r.data["reason"] == "idempotency_key_reuse" and refund_count(fake) == 1 and len(fake.posts()) == 1


# ═════════════════════════ 3. the charge is read first: guards ═══════════════════════════════════════════════════════
def test_currency_mismatch_is_refused_before_anything_is_sent(fake, resolver):
    r = ex(make(fake, resolver), currency="eur")
    assert r.data["reason"] == "currency_mismatch" and fake.posts() == []


def test_amount_above_remaining_refundable_is_refused(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, amount=1100).data["reason"] == "amount_exceeds_remaining" and fake.posts() == []
    assert ex(a, amount=1099).ok                                          # exactly what remains is fine


def test_partial_refunds_accumulate_against_the_remaining_balance(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, action_id="k1", amount=400).ok and ex(a, action_id="k2", amount=400).ok     # 299 left
    over = ex(a, action_id="k3", amount=300)
    assert over.data["reason"] == "amount_exceeds_remaining" and len(fake.posts()) == 2
    assert ex(a, action_id="k4", amount=299).ok
    done = ex(a, action_id="k5", amount=1)
    assert done.data["reason"] == "fully_refunded" and len(fake.posts()) == 3
    assert fake.charges["ch_TEST123"]["amount_refunded"] == 1099


@pytest.mark.parametrize("over", [{"disputed": True}, {"dispute": "dp_123"}, {"disputed": True, "dispute": "dp_won"}])
def test_a_disputed_charge_is_never_refunded(fake, resolver, over):
    fake.charges["ch_TEST123"] = charge(**over)
    r = ex(make(fake, resolver))
    assert r.data["reason"] == "charge_disputed" and fake.posts() == []


def test_a_charge_that_does_not_state_its_dispute_status_is_refused(fake, resolver):
    c = charge(); del c["disputed"]
    fake.charges["ch_TEST123"] = c
    assert ex(make(fake, resolver)).data["reason"] == "charge_unverifiable" and fake.posts() == []


@pytest.mark.parametrize("over", [{"refunded": True}, {"amount_refunded": 1099}])
def test_a_fully_refunded_charge_is_refused(fake, resolver, over):
    fake.charges["ch_TEST123"] = charge(**over)
    assert ex(make(fake, resolver)).data["reason"] == "fully_refunded" and fake.posts() == []


@pytest.mark.parametrize("over", [{"status": "pending"}, {"status": "failed"}, {"captured": False}, {"captured": None}])
def test_an_uncaptured_or_unsuccessful_charge_is_refused(fake, resolver, over):
    fake.charges["ch_TEST123"] = charge(**over)
    assert ex(make(fake, resolver)).data["reason"] == "charge_not_refundable" and fake.posts() == []


@pytest.mark.parametrize("over", [{"amount_captured": "1099"}, {"amount_captured": None}, {"amount_captured": 1099.0},
                                  {"amount_captured": True}, {"amount_captured": 0}, {"amount_captured": -1},
                                  {"amount_refunded": "0"}, {"amount_refunded": None}, {"amount_refunded": -1},
                                  {"amount_refunded": 5000}])
def test_a_malformed_amount_on_the_charge_fails_closed(fake, resolver, over):
    # never fall back to charge.amount: on a partial capture it is larger than what can be refunded
    fake.charges["ch_TEST123"] = charge(amount=5000, **over)
    assert ex(make(fake, resolver)).data["reason"] == "charge_unverifiable" and fake.posts() == []


def test_a_missing_amount_captured_fails_closed(fake, resolver):
    c = charge(amount=5000); del c["amount_captured"]
    fake.charges["ch_TEST123"] = c
    assert ex(make(fake, resolver)).data["reason"] == "charge_unverifiable" and fake.posts() == []


def test_a_partial_capture_limits_the_refund_to_the_captured_part(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=5000, amount_captured=2000)
    a = make(fake, resolver)
    assert ex(a, amount=2001).data["reason"] == "amount_exceeds_remaining" and fake.posts() == []   # 2001 <= amount, > captured
    assert ex(a, amount=_DROP, full_refund=True, currency="usd", action_id="kf").ok
    assert fake.posts()[0]["form"]["amount"] == "2000"


def test_an_unreadable_or_foreign_charge_is_refused(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, charge="ch_NOPE").data["reason"] == "charge_unreadable" and fake.posts() == []
    fake.get_errors["/v1/charges/"] = ("status", 500)
    assert ex(a).data["reason"] == "charge_unreadable" and fake.posts() == []
    fake.get_errors.clear(); fake.charges["ch_TEST123"] = charge(cid="ch_OTHER")
    assert ex(a).data["reason"] == "charge_mismatch" and fake.posts() == []


# ═════════════════════════ 4. minor units: zero-decimal, three-decimal, large ════════════════════════════════════════
def test_a_zero_decimal_currency_is_sent_as_whole_units_never_scaled(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=5000, amount_captured=5000, currency="jpy")
    a = make(fake, resolver)
    assert ex(a, amount=1200, currency="JPY").ok
    assert fake.posts()[0]["form"]["amount"] == "1200"
    assert ex(a, amount=3801, currency="jpy", action_id="k2").data["reason"] == "amount_exceeds_remaining"
    assert ex(a, amount=_DROP, full_refund=True, currency="jpy", action_id="k3").ok
    assert fake.posts()[1]["form"]["amount"] == "3800"


def test_a_three_decimal_currency_amount_must_be_a_multiple_of_ten(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=12340, amount_captured=12340, currency="kwd")
    a = make(fake, resolver)
    r = ex(a, amount=555, currency="kwd")
    assert r.data["reason"] == "amount_not_valid_for_currency" and fake.calls == []
    assert ex(a, amount=550, currency="kwd").ok and fake.posts()[0]["form"]["amount"] == "550"
    odd = FakeStripe(); odd.charges["ch_TEST123"] = charge(amount=12345, amount_captured=12345, currency="kwd")
    r = ex(make(odd, resolver), amount=_DROP, full_refund=True, currency="kwd")
    assert r.data["reason"] == "amount_not_valid_for_currency" and odd.posts() == []


@pytest.mark.parametrize("cents", [99_999_999, 10 ** 12 + 7, 9_999_999_999_999])
def test_large_amounts_stay_exact_integers_in_minor_units(fake, resolver, cents):
    fake.charges["ch_TEST123"] = charge(amount=cents, amount_captured=cents)
    a = make(fake, resolver)
    assert ex(a, amount=cents).ok
    assert fake.posts()[0]["form"]["amount"] == str(cents) and fake.charges["ch_TEST123"]["amount_refunded"] == cents
    assert ex(a, amount=1, action_id="k2").data["reason"] == "fully_refunded"


@pytest.mark.parametrize("huge", [10 ** 13 + 1, 10 ** 30, 10 ** 400, 10 ** 5000, -(10 ** 5000)], ids=["just-over", "1e30", "1e400", "1e5000", "-1e5000"])
def test_an_oversized_amount_is_a_clean_refusal_not_an_exception(fake, resolver, huge):
    r = ex(make(fake, resolver), amount=huge)                       # used to raise ValueError (4300-digit limit) after two GETs
    assert not r.ok and r.data["reason"] == "invalid_amount" and fake.calls == [] and len(r.error) < 400


def test_an_oversized_amount_on_the_charge_is_a_clean_refusal(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=10 ** 5000, amount_captured=10 ** 5000)
    r = ex(make(fake, resolver))
    assert r.data["reason"] == "charge_unverifiable" and fake.posts() == []


# ═════════════════════════ 5. ambiguous outcomes are UNKNOWN, never retryable ═══════════════════════════════════════
def test_a_timeout_is_unknown_not_retryable_and_blocks_a_second_send(fake, resolver):
    fake.script.append(("timeout_after",))                               # the refund WAS applied, the answer was lost
    a = make(fake, resolver)
    r = ex(a)
    assert not r.ok and outcome(r) == "unknown" and r.retryable is False and r.data["retryable"] is False
    calls = len(fake.calls)
    again = ex(a)
    assert outcome(again) == "unknown" and again.data["reason"] == "probe_required" and again.retryable is False
    assert len(fake.calls) == calls and refund_count(fake) == 1          # no HTTP at all, no second refund


@pytest.mark.parametrize("status", [500, 502, 503, 504, 429, 408, 409, 302, 599, 200 - 200])
def test_ambiguous_http_answers_are_unknown_and_block_a_resend(fake, resolver, status):
    fake.script.append(("status_before", status, {"error": {"type": "api_error", "message": "x"}}))
    a = make(fake, resolver)
    r = ex(a)
    assert outcome(r) == "unknown" and r.retryable is False and r.ok is False
    assert ex(a).data["reason"] == "probe_required" and len(fake.posts()) == 1


@pytest.mark.parametrize("status", [400, 401, 402, 403, 404, 422])
def test_a_definite_rejection_is_not_applied_and_does_not_block_the_key(fake, resolver, status):
    fake.script.append(("status_before", status, {"error": {"type": "invalid_request_error", "message": "nope"}}))
    a = make(fake, resolver)
    r = ex(a)
    assert outcome(r) == "not_applied" and r.retryable is False and "nope" in r.error
    assert ex(a).ok                                                      # the key was not poisoned by a definite rejection


def test_an_idempotency_error_is_unknown(fake, resolver):
    fake.script.append(("status_before", 400, {"error": {"type": "idempotency_error", "message": "different parameters"}}))
    assert outcome(ex(make(fake, resolver))) == "unknown"


def test_a_connection_failure_with_no_response_is_unknown(fake, resolver):
    class Boom:
        def request(self, method, url, **kw):
            if method == "POST":
                raise ConnectionResetError("reset")
            return fake.request(method, url, **kw)
    a = StripeAdapter(transport=Boom(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    r = ex(a)
    assert outcome(r) == "unknown" and r.retryable is False and ex(a).data["reason"] == "probe_required"


@pytest.mark.parametrize("mutate", [lambda d: d.update(amount=399), lambda d: d.update(charge="ch_OTHER"),
                                    lambda d: d.update(currency="eur"), lambda d: d.update(metadata={}),
                                    lambda d: d.update(id="xx_1"), lambda d: d.update(reason="fraudulent")])
def test_a_200_that_does_not_match_the_request_is_unknown_not_success(fake, resolver, mutate):
    class Tamper:
        def request(self, method, url, **kw):
            resp = fake.request(method, url, **kw)
            if method == "POST":
                body = dict(resp.json); mutate(body)
                return Response(200, json=body)
            return resp
    r = ex(StripeAdapter(transport=Tamper(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True))
    assert not r.ok and outcome(r) == "unknown"


def test_a_200_with_a_body_that_is_not_json_is_unknown(fake, resolver):
    class Junk:
        def request(self, method, url, **kw):
            return Response(200, text="<html>", json=None) if method == "POST" else fake.request(method, url, **kw)
    assert outcome(ex(StripeAdapter(transport=Junk(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True))) == "unknown"


# ═════════════════════════ 6. probe and probe-then-retry ═══════════════════════════════════════════════════════════
def test_retry_after_an_absent_probe_reuses_the_same_key_and_body(fake, resolver):
    fake.script.append(("timeout_before",))                              # never reached Stripe
    a = make(fake, resolver)
    assert outcome(ex(a)) == "unknown"
    p = probe(a)
    assert p.ok and p.data["verdict"] == "absent" and p.data["complete"] is True and p.data["probe_token"]
    r = ex(a, probe_token=p.data["probe_token"])
    assert r.ok and refund_count(fake) == 1
    first, second = fake.posts()
    assert first["headers"]["Idempotency-Key"] == second["headers"]["Idempotency-Key"] == KEY and first["form"] == second["form"]


def test_a_wrong_absent_probe_cannot_cause_a_duplicate_because_the_resend_reuses_the_key(fake, resolver):
    fake.script.append(("timeout_after",))                               # applied, answer lost
    a = make(fake, resolver)
    assert outcome(ex(a)) == "unknown"
    lag = fake.refunds[0]["id"]; fake.hidden.add(lag)                    # the list does not show it yet: a FALSE absent
    p = probe(a)
    assert p.data["verdict"] == "absent"
    r = ex(a, probe_token=p.data["probe_token"])
    assert r.ok and r.provider_object_id == lag and refund_count(fake) == 1     # Stripe replayed the original refund


def test_a_probe_that_finds_the_refund_prevents_a_new_one(fake, resolver):
    fake.script.append(("timeout_after",))
    a = make(fake, resolver)
    assert outcome(ex(a)) == "unknown"
    p = probe(a)
    assert p.ok and p.data["verdict"] == "found" and p.provider_object_id == fake.refunds[0]["id"] and "probe_token" not in p.data
    again = ex(a)                                                        # the refund exists: the repeat returns it, nothing else
    assert again.ok and again.data["replayed"] is True and again.provider_object_id == p.provider_object_id
    assert refund_count(fake) == 1 and len(fake.posts()) == 1


def test_a_probe_is_get_only_and_reads_the_whole_list(fake, resolver):
    a = make(fake, resolver)
    for i in range(3):
        ex(a, action_id=f"k{i}", amount=100)
    fake.calls.clear(); fake.page_cap = 1
    p = probe(a, action_id="k0", amount=100)                       # the OLDEST refund: page 3
    assert p.data["verdict"] == "found" and p.data["scanned"] == 3
    assert fake.writes() == [] and len([c for c in fake.calls if c["path"] == "/v1/refunds"]) == 3


def test_a_list_longer_than_the_page_budget_is_inconclusive_never_absent(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=10 ** 6, amount_captured=10 ** 6)
    a = make(fake, resolver)
    for i in range(12):
        ex(a, action_id=f"k{i}", amount=100)
    fake.page_cap = 1
    p = probe(a, action_id="not-there")
    assert p.data["verdict"] == "inconclusive" and not p.ok and "probe_token" not in p.data


@pytest.mark.parametrize("err", [("timeout",), ("status", 500)])
def test_a_failed_probe_read_is_inconclusive_never_absent(fake, resolver, err):
    fake.list_error = err
    p = probe(make(fake, resolver))
    assert p.data["verdict"] == "inconclusive" and not p.ok and "probe_token" not in p.data and p.data["reason"] == "read_failed"


def test_a_malformed_list_is_inconclusive(fake, resolver):
    class Bad:
        def request(self, method, url, **kw):
            return Response(200, json={"data": "nope"}) if "/refunds?" in url else fake.request(method, url, **kw)
    assert probe(StripeAdapter(transport=Bad(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)).data["verdict"] == "inconclusive"


def test_a_probe_matches_the_full_key_never_the_action_id_alone(fake, resolver):
    # one mission's refund must not be taken for another mission's, even when both use the same node/action id
    a = make(fake, resolver)
    assert ex(a, mission_id="mission-A", action_id="node-1", amount=300).ok
    p = probe(a, mission_id="mission-B", action_id="node-1", amount=700)
    assert p.data["verdict"] == "absent"
    r = ex(a, mission_id="mission-B", action_id="node-1", amount=700)
    assert r.ok and refund_count(fake) == 2
    assert fake.refunds[0]["amount"] == 300 and fake.refunds[1]["amount"] == 700


def test_a_probe_with_a_request_does_not_match_a_refund_made_for_another_request(fake, resolver):
    a = make(fake, resolver)
    ex(a, amount=300)
    p = probe(a, amount=700, currency="usd")
    assert p.data["verdict"] == "inconclusive" and p.data["reason"] == "key_reused_for_different_request"
    assert probe(a, amount=300, currency="usd").data["verdict"] == "found"


def test_a_probe_by_payment_intent_finds_the_refund_too(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    p = a.execute("billing.refund.probe", {k: v for k, v in {**BASE, "payment_intent": "pi_TEST789"}.items() if k != "charge"})
    assert p.data["verdict"] == "found"


def test_several_refunds_carrying_one_key_are_inconclusive(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    dup = dict(fake.refunds[0]); dup["id"] = "re_DUP"; fake.refunds.append(dup)
    assert probe(a).data["verdict"] == "inconclusive"
    b = make(fake, resolver)                                              # a process with no record of the key: the list is what it has
    assert ex(b).data["reason"] == "several_refunds_for_key" and len(fake.posts()) == 1


@pytest.mark.parametrize("bad", ["", "k\n", "a b", None])
def test_a_probe_needs_a_valid_identity_key_and_target(fake, resolver, bad):
    assert not probe(make(fake, resolver), idempotency_key=bad).ok and fake.calls == []
    assert not probe(make(fake, resolver), action_id=bad).ok and fake.calls == []
    assert not probe(make(fake, resolver), charge=_DROP).ok and fake.calls == []
    assert not a_key_only_probe(make(fake, resolver), bad).ok and fake.calls == []


def test_a_probe_token_is_single_use_and_bound_to_its_key_and_target(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    ex(a)
    token = probe(a).data["probe_token"]
    assert ex(a, probe_token="f" * 32).data["reason"] == "probe_required"           # forged
    # the forged attempt consumed the clearance: a fresh probe is needed (single use, whatever happens)
    assert ex(a, probe_token=token).data["reason"] == "probe_required"
    token2 = probe(a).data["probe_token"]
    other = ex(a, action_id="other-key", probe_token=token2)                  # another key: not gated, not cleared by it
    assert other.ok
    assert ex(a, probe_token=token2).ok                                              # the original key still has its own clearance
    assert ex(a, probe_token=token2).data["replayed"] is True                        # and nothing is sent twice


def test_the_probe_token_of_another_target_does_not_clear_the_retry(fake, resolver):
    fake.charges["ch_OTHER1"] = charge(cid="ch_OTHER1")
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    ex(a)
    token = probe(a, charge="ch_OTHER1").data["probe_token"]
    assert ex(a, probe_token=token).data["reason"] == "probe_required" and len(fake.posts()) == 1


def test_the_retry_is_pinned_to_the_original_request(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    assert outcome(ex(a, amount=500)) == "unknown"
    token = probe(a).data["probe_token"]
    r = ex(a, amount=900, probe_token=token)                              # same key, a DIFFERENT amount
    assert not r.ok and r.data["reason"] == "request_changed" and outcome(r) == "unknown"
    assert len(fake.posts()) == 1 and refund_count(fake) == 0


def test_a_retry_guard_refusal_after_an_ambiguous_attempt_is_unknown_not_not_applied(fake, resolver):
    # applied, answer lost, the list lags (false absent): the retry's own guard trips on the refund it made
    fake.charges["ch_TEST123"] = charge()
    fake.script.append(("timeout_after",))
    a = make(fake, resolver)
    assert outcome(ex(a, amount=_DROP, full_refund=True)) == "unknown"
    fake.hidden.add(fake.refunds[0]["id"])
    token = probe(a).data["probe_token"]
    r = ex(a, amount=_DROP, full_refund=True, probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "fully_refunded" and r.data["earlier_attempt_unresolved"] is True
    assert len(fake.posts()) == 1


def test_a_partial_retry_that_now_exceeds_remaining_is_unknown_too(fake, resolver):
    fake.script.append(("timeout_after",))
    a = make(fake, resolver)
    ex(a, amount=700)
    fake.hidden.add(fake.refunds[0]["id"])
    r = ex(a, amount=700, probe_token=probe(a).data["probe_token"])
    assert outcome(r) == "unknown" and r.data["reason"] == "amount_exceeds_remaining"


def test_a_definite_rejection_of_a_retry_is_unknown_because_the_first_attempt_is_unresolved(fake, resolver):
    fake.script += [("timeout_before",), ("status_before", 400, {"error": {"type": "invalid_request_error", "message": "no"}})]
    a = make(fake, resolver)
    ex(a)
    r = ex(a, probe_token=probe(a).data["probe_token"])
    assert outcome(r) == "unknown" and r.data["reason"] == "rejected_after_unresolved_attempt"


def test_the_resend_is_refused_once_stripes_idempotency_window_has_elapsed(fake, resolver, clock):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver, clock)
    ex(a)
    token = probe(a).data["probe_token"]
    clock.now += 23 * 3600 + 1
    r = ex(a, probe_token=token)
    assert r.data["reason"] == "idempotency_window_elapsed" and len(fake.posts()) == 1
    # just inside the window it is allowed
    fake2 = FakeStripe(); fake2.script.append(("timeout_before",)); c2 = Clock(); b = make(fake2, resolver, c2)
    ex(b); t2 = probe(b).data["probe_token"]; c2.now += 22 * 3600
    assert ex(b, probe_token=t2).ok


def test_a_found_refund_with_another_amount_than_requested_is_unknown_not_success(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    fake.refunds[0]["amount"] = 399                                       # the stored refund no longer matches the request
    r = ex(make(fake, resolver))
    assert not r.ok and outcome(r) == "unknown" and r.data["reason"] == "found_refund_differs"


def test_a_full_refund_retry_is_refused_when_what_remains_changed_since_the_first_attempt(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    assert outcome(ex(a, amount=_DROP, full_refund=True)) == "unknown"
    assert ex(a, action_id="someone-else", amount=100).ok            # another action refunded 100 meanwhile
    r = ex(a, amount=_DROP, full_refund=True, probe_token=probe(a).data["probe_token"])
    assert outcome(r) == "unknown" and r.data["reason"] == "amount_changed" and len(fake.posts()) == 2
    assert fake.charges["ch_TEST123"]["amount_refunded"] == 100


def test_a_payment_intent_that_is_not_succeeded_or_whose_charge_is_foreign_is_refused(fake, resolver):
    a = make(fake, resolver)
    fake.payment_intents["pi_TEST789"]["status"] = "requires_capture"
    assert ex(a, charge=_DROP, payment_intent="pi_TEST789").data["reason"] == "payment_intent_unusable" and fake.posts() == []
    fake.payment_intents["pi_TEST789"]["status"] = "succeeded"
    fake.charges["ch_TEST123"]["payment_intent"] = "pi_SOMEONE_ELSE"
    assert ex(a, charge=_DROP, payment_intent="pi_TEST789").data["reason"] == "charge_mismatch" and fake.posts() == []


# ═════════════════════════ 7. Stripe is the memory: nothing relies on process state ══════════════════════════════════
def test_after_a_restart_the_same_key_finds_the_refund_and_sends_nothing(fake, resolver):
    fake.script.append(("timeout_after",))
    pins = DurableMem()                                             # what a durable store keeps across a restart
    assert outcome(ex(make(fake, resolver, pins=pins))) == "unknown"
    fresh = make(fake, resolver, pins=pins)                               # a new process: no memory of the UNKNOWN
    assert ex(fresh).data["reason"] == "probe_required"                   # the pin says an attempt is unresolved: nothing is sent
    assert probe(fresh).data["verdict"] == "found"                        # the probe finds the refund and settles the key
    r = ex(fresh)
    assert r.ok and r.data["replayed"] is True and refund_count(fake) == 1 and len(fake.posts()) == 1


def test_more_than_24_hours_later_the_refund_is_still_found_by_its_key_not_duplicated(fake, resolver):
    fake.script.append(("timeout_after",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fake.forget_keys()                                                    # Stripe has forgotten the key
    fresh = make(fake, resolver, pins=pins)
    assert probe(fresh).data["verdict"] == "found"
    r = ex(fresh)
    assert r.ok and refund_count(fake) == 1 and fake.charges["ch_TEST123"]["amount_refunded"] == 400


def test_if_the_refund_list_cannot_be_read_nothing_is_sent_and_it_is_a_clean_refusal(fake, resolver):
    # nothing was sent and no earlier attempt is on record, so this is a refusal, not an unknown outcome
    fake.list_error = ("status", 500)
    r = ex(make(fake, resolver))
    assert outcome(r) == "not_applied" and r.data["reason"] == "precheck_lookup_failed" and r.retryable is False
    assert fake.posts() == []


def test_if_the_refund_list_cannot_be_read_and_an_earlier_attempt_is_on_record_it_is_unknown(fake, resolver):
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fresh = make(fake, resolver, pins=pins)
    token = probe(fresh).data["probe_token"]
    fake.list_error = ("status", 500)
    r = ex(fresh, probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "precheck_lookup_failed" and len(fake.posts()) == 1


def test_a_partial_list_is_never_taken_for_absence_before_a_send(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=10 ** 6, amount_captured=10 ** 6)
    a = make(fake, resolver)
    for i in range(12):
        ex(a, action_id=f"k{i}", amount=100)
    fake.page_cap = 1; fake.calls.clear()
    r = ex(a, action_id="brand-new")
    assert outcome(r) == "not_applied" and r.data["reason"] == "precheck_lookup_failed" and fake.posts() == [] and refund_count(fake) == 12


def test_the_lookup_follows_has_more_to_find_a_refund_on_a_later_page(fake, resolver):
    a = make(fake, resolver)
    for i in range(4):
        ex(a, action_id=f"k{i}", amount=100)
    fake.page_cap = 1
    r = ex(make(fake, resolver), action_id="k0", amount=100)       # k0 is the oldest: page 4
    assert r.ok and r.data["replayed"] is True and refund_count(fake) == 4


def test_a_lookup_before_every_send(fake, resolver):
    ex(make(fake, resolver), action_id="k-a")
    order = [(c["method"], c["path"]) for c in fake.calls]
    assert order.index(("GET", "/v1/refunds")) < order.index(("POST", "/v1/refunds"))


# ═════════════════════════ 8. refund status is not success unless it succeeded ═════════════════════════════════════
@pytest.mark.parametrize("status", ["pending", "requires_action"])
def test_an_unsettled_refund_is_not_reported_as_success(fake, resolver, status):
    fake.default_refund_status = status
    a = make(fake, resolver)
    r = ex(a)
    assert r.ok is False and outcome(r) == "pending" and r.data["refund_status"] == status and r.provider_object_id.startswith("re_")
    assert r.retryable is False and refund_count(fake) == 1
    again = ex(a)                                                         # a repeat finds it and does not send another
    assert outcome(again) == "pending" and refund_count(fake) == 1 and len(fake.posts()) == 1


@pytest.mark.parametrize("status", ["failed", "canceled"])
def test_a_failed_refund_is_reported_as_failed_and_is_not_re_sent(fake, resolver, status):
    fake.default_refund_status = status
    a = make(fake, resolver)
    r = ex(a)
    assert r.ok is False and outcome(r) == "failed" and r.data["refund_status"] == status
    assert outcome(ex(a)) == "failed" and len(fake.posts()) == 1


def test_an_unrecognised_refund_status_is_unknown(fake, resolver):
    fake.default_refund_status = "teleported"
    assert outcome(ex(make(fake, resolver))) == "unknown"


def test_a_found_refund_that_succeeded_is_ok_and_marked_replayed(fake, resolver):
    a = make(fake, resolver)
    first = ex(a)
    again = ex(make(fake, resolver))
    assert again.ok is True and outcome(again) == "applied" and again.data["replayed"] is True and again.provider_object_id == first.provider_object_id


# ═════════════════════════ 9. strict patterns: a trailing newline never gets through ═════════════════════════════════
@pytest.mark.parametrize("field,value", [("charge", "ch_TEST123\n"), ("charge", "ch_TEST123 "), ("charge", "ch_1/refund"),
                                         ("charge", "ch_1/../payouts"), ("charge", "re_1"), ("charge", 5), ("charge", "ch_"),
                                         ("action_id", "x\n"), ("action_id", "a b"), ("action_id", "x" * 201),
                                         ("reason", "other"), ("reason", "duplicate\n"), ("probe_token", "zz")])
def test_request_values_are_matched_in_full_and_refused_when_they_are_not(fake, resolver, field, value):
    r = ex(make(fake, resolver), **{field: value})
    assert not r.ok and outcome(r) == "not_applied" and fake.calls == []


def test_a_charge_and_a_payment_intent_together_are_refused_and_neither_alone_is_refused(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, payment_intent="pi_TEST789").data["reason"] == "target_ambiguous"
    assert ex(a, charge=_DROP).data["reason"] == "target_required"
    assert ex(a, charge=_DROP, payment_intent="pi_TEST789\n").data["reason"] == "invalid_payment_intent_id" and fake.calls == []


def test_a_failure_before_anything_is_sent_is_never_classified_unknown(resolver, fake):
    bad = InMemorySecretResolver(); bad.put("stripe:key", {"api_key": "sk_test_with\nnewline"})
    a = StripeAdapter(transport=fake, resolver=bad, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    r = ex(a)
    assert outcome(r) == "not_applied" and r.data["reason"] == "credential_unavailable" and fake.posts() == []
    assert ex(make(fake, resolver)).ok                                    # and the key was not blocked by it


def test_a_resolver_that_raises_before_sending_is_not_unknown(fake):
    class Broken:
        def resolve(self, ref):
            raise KeyError(ref)
    r = ex(StripeAdapter(transport=fake, resolver=Broken(), credential_ref="stripe:key", ephemeral_pins_for_tests=True))
    assert outcome(r) == "not_applied" and fake.posts() == []


def test_a_valid_action_id_and_reason_are_passed_on_and_recorded(fake, resolver):
    assert ex(make(fake, resolver), action_id="node-1.refund:a", reason="requested_by_customer").ok
    f = fake.posts()[0]["form"]
    assert f["reason"] == "requested_by_customer" and f["metadata[agentic_action_id]"] == "node-1.refund:a"


# ═════════════════════════ 10. in-flight guard and thread safety ═══════════════════════════════════════════════════
def test_two_concurrent_calls_with_one_key_send_one_request(fake, resolver):
    gate, reached = threading.Event(), threading.Event()

    class Slow:
        def request(self, method, url, **kw):
            if method == "POST":
                reached.set()
                gate.wait(5)
            return fake.request(method, url, **kw)
    a = StripeAdapter(transport=Slow(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("first", ex(a)))
    t.start()
    assert reached.wait(5)
    second = ex(a)                                                        # same key, while the first POST is in flight
    gate.set(); t.join(5)
    assert second.data["reason"] == "request_in_flight" and outcome(second) == "unknown" and second.retryable is False
    assert out["first"].ok and len(fake.posts()) == 1 and refund_count(fake) == 1


# ═════════════════════════ 11. no other write path ═══════════════════════════════════════════════════════════════
def test_the_adapter_exposes_exactly_the_expected_capabilities(fake, resolver):
    caps = {c.name: c for c in make(fake, resolver).capabilities()}
    assert set(caps) == {"billing.charge.find", "billing.refund.execute", "billing.refund.probe", "billing.payout.read", "billing.balance_transaction.list"}
    assert {n for n, c in caps.items() if c.write} == {"billing.refund.execute"}


@pytest.mark.parametrize("cap", ["billing.refund.cancel", "billing.charge.refund", "billing.refund.create", "billing.payment_intent.cancel",
                                 "billing.payout.create", "billing.payout.execute", "billing.transfer.create", "refund", "refunds/",
                                 "billing.refund.execute/../x", "object.create", "x.y.z"])
def test_no_other_capability_name_reaches_stripe(fake, resolver, cap):
    with pytest.raises(UnsupportedCapability):
        make(fake, resolver).execute(cap, {"charge": "ch_TEST123", "amount": 5, "object_type": "refunds/", "fields": {"amount": 5}}, envelope=object())
    assert fake.calls == []


def test_the_adapter_has_no_generic_write_surface(fake, resolver):
    a = make(fake, resolver)
    for name in ("create_object", "update_object", "execute_action", "_post_form", "_write", "_request"):
        assert not hasattr(a, name), name


HOSTILE_IDS = ["ch_1/refund", "ch_1/../payouts", "refunds/re_1/cancel", "payment_intents/pi_1/cancel", "po_1", "tr_1", "ch_1?x=1", "ch_1#f",
               "%72efunds", "../refunds", "ch_1\n", ""]


@pytest.mark.parametrize("hostile", HOSTILE_IDS)
def test_hostile_identifiers_in_any_request_field_never_choose_another_stripe_endpoint(fake, resolver, hostile):
    a = make(fake, resolver)
    for cap, req in [("billing.refund.execute", {**BASE, "charge": hostile}),
                     ("billing.refund.execute", {**BASE, "charge": _DROP, "payment_intent": hostile}),
                     ("billing.refund.probe", {"idempotency_key": KEY, "charge": hostile}),
                     ("billing.refund.probe", {"idempotency_key": KEY, "payment_intent": hostile}),
                     ("billing.charge.find", {"charge_id": hostile}), ("billing.payout.read", {"payout_id": hostile}),
                     ("billing.balance_transaction.list", {"payout_id": hostile})]:
        req = {k: v for k, v in req.items() if v is not _DROP}
        a.execute(cap, req, envelope=object())
    a.observe(hostile)
    for c in fake.calls:
        assert c["method"] == "GET" or (c["method"] == "POST" and c["path"] == "/v1/refunds"), c
        # a hostile id is at most ONE percent-encoded path segment of a read endpoint; it never adds a segment or a query
        assert re.fullmatch(r"/v1/(charges|payment_intents|payouts|balance_transactions|refunds)(/[A-Za-z0-9_%.~-]+)?", c["path"]), c["url"]
        assert "#" not in c["url"] and (c["url"].count("?") == (1 if c["query"] else 0)), c["url"]
    assert fake.posts() == [] and refund_count(fake) == 0


def test_extra_request_fields_are_never_forwarded_to_stripe(fake, resolver):
    ex(make(fake, resolver), refund_application_fee=True, reverse_transfer=True, instructions_email="x@y.z", customer="cus_1",
       origin="customer_balance", metadata={"agentic_idempotency_key": "forged"}, payment_intent_id="pi_x", object_type="refunds/")
    f = fake.posts()[0]["form"]
    assert set(f) <= {"charge", "amount", "reason", "metadata[agentic_idempotency_key]", "metadata[agentic_request_sig]", "metadata[agentic_action_id]"}
    assert f["metadata[agentic_idempotency_key]"] == KEY


def test_the_module_has_exactly_one_write_call_site():
    src = Path(stripe_module.__file__).read_text()
    assert src.count('"POST"') == 1 and '"PUT"' not in src and '"PATCH"' not in src and '"DELETE"' not in src
    assert 'self._transport.request("POST", _API + "refunds"' in src          # the fixed path, never taken from a request


def test_a_write_capability_still_needs_an_envelope_and_the_probe_does_not(fake, resolver):
    a = make(fake, resolver)
    r = a.execute("billing.refund.execute", dict(BASE), envelope=None)
    assert not r.ok and "envelope" in r.error.lower() and fake.calls == []
    assert a.execute("billing.refund.probe", {"idempotency_key": KEY, "charge": "ch_TEST123"}).ok


# ═════════════════════════ 12. results are safe to log and never retryable ═════════════════════════════════════════
SCENARIOS = ["ok", "timeout_after", "timeout_before", "429", "500", "400", "pending", "refused"]


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_no_refund_result_is_ever_retryable_and_none_leaks_the_key(fake, resolver, scenario):
    if scenario in ("timeout_after", "timeout_before"):
        fake.script.append((scenario,))
    elif scenario in ("429", "500", "400"):
        fake.script.append(("status_before", int(scenario), {"error": {"type": "api_error", "message": "m"}}))
    elif scenario == "pending":
        fake.default_refund_status = "pending"
    r = ex(make(fake, resolver), **({"amount": _DROP} if scenario == "refused" else {}))
    assert r.retryable is False and r.data["retryable"] is False
    assert API_KEY not in f"{r.error}{dict(r.data)}{r.provider_object_id}"
    assert (r.ok is True) == (scenario == "ok")


# ═════════════════════════ 13. review round 2 (PR 32 review): F1 to F7 ══════════════════════════════════════════════
# F1: a probe token must prove "nothing was sent since this probe"
def test_a_token_minted_before_the_ambiguous_attempt_does_not_clear_the_retry(fake, resolver):
    a = make(fake, resolver)
    old = probe(a).data["probe_token"]                                    # no attempt yet: absent, token T
    fake.script.append(("timeout_after",))                                # the attempt applies the refund but the answer is lost
    assert outcome(ex(a)) == "unknown"
    r = ex(a, probe_token=old)                                            # was: ok=True straight through, no probe after the attempt
    assert not r.ok and r.data["reason"] == "probe_required" and len(fake.posts()) == 1 and refund_count(fake) == 1


def test_a_probe_while_a_send_is_in_flight_mints_no_token(fake, resolver):
    gate, reached = threading.Event(), threading.Event()

    class Slow:
        def request(self, method, url, **kw):
            if method == "POST":
                reached.set()
                gate.wait(5)
            return fake.request(method, url, **kw)
    a = StripeAdapter(transport=Slow(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    t = threading.Thread(target=lambda: ex(a))
    t.start()
    assert reached.wait(5)
    p = probe(a)
    gate.set(); t.join(5)
    assert not p.ok and p.data["verdict"] == "inconclusive" and p.data["reason"] == "request_in_flight" and "probe_token" not in p.data


def test_a_send_that_runs_while_the_probe_reads_the_list_voids_the_token(fake, resolver):
    fired = []

    class SendDuringProbe:
        def request(self, method, url, **kw):
            resp = fake.request(method, url, **kw)
            if method == "GET" and "/refunds?" in url and not fired:
                fired.append(1)
                fake.script.append(("timeout_before",))
                ex(a)                                                     # a send starts and ends inside the probe's list read
            return resp
    a = StripeAdapter(transport=SendDuringProbe(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    p = probe(a)
    assert fired and p.data["verdict"] == "inconclusive" and p.data["reason"] == "attempt_during_probe" and "probe_token" not in p.data


def test_any_later_send_invalidates_an_issued_token(fake, resolver):
    fake.script += [("timeout_before",), ("timeout_before",)]
    a = make(fake, resolver)
    ex(a)
    t1 = probe(a).data["probe_token"]
    assert ex(a, probe_token=t1).data["outcome"] == "unknown"                # the retry is itself an attempt (also times out)
    assert ex(a, probe_token=t1).data["reason"] == "probe_required"           # single use
    t2 = probe(a).data["probe_token"]
    assert t2 != t1 and ex(a, probe_token=t2).ok


def test_the_token_store_is_bounded(fake, resolver):
    a = make(fake, resolver)
    for i in range(400):
        probe(a, action_id=f"a{i}")
    assert len(a._clearances) <= 256 and len(a._started) <= 4096


# F2: a durable pin store written BEFORE the send
def test_a_refund_cannot_be_sent_without_a_pin_store(fake, resolver):
    a = StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key")        # no pin store, no opt-out
    r = ex(a)
    assert not r.ok and r.data["reason"] == "pin_store_required" and outcome(r) == "not_applied" and fake.calls == []
    assert a.execute("billing.refund.probe", dict(BASE)).ok                                    # reading still works


def test_the_ephemeral_opt_out_is_explicit_and_refused_in_production(fake, resolver, monkeypatch):
    with pytest.raises(ValueError):
        StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True, pin_store=InMemoryPinStore())
    for env, val in [("AGENTIC_OS_PROFILE", "production"), ("AGENTIC_OS_PROFILE", "staging?"), ("AGENTIC_OS_REQUIRE_AUTHORITY", "1"), ("AGENTIC_OS_PACKAGED", "1")]:
        monkeypatch.delenv("AGENTIC_OS_PROFILE", raising=False); monkeypatch.setenv(env, val)
        with pytest.raises(ValueError):
            StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True)
    monkeypatch.setenv("AGENTIC_OS_PROFILE", "test")
    StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True)           # allowed outside production


def test_the_attempt_is_recorded_before_the_send(fake, resolver):
    seen = {}

    class Spy(DurableMem):
        pass
    pins = Spy()

    class Looking:
        def request(self, method, url, **kw):
            if method == "POST":
                seen["pin_at_send"] = pins.get(KEY)
            return fake.request(method, url, **kw)
    a = StripeAdapter(transport=Looking(), resolver=resolver, credential_ref="stripe:key", pin_store=pins)
    assert ex(a).ok
    assert seen["pin_at_send"] and seen["pin_at_send"]["amount"] == 400 and seen["pin_at_send"]["sig_hash"]
    assert pins.get(KEY)["state"] == "completed"                          # and replaced by a completed record once the refund is known


def test_a_pin_that_cannot_be_written_means_nothing_is_sent(fake, resolver):
    class Broken(DurableMem):
        def put_if_absent(self, key, record):
            raise OSError("disk full")
    r = ex(make(fake, resolver, pins=Broken()))
    assert not r.ok and r.data["reason"] == "pin_store_failed" and fake.posts() == []


def test_a_pin_store_that_cannot_be_read_fails_closed(fake, resolver):
    class Unreadable(DurableMem):
        def get(self, key):
            raise OSError("locked")
    r = ex(make(fake, resolver, pins=Unreadable()))
    assert outcome(r) == "unknown" and r.data["reason"] == "pin_store_unreadable" and fake.posts() == []


def test_after_a_restart_with_a_lagging_refund_list_the_answer_is_unknown_not_a_clean_refusal(fake, resolver):
    # was (review F2): 800 on a 1099 charge applied, answer lost, the list lags, new process, same request -> not_applied
    fake.script.append(("timeout_after",))
    pins = DurableMem()
    assert outcome(ex(make(fake, resolver, pins=pins), amount=800)) == "unknown"
    fake.hidden.add(fake.refunds[0]["id"])                                # the list does not show it yet
    fresh = make(fake, resolver, pins=pins)
    r = ex(fresh, amount=800)
    assert outcome(r) == "unknown" and r.data["reason"] == "probe_required" and len(fake.posts()) == 1
    absent = probe(fresh, amount=800)                                     # a FALSE absent because of the lag
    assert absent.data["verdict"] == "absent"
    r = ex(fresh, amount=800, probe_token=absent.data["probe_token"])
    assert outcome(r) == "unknown" and r.data["reason"] == "amount_exceeds_remaining" and r.data["earlier_attempt_unresolved"] is True
    assert len(fake.posts()) == 1 and refund_count(fake) == 1


def test_the_full_refund_variant_after_a_restart_is_unknown_too(fake, resolver):
    fake.script.append(("timeout_after",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins), amount=_DROP, full_refund=True)
    fake.hidden.add(fake.refunds[0]["id"])
    fresh = make(fake, resolver, pins=pins)
    token = probe(fresh, amount=_DROP, full_refund=True).data["probe_token"]
    r = ex(fresh, amount=_DROP, full_refund=True, probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "fully_refunded"


def test_a_durable_sqlite_pin_store_survives_a_restart(fake, resolver, tmp_path):
    path = str(tmp_path / "pins.db")
    fake.script.append(("timeout_before",))
    assert outcome(ex(make(fake, resolver, pins=SqlitePinStore(path)))) == "unknown"
    fresh = make(fake, resolver, pins=SqlitePinStore(path))               # a new process, the same file
    assert ex(fresh).data["reason"] == "probe_required"
    r = ex(fresh, probe_token=probe(fresh).data["probe_token"])
    assert r.ok and refund_count(fake) == 1 and SqlitePinStore(path).get(KEY)["state"] == "completed"
    assert [p["headers"]["Idempotency-Key"] for p in fake.posts()] == [KEY, KEY]


def test_the_retry_window_and_request_come_from_the_pin_not_from_the_retry_call(fake, resolver, clock):
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    ex(make(fake, resolver, clock, pins=pins))
    clock.now += 24 * 3600                                                # a day later, in a new process
    fresh = make(fake, resolver, clock, pins=pins)
    r = ex(fresh, probe_token=probe(fresh).data["probe_token"])
    assert r.data["reason"] == "idempotency_window_elapsed" and len(fake.posts()) == 1


def test_a_definite_rejection_leaves_no_pin(fake, resolver):
    pins = DurableMem()
    fake.script.append(("status_before", 402, {"error": {"type": "card_error", "message": "no"}}))
    assert outcome(ex(make(fake, resolver, pins=pins))) == "not_applied" and pins.get(KEY) is None


# F4: probe results
@pytest.mark.parametrize("status,outc", [("pending", "pending"), ("requires_action", "pending"), ("failed", "failed"), ("canceled", "failed")])
def test_a_probe_that_finds_an_unsettled_or_failed_refund_is_not_ok(fake, resolver, status, outc):
    fake.default_refund_status = status
    a = make(fake, resolver)
    ex(a)
    p = probe(a)
    assert p.ok is False and p.data["verdict"] == "found" and p.data["outcome"] == outc and p.data["refund_status"] == status
    assert p.provider_object_id.startswith("re_")


def test_a_probe_that_finds_a_settled_refund_is_ok(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    p = probe(a)
    assert p.ok is True and p.data["verdict"] == "found" and p.data["outcome"] == "applied"


def test_a_request_less_probe_never_confirms_a_refund(fake, resolver):
    a = make(fake, resolver)
    ex(a, amount=300)
    p = a.execute("billing.refund.probe", {"charge": "ch_TEST123", "mission_id": "mission-1", "action_id": "action-1"})
    assert p.ok is False and p.data["verdict"] == "found_unverified" and p.data["outcome"] == "unknown"
    k = a.execute("billing.refund.probe", {"charge": "ch_TEST123", "idempotency_key": KEY})
    assert k.ok is False and k.data["verdict"] == "found_unverified"
    assert refund_count(fake) == 1 and fake.writes() == fake.posts()


def test_a_probe_for_another_charge_does_not_confirm_a_refund_of_this_one(fake, resolver):
    fake.charges["ch_OTHER1"] = charge(cid="ch_OTHER1")
    a = make(fake, resolver)
    ex(a)
    assert probe(a, charge="ch_OTHER1").data["verdict"] == "absent"


# F6 / F7
def test_non_dict_refund_metadata_is_no_match_not_an_exception(fake, resolver):
    a = make(fake, resolver)
    fake.refunds.append({"id": "re_ODD1", "object": "refund", "amount": 5, "charge": "ch_TEST123", "currency": "usd",
                         "status": "succeeded", "metadata": "oops"})
    fake.refunds.append({"id": "re_ODD2", "object": "refund", "amount": 5, "charge": "ch_TEST123", "currency": "usd",
                         "status": "succeeded", "metadata": ["x"]})
    assert ex(a).ok and probe(a).data["verdict"] == "found"


@pytest.mark.parametrize("status", [400, 401, 402, 403, 404, 422])
@pytest.mark.parametrize("body", [None, {}, {"error": "string"}, {"error": {"message": "no type"}}])
def test_a_4xx_without_a_parsed_stripe_error_is_unknown_not_a_definite_rejection(fake, resolver, status, body):
    class Proxy:
        def request(self, method, url, **kw):
            if method == "POST":
                return Response(status, text="<html>blocked</html>", json=body)
            return fake.request(method, url, **kw)
    a = StripeAdapter(transport=Proxy(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    r = ex(a)
    assert outcome(r) == "unknown" and r.retryable is False and ex(a).data["reason"] == "probe_required"


def test_every_refund_call_pins_the_stripe_version(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    probe(a)
    ex(a, payment_intent="pi_TEST789", charge=_DROP, action_id="pi-action")
    assert fake.calls and all("Stripe-Version" in c["headers"] and c["headers"]["Stripe-Version"] for c in fake.calls)


def test_connect_reports_a_key_that_cannot_read_what_a_refund_reads(fake, resolver):
    a = make(fake, resolver)
    assert a.connect({}, "stripe:key").connected
    fake.get_errors["/v1/refunds?limit=1"] = ("status", 403)
    s = a.connect({}, "stripe:key")
    assert s.connected is False and "refunds" in s.detail and API_KEY not in s.detail


def test_the_write_call_site_re_checks_what_it_sends(fake, resolver):
    a = make(fake, resolver)
    for params, key in [({"charge": "ch_1", "amount": 0}, KEY), ({"charge": "ch_1"}, KEY), ({"charge": "ch_1\n", "amount": 5}, KEY),
                        ({"charge": "ch_1", "amount": True}, KEY), ({"charge": "ch_1", "amount": 5}, ""), ({"charge": "ch_1", "amount": 10 ** 40}, KEY)]:
        with pytest.raises(stripe_module.Refusal):
            a._post_refund(params, key)
    assert fake.calls == []


def test_payout_ids_are_matched_in_full(fake, resolver):
    a = make(fake, resolver)
    for cap in ("billing.payout.read", "billing.balance_transaction.list"):
        r = a.execute(cap, {"payout_id": "po_ABC123\n"})
        assert not r.ok and r.error.startswith("validation_failed") and fake.calls == []     # refused by the pattern itself


def test_a_probe_does_not_trust_a_list_that_ignores_its_charge_filter(fake, resolver):
    # defence in depth: whatever the list returns, a refund of ANOTHER charge never confirms this request
    fake.charges["ch_OTHER1"] = charge(cid="ch_OTHER1")
    a = make(fake, resolver)
    assert ex(a, charge="ch_OTHER1").ok

    class IgnoresFilter:
        def request(self, method, url, **kw):
            return fake.request(method, url.replace("charge=ch_TEST123", "charge=ch_OTHER1"), **kw)
    b = StripeAdapter(transport=IgnoresFilter(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    p = probe(b)
    assert p.data["verdict"] == "inconclusive" and p.data["reason"] == "key_reused_for_different_request"


# ═════════════════════════ 14. round 3: the charge is pinned, completion is permanent, the pin store is proven durable ═════
def _other_charge(fake, cid="ch_OTHER1", pi="pi_OTHER1"):
    fake.charges[cid] = charge(cid=cid, payment_intent=pi)
    fake.payment_intents[pi] = {"id": pi, "object": "payment_intent", "status": "succeeded", "latest_charge": cid}


# -- the request signature is byte-identical to the enterprise adapter's (PR 317 request_signature) ------------------------
def test_the_request_signature_is_byte_identical_to_the_enterprise_adapters():
    # vectors produced by the formula of enterprise PR 317 at d840abe: sha256(json [charge, "full"|amount, currency.lower()] compact)[:32]
    assert request_signature("ch_TEST123", 400, "usd", False) == "77ac21cf48989813005de2951ab147d9"
    assert request_signature("ch_TEST123", None, "USD", True) == "92102d9a091436bc4c48e89ce107a196"
    assert request_signature("ch_OTHER1", 400, "usd", False) == "de875ec67ea66d3228a8e253c72ae263"
    raw = json.dumps(["ch_TEST123", 400, "usd"], separators=(",", ":"))
    assert request_signature("ch_TEST123", 400, "usd", False) == hashlib.sha256(raw.encode()).hexdigest()[:32]


def test_the_signature_names_the_charge_and_the_sent_metadata_carries_it(fake, resolver):
    assert request_signature("ch_TEST123", 400, "usd", False) != request_signature("ch_OTHER1", 400, "usd", False)
    a = make(fake, resolver)
    assert ex(a).ok
    assert fake.posts()[0]["form"]["metadata[agentic_request_sig]"] == "77ac21cf48989813005de2951ab147d9"
    fake2 = FakeStripe(); a2 = make(fake2, resolver)                      # a payment intent: the signature carries the RESOLVED charge
    assert ex(a2, charge=_DROP, payment_intent="pi_TEST789").ok
    assert fake2.posts()[0]["form"]["metadata[agentic_request_sig]"] == "77ac21cf48989813005de2951ab147d9"


def test_a_full_refund_is_signed_as_full_with_its_charge(fake, resolver):
    assert ex(make(fake, resolver), amount=_DROP, full_refund=True).ok
    assert fake.posts()[0]["form"]["metadata[agentic_request_sig]"] == "92102d9a091436bc4c48e89ce107a196"


# -- R1: the charge is pinned in every path ---------------------------------------------------------------------------------
def test_after_unknown_a_retry_against_another_charge_is_refused(fake, resolver):
    _other_charge(fake)
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    assert outcome(ex(a)) == "unknown"
    token = probe(a, charge="ch_OTHER1").data["probe_token"]
    r = ex(a, charge="ch_OTHER1", probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "request_changed" and r.data["earlier_attempt_unresolved"] is True
    assert len(fake.posts()) == 1 and refund_count(fake) == 0


def test_after_unknown_a_retry_by_a_payment_intent_of_another_charge_is_refused(fake, resolver):
    _other_charge(fake)
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    ex(a)
    token = probe(a, charge=_DROP, payment_intent="pi_OTHER1").data["probe_token"]
    r = ex(a, charge=_DROP, payment_intent="pi_OTHER1", probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "request_changed" and len(fake.posts()) == 1 and refund_count(fake) == 0


def test_a_retry_by_the_payment_intent_of_the_same_charge_is_the_same_request(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    ex(a)
    token = probe(a, charge=_DROP, payment_intent="pi_TEST789").data["probe_token"]
    assert ex(a, charge=_DROP, payment_intent="pi_TEST789", probe_token=token).ok and refund_count(fake) == 1


def test_after_a_restart_a_retry_against_another_charge_is_refused(fake, resolver):
    _other_charge(fake)
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fresh = make(fake, resolver, pins=pins)
    token = probe(fresh, charge="ch_OTHER1").data["probe_token"]
    r = ex(fresh, charge="ch_OTHER1", probe_token=token)
    assert r.data["reason"] == "request_changed" and len(fake.posts()) == 1


def test_with_a_lagging_list_a_retry_against_another_charge_is_still_refused(fake, resolver):
    _other_charge(fake)
    fake.script.append(("timeout_after",))                                # applied on ch_TEST123, answer lost
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fake.hidden.add(fake.refunds[0]["id"])
    fresh = make(fake, resolver, pins=pins)
    token = probe(fresh, charge="ch_OTHER1").data["probe_token"]
    r = ex(fresh, charge="ch_OTHER1", probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "request_changed"
    assert len(fake.posts()) == 1 and refund_count(fake) == 1 and fake.charges["ch_OTHER1"]["amount_refunded"] == 0


def test_the_pinned_charge_is_compared_even_when_the_signature_matches(fake, resolver):
    # defence in depth: a pin whose charge differs from the request's charge refuses, whatever its signature says
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    rec = pins.get(KEY)
    pins.put(KEY, dict(rec, charge_id="ch_OTHER1"))
    fresh = make(fake, resolver, pins=pins)
    r = ex(fresh, probe_token=probe(fresh).data["probe_token"])
    assert r.data["reason"] == "request_changed" and len(fake.posts()) == 1


# -- R2: completion is a permanent tombstone ------------------------------------------------------------------------------
def test_success_leaves_a_completed_record_that_is_never_deleted(fake, resolver):
    deleted = []

    class Spy(DurableMem):
        def delete(self, key):
            deleted.append(key)
            super().delete(key)
    pins = Spy()
    a = make(fake, resolver, pins=pins)
    assert ex(a).ok
    rec = pins.get(KEY)
    assert rec["state"] == "completed" and rec["refund_id"] == fake.refunds[0]["id"] and rec["charge_id"] == "ch_TEST123"
    assert rec["sig_hash"] == request_signature("ch_TEST123", 400, "usd", False) and rec["refund_status"] == "succeeded"
    assert ex(a).ok and deleted == []


def test_a_completed_action_refuses_a_different_request_for_the_same_key(fake, resolver):
    _other_charge(fake)
    a = make(fake, resolver)
    assert ex(a).ok
    for over in ({"charge": "ch_OTHER1"}, {"amount": 500}, {"currency": "eur"}, {"amount": _DROP, "full_refund": True},
                 {"charge": _DROP, "payment_intent": "pi_OTHER1"}):
        r = ex(a, **over)
        assert not r.ok and outcome(r) == "not_applied" and r.data["reason"] == "idempotency_key_reuse", over
    assert len(fake.posts()) == 1 and refund_count(fake) == 1


def test_completion_holds_when_the_list_lags_and_after_stripes_24_hours_and_after_a_restart(fake, resolver):
    _other_charge(fake)
    pins = DurableMem()
    assert ex(make(fake, resolver, pins=pins)).ok
    fake.hidden.add(fake.refunds[0]["id"])                                # the list does not show it
    fake.forget_keys()                                                    # and Stripe forgot the key
    fresh = make(fake, resolver, pins=pins)
    for over in ({"charge": "ch_OTHER1"}, {"amount": 500}):
        r = ex(fresh, **over)
        assert r.data["reason"] == "idempotency_key_reuse" and outcome(r) == "not_applied", over
    assert len(fake.posts()) == 1 and refund_count(fake) == 1


def test_the_same_completed_request_replays_the_recorded_result_without_sending(fake, resolver):
    a = make(fake, resolver)
    first = ex(a)
    fake.calls.clear()
    fake.list_error = ("status", 500)                                     # nothing needs the list: the record answers
    again = ex(a)
    assert again.ok and again.data["replayed"] is True and again.provider_object_id == first.provider_object_id
    assert again.data["amount"] == 400 and again.data["charge"] == "ch_TEST123" and fake.calls == []


def test_a_completed_refund_replays_after_a_restart_with_a_lagging_list(fake, resolver, tmp_path):
    path = str(tmp_path / "pins.db")
    assert ex(make(fake, resolver, pins=SqlitePinStore(path))).ok
    fake.hidden.add(fake.refunds[0]["id"]); fake.forget_keys()
    r = ex(make(fake, resolver, pins=SqlitePinStore(path)))
    assert r.ok and r.data["replayed"] is True and len(fake.posts()) == 1 and refund_count(fake) == 1


@pytest.mark.parametrize("status,outc", [("pending", "pending"), ("failed", "failed")])
def test_a_completed_pending_or_failed_refund_replays_as_such_and_is_never_resent(fake, resolver, status, outc):
    fake.default_refund_status = status
    a = make(fake, resolver)
    assert outcome(ex(a)) == outc
    again = ex(a)
    assert outcome(again) == outc and again.data["replayed"] is True and len(fake.posts()) == 1


def test_a_refund_found_by_a_probe_is_recorded_as_completed_too(fake, resolver):
    _other_charge(fake)
    fake.script.append(("timeout_after",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fresh = make(fake, resolver, pins=pins)
    assert probe(fresh).data["verdict"] == "found"
    assert pins.get(KEY)["state"] == "completed"
    fake.hidden.add(fake.refunds[0]["id"]); fake.forget_keys()
    assert ex(fresh, amount=500).data["reason"] == "idempotency_key_reuse"
    assert ex(fresh, charge="ch_OTHER1").data["reason"] == "idempotency_key_reuse"
    assert ex(fresh).data["replayed"] is True and len(fake.posts()) == 1


def test_a_definite_rejection_is_not_a_completion(fake, resolver):
    pins = DurableMem()
    fake.script.append(("status_before", 402, {"error": {"type": "card_error", "message": "no"}}))
    a = make(fake, resolver, pins=pins)
    assert outcome(ex(a)) == "not_applied" and pins.get(KEY) is None
    assert ex(a, amount=500).ok                                           # the key was never used by an applied refund


# -- the reason is protected (the aligned signature does not carry it) ------------------------------------------------------
def test_a_retry_with_another_reason_after_unknown_is_refused(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    assert outcome(ex(a, reason="duplicate")) == "unknown"
    token = probe(a, reason="duplicate").data["probe_token"]
    r = ex(a, reason="fraudulent", probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "request_changed" and len(fake.posts()) == 1
    assert ex(a, reason=_DROP, probe_token=token).data["reason"] in ("probe_required", "request_changed") and len(fake.posts()) == 1


def test_a_completed_action_refuses_another_reason_and_replays_the_same_one(fake, resolver):
    a = make(fake, resolver)
    assert ex(a, reason="duplicate").ok
    assert ex(a, reason="fraudulent").data["reason"] == "idempotency_key_reuse"
    assert ex(a, reason=_DROP).data["reason"] == "idempotency_key_reuse"
    assert ex(a, reason="duplicate").data["replayed"] is True and len(fake.posts()) == 1


def test_a_refund_found_in_the_list_is_matched_without_its_reason(fake, resolver):
    # a refund made by the enterprise adapter sends NO reason; one made elsewhere may carry any. Stripe's list is matched on what
    # Stripe stores (key, charge, amount, currency, signature, metadata), never on the reason.
    for stored in (None, "fraudulent", "requested_by_customer"):
        fake.refunds.clear(); fake.charges["ch_TEST123"] = charge()
        _seeded(fake, request_signature("ch_TEST123", 400, "usd", False), reason=stored)
        a = make(fake, resolver)
        r = ex(a, reason="duplicate")
        assert r.ok and r.data["replayed"] is True and r.provider_object_id == "re_SEED0001" and fake.posts() == [], stored
        p = probe(make(fake, resolver), reason="duplicate")
        assert p.ok and p.data["verdict"] == "found", stored


def test_the_reason_stays_pinned_locally_after_a_refund_was_matched_without_it(fake, resolver):
    _seeded(fake, request_signature("ch_TEST123", 400, "usd", False), reason=None)
    pins = DurableMem()
    assert ex(make(fake, resolver, pins=pins), reason="duplicate").ok
    assert pins.get(KEY)["reason"] == "duplicate"
    assert ex(make(fake, resolver, pins=pins), reason="fraudulent").data["reason"] == "idempotency_key_reuse"
    assert ex(make(fake, resolver, pins=pins), reason="duplicate").data["replayed"] is True and fake.posts() == []


def test_a_refund_found_in_the_list_in_another_currency_or_for_another_action_is_not_this_request(fake, resolver):
    _seeded(fake, request_signature("ch_TEST123", 400, "usd", False))
    fake.refunds[0]["currency"] = "eur"
    assert ex(make(fake, resolver)).data["reason"] == "idempotency_key_reuse" and fake.posts() == []
    fake.refunds[0]["currency"] = "usd"
    fake.refunds[0]["metadata"]["agentic_action_id"] = "some-other-action"
    assert ex(make(fake, resolver)).data["reason"] == "idempotency_key_reuse" and fake.posts() == []
    fake.refunds[0]["metadata"]["agentic_action_id"] = "action-1"                   # the same action: the refund is this one
    assert ex(make(fake, resolver)).ok and fake.posts() == []


def test_the_reason_that_was_asked_for_is_the_reason_that_is_sent(fake, resolver):
    assert ex(make(fake, resolver), reason="requested_by_customer").ok
    assert fake.posts()[0]["form"]["reason"] == "requested_by_customer"


# -- R3: the pin store must be provably durable ---------------------------------------------------------------------------
def test_the_real_stores_declare_whether_they_are_durable(tmp_path):
    assert SqlitePinStore(str(tmp_path / "p.db")).durable is True and InMemoryPinStore().durable is False


def test_an_in_memory_store_is_refused_as_a_pin_store_outside_the_test_flag(fake, resolver):
    a = StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=InMemoryPinStore())
    r = ex(a)
    assert not r.ok and r.data["reason"] == "pin_store_not_durable" and outcome(r) == "not_applied" and fake.calls == []
    assert a.execute("billing.refund.probe", dict(BASE)).ok               # reads still work


class _Unmarked:
    """A duck-typed store with the right methods and no durable marker (or a wrong one)."""
    def __init__(self, **attrs):
        self.d = {}
        for k, v in attrs.items():
            setattr(self, k, v)

    def get(self, key):
        return dict(self.d[key]) if key in self.d else None

    def put(self, key, record):
        self.d[key] = dict(record)

    def put_if_absent(self, key, record):
        if key in self.d:
            return False
        self.d[key] = dict(record)
        return True

    def replace_if(self, key, expected, record):
        if self.d.get(key) != expected:
            return False
        self.d[key] = dict(record)
        return True

    def delete(self, key):
        self.d.pop(key, None)


@pytest.mark.parametrize("attrs", [{}, {"durable": False}, {"durable": "yes"}, {"durable": 1}, {"durable": None}], ids=["unmarked", "false", "str", "one", "none"])
def test_only_a_store_that_says_durable_is_true_is_accepted(fake, resolver, attrs):
    a = StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=_Unmarked(**attrs))
    r = ex(a)
    assert r.data["reason"] == "pin_store_not_durable" and fake.calls == []


def test_a_durable_store_without_an_atomic_first_write_is_refused(fake, resolver):
    class NoCas(_Unmarked):
        put_if_absent = None
    _register_durable(NoCas)
    a = StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=NoCas(durable=True))
    assert ex(a).data["reason"] == "pin_store_not_durable" and fake.calls == []


def test_the_ephemeral_flag_with_a_store_is_refused_and_the_flag_alone_works_in_the_test_profile(fake, resolver):
    with pytest.raises(ValueError):
        StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True, pin_store=DurableMem())
    assert ex(StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)).ok


def test_a_store_that_drops_the_write_is_refused_before_any_send(fake, resolver):
    class NoOp(DurableMem):
        def put(self, key, record):
            pass

        def put_if_absent(self, key, record):
            return True                                                   # claims success, keeps nothing
    r = ex(make(fake, resolver, pins=NoOp()))
    assert not r.ok and r.data["reason"] == "pin_store_unverified" and fake.posts() == []


@pytest.mark.parametrize("field,value", [("sig_hash", "0" * 32), ("sent_at", 1.0), ("charge_id", "ch_OTHER1")])
def test_a_store_that_reads_back_something_else_is_refused_before_any_send(fake, resolver, field, value):
    class Stale(DurableMem):
        def get(self, key):
            r = super().get(key)
            return dict(r, **{field: value}) if r else r
    r = ex(make(fake, resolver, pins=Stale()))
    assert not r.ok and r.data["reason"] == "pin_store_unverified" and fake.posts() == []


def test_a_retry_through_a_store_that_does_not_keep_the_write_is_refused_and_unknown(fake, resolver):
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    a = make(fake, resolver, pins=pins)
    ex(a)

    class Forgets(DurableMem):
        def replace_if(self, key, expected, record):
            return True                                                   # claims it replaced, keeps the old record
    stale = Forgets(); stale.put(KEY, pins.get(KEY))
    b = make(fake, resolver, pins=stale)
    r = ex(b, probe_token=probe(b).data["probe_token"])
    assert outcome(r) == "unknown" and r.data["reason"] in ("pin_store_unverified", "pin_changed_concurrently") and len(fake.posts()) == 1


def test_the_first_write_is_atomic_when_another_process_records_the_attempt_in_between(fake, resolver):
    class Racy(DurableMem):
        raced = False

        def get(self, key):
            r = super().get(key)
            if r is None and not self.raced:
                self.raced = True                                         # a second process records ITS attempt right after our check
                with self._lock:
                    self._d[key] = {"sent_at": 1.0, "sig_hash": "x" * 32, "charge_id": "ch_TEST123"}
            return r
    pins = Racy()
    r = ex(make(fake, resolver, pins=pins))
    assert not r.ok and outcome(r) == "unknown" and fake.posts() == []
    assert pins.get(KEY)["sig_hash"] == "x" * 32                          # the other attempt's record was not overwritten


def test_a_retry_replaces_the_pin_only_if_it_is_unchanged(fake, resolver):
    fake.script.append(("timeout_before",))
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fresh = make(fake, resolver, pins=pins)
    token = probe(fresh).data["probe_token"]
    pins.replace_if = lambda *a, **k: False                               # the record changed under us
    r = ex(fresh, probe_token=token)
    assert outcome(r) == "unknown" and r.data["reason"] == "pin_changed_concurrently" and len(fake.posts()) == 1


def test_the_store_primitives_are_atomic(tmp_path):
    for store in (DurableMem(), SqlitePinStore(str(tmp_path / "p.db"))):
        assert store.put_if_absent("k", {"a": 1}) is True and store.put_if_absent("k", {"a": 2}) is False and store.get("k") == {"a": 1}
        assert store.replace_if("k", {"a": 9}, {"a": 3}) is False and store.replace_if("k", {"a": 1}, {"a": 3}) is True and store.get("k") == {"a": 3}
        assert store.replace_if("missing", {"a": 1}, {"a": 3}) is False and store.get("missing") is None


def test_exactly_one_of_many_concurrent_first_writes_wins(tmp_path):
    path = str(tmp_path / "p.db")
    SqlitePinStore(path)
    wins, gate = [], threading.Barrier(12)

    def go(i):
        s = SqlitePinStore(path)
        gate.wait()
        wins.append(s.put_if_absent("k", {"n": i}))
    ts = [threading.Thread(target=go, args=(i,)) for i in range(12)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert wins.count(True) == 1 and wins.count(False) == 11


@pytest.mark.parametrize("profile", [None, "", "  ", "development", "production", "prod", "staging?", "testing", "tes", "0"])
def test_an_unset_or_non_test_profile_counts_as_production_for_the_ephemeral_flag(fake, resolver, monkeypatch, profile):
    if profile is None:
        monkeypatch.delenv("AGENTIC_OS_PROFILE", raising=False)
    else:
        monkeypatch.setenv("AGENTIC_OS_PROFILE", profile)
    assert stripe_module._running_in_production() is True
    with pytest.raises(ValueError):
        StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True)


@pytest.mark.parametrize("profile", ["test", " TEST ", "Test"])
def test_only_an_explicit_test_profile_allows_the_ephemeral_flag(fake, resolver, monkeypatch, profile):
    monkeypatch.setenv("AGENTIC_OS_PROFILE", profile)
    assert stripe_module._running_in_production() is False
    StripeAdapter(transport=fake, resolver=resolver, ephemeral_pins_for_tests=True)


# -- round 3 survivors of the mutation list: a refund found in the list is held to the request on every field ---------------
def _seeded(fake, sig, charge_id="ch_TEST123", amount=400, reason=None):
    fake.refunds.append({"id": "re_SEED0001", "object": "refund", "amount": amount, "charge": charge_id, "currency": "usd", "status": "succeeded",
                         "reason": reason, "payment_intent": "pi_TEST789",
                         "metadata": {"agentic_idempotency_key": KEY, "agentic_request_sig": sig}})


def test_a_refund_in_the_list_with_another_signature_is_not_this_request(fake, resolver):
    _seeded(fake, request_signature("ch_TEST123", 500, "usd", False), amount=400)          # the key, but the signature of ANOTHER amount
    r = ex(make(fake, resolver))
    assert not r.ok and outcome(r) == "not_applied" and r.data["reason"] == "idempotency_key_reuse" and fake.posts() == []


def test_a_refund_in_the_list_that_belongs_to_another_charge_is_not_this_request(fake, resolver):
    _other_charge(fake)
    _seeded(fake, request_signature("ch_TEST123", 400, "usd", False), charge_id="ch_OTHER1")      # the right signature, the wrong charge

    class IgnoresFilter:
        def request(self, method, url, **kw):
            return fake.request(method, url.replace("charge=ch_TEST123", "charge=ch_OTHER1"), **kw)
    a = StripeAdapter(transport=IgnoresFilter(), resolver=resolver, credential_ref="stripe:key", ephemeral_pins_for_tests=True)
    r = ex(a)
    assert r.data["reason"] == "idempotency_key_reuse" and fake.posts() == []
    p = probe(a)
    assert p.data["verdict"] == "inconclusive" and p.data["reason"] == "key_reused_for_different_request"


def test_a_refund_in_the_list_for_this_request_completes_the_key(fake, resolver):
    _seeded(fake, request_signature("ch_TEST123", 400, "usd", False))
    pins = DurableMem()
    r = ex(make(fake, resolver, pins=pins))
    assert r.ok and r.data["replayed"] is True and fake.posts() == []
    assert pins.get(KEY)["state"] == "completed" and pins.get(KEY)["refund_id"] == "re_SEED0001"
    assert ex(make(fake, resolver, pins=pins), amount=500).data["reason"] == "idempotency_key_reuse"


def test_a_durable_store_without_a_conditional_replace_is_refused(fake, resolver):
    class NoReplace(_Unmarked):
        replace_if = None
    _register_durable(NoReplace)
    a = StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=NoReplace(durable=True))
    assert ex(a).data["reason"] == "pin_store_not_durable" and fake.calls == []


# ═════════════════════════ 15. round 4: a pending completion refreshes, a corrupt record is UNKNOWN, durable means a registered class ═════
def test_a_pending_completed_refund_is_refreshed_and_settles(fake, resolver):
    fake.default_refund_status = "pending"
    pins = DurableMem()
    a = make(fake, resolver, pins=pins)
    assert outcome(ex(a)) == "pending" and pins.get(KEY)["refund_status"] == "pending"
    fake.refunds[0]["status"] = "succeeded"                               # Stripe settled it, and the list may well lag
    fake.hidden.add(fake.refunds[0]["id"])
    r = ex(a)
    assert r.ok and outcome(r) == "applied" and r.data["replayed"] is True and len(fake.posts()) == 1
    assert pins.get(KEY)["refund_status"] == "succeeded"
    fake.calls.clear()
    assert ex(a).ok and fake.calls == []                                  # settled: final, no further reads


@pytest.mark.parametrize("final,outc", [("failed", "failed"), ("canceled", "failed")])
def test_a_pending_completed_refund_that_fails_becomes_failed(fake, resolver, final, outc):
    fake.default_refund_status = "requires_action"
    pins = DurableMem()
    a = make(fake, resolver, pins=pins)
    assert outcome(ex(a)) == "pending"
    fake.refunds[0]["status"] = final
    r = ex(a)
    assert outcome(r) == outc and not r.ok and pins.get(KEY)["refund_status"] == final and len(fake.posts()) == 1


def test_a_still_pending_refund_stays_pending_and_is_read_again_next_time(fake, resolver):
    fake.default_refund_status = "pending"
    a = make(fake, resolver)
    ex(a)
    fake.calls.clear()
    assert outcome(ex(a)) == "pending" and [c["method"] for c in fake.calls] == ["GET"] and fake.calls[0]["path"].startswith("/v1/refunds/re_")
    fake.refunds[0]["status"] = "succeeded"
    assert ex(a).ok


def test_a_refresh_that_cannot_be_read_or_does_not_match_keeps_the_recorded_state(fake, resolver):
    fake.default_refund_status = "pending"
    pins = DurableMem()
    a = make(fake, resolver, pins=pins)
    ex(a)
    fake.refunds[0]["status"] = "succeeded"
    fake.get_errors["/v1/refunds/re_"] = ("status", 500)
    r = ex(a)
    assert outcome(r) == "pending" and pins.get(KEY)["refund_status"] == "pending" and len(fake.posts()) == 1
    fake.get_errors.clear()
    fake.refunds[0]["metadata"] = {}                                        # a refund that no longer carries this key is not trusted
    r = ex(a)
    assert outcome(r) == "pending" and pins.get(KEY)["refund_status"] == "pending"
    fake.refunds[0]["metadata"] = {"agentic_idempotency_key": KEY}
    fake.refunds[0]["charge"] = "ch_OTHER1"
    assert outcome(ex(a)) == "pending" and pins.get(KEY)["refund_status"] == "pending" and len(fake.posts()) == 1


def test_a_probe_settles_a_pending_completed_record_too(fake, resolver):
    fake.default_refund_status = "pending"
    pins = DurableMem()
    a = make(fake, resolver, pins=pins)
    ex(a)
    fake.refunds[0]["status"] = "succeeded"
    assert probe(a).ok and pins.get(KEY)["refund_status"] == "succeeded"


_GOOD = {"state": "completed", "sig_hash": "77ac21cf48989813005de2951ab147d9", "charge_id": "ch_TEST123", "refund_id": "re_FAKE0001",
         "refund_status": "succeeded", "sent_at": 1.0, "reason": "", "fields": {"amount": 400, "currency": "usd", "charge": "ch_TEST123", "action_id": "action-1"}}


@pytest.mark.parametrize("bad", [
    {"sig_hash": ""}, {"sig_hash": None}, {"sig_hash": 5}, {"charge_id": ""}, {"charge_id": "x y"}, {"charge_id": None},
    {"refund_id": ""}, {"refund_id": "nope"}, {"refund_id": None}, {"refund_status": None}, {"refund_status": 5}, {"fields": None}, {"fields": "x"},
    {"reason": None}, {"reason": 5}], ids=lambda d: ",".join(f"{k}={v!r}" for k, v in d.items()))
def test_a_corrupt_completed_record_is_unknown_not_a_clean_refusal(fake, resolver, bad):
    pins = DurableMem()
    pins.put(KEY, dict(_GOOD, **bad))
    for over in ({}, {"amount": 500}):                                    # the same request and a different one: neither may be answered from a damaged record
        r = ex(make(fake, resolver, pins=pins), **over)
        assert outcome(r) == "unknown" and r.data["reason"] == "completed_record_corrupt" and r.data["earlier_attempt_unresolved"] is True
        assert not r.ok and fake.posts() == []


@pytest.mark.parametrize("rec", ["garbage", ["x"], 7, {"state": "mystery", "sig_hash": "x"}], ids=["str", "list", "int", "state"])
def test_a_pin_record_that_is_not_a_record_is_unknown(fake, resolver, rec):
    class Odd(DurableMem):
        def get(self, key):
            return rec
    r = ex(make(fake, resolver, pins=Odd()))
    assert outcome(r) == "unknown" and fake.posts() == []


def test_the_good_completed_record_used_by_these_tests_replays(fake, resolver):
    fake.refunds.append({"id": "re_FAKE0001", "object": "refund", "amount": 400, "charge": "ch_TEST123", "currency": "usd", "status": "succeeded", "metadata": {}})
    pins = DurableMem()
    pins.put(KEY, dict(_GOOD))
    r = ex(make(fake, resolver, pins=pins))
    assert r.ok and r.data["replayed"] is True and fake.posts() == []


def test_only_the_registered_persistent_class_counts_as_durable(fake, resolver, tmp_path):
    class Lying(InMemoryPinStore):
        durable = True

    class Sub(SqlitePinStore):
        pass
    for store in (Lying(), Sub(str(tmp_path / "s.db"))):
        r = ex(StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=store))
        assert r.data["reason"] == "pin_store_not_durable" and outcome(r) == "not_applied" and fake.calls == [], type(store).__name__
    real = SqlitePinStore(str(tmp_path / "r.db"))
    assert ex(StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=real)).ok


def test_the_production_registry_holds_exactly_the_sqlite_store():
    from redevops_connectors.providers.stripe_refund_pins import SqlitePinStore as S
    types = {t for t in _pins_module._DURABLE_STORE_TYPES if t.__module__ == _pins_module.__name__}
    assert types == {S}                                                   # nothing else the package itself ships is registered


@pytest.mark.parametrize("marker", ["yes", 1, None, "true"], ids=["str", "one", "none", "str-true"])
def test_a_registered_class_must_still_say_durable_is_exactly_true(fake, resolver, marker):
    class Loose(_Unmarked):
        durable = marker
    _register_durable(Loose)
    r = ex(StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", pin_store=Loose()))
    assert r.data["reason"] == "pin_store_not_durable" and fake.calls == []


def test_a_refresh_that_returns_another_refund_is_not_trusted(fake, resolver):
    fake.default_refund_status = "pending"
    pins = DurableMem()
    ex(make(fake, resolver, pins=pins))
    fake.refunds[0]["status"] = "succeeded"

    class WrongRefund:
        def request(self, method, url, **kw):
            resp = fake.request(method, url, **kw)
            if method == "GET" and "/v1/refunds/re_" in url:
                return Response(200, json=dict(resp.json, id="re_SOMEONE_ELSE"))
            return resp
    a = StripeAdapter(transport=WrongRefund(), resolver=resolver, credential_ref="stripe:key", pin_store=pins)
    assert outcome(ex(a)) == "pending" and pins.get(KEY)["refund_status"] == "pending"
