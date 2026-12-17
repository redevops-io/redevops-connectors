"""Fail-closed Stripe refunds (E2b): every rule has a named test that fails when its guard is removed.

All offline: a stateful fake Stripe (tests/_stripe_fake.py), a fake key, no network. The fake models the behaviours that make
refunds dangerous (a missing amount refunds the whole charge, a lost answer may mean the refund was applied, an idempotency key
is forgotten after 24 hours), so a broken adapter cannot pass by luck.
"""
from __future__ import annotations

import re
import threading
import urllib.parse
from pathlib import Path

import pytest
from _stripe_fake import FakeStripe, charge

from redevops_connectors import InMemorySecretResolver, Response, UnsupportedCapability
from redevops_connectors.providers import stripe as stripe_module
from redevops_connectors.providers.stripe import StripeAdapter
from redevops_connectors.providers.stripe_refund_core import refund_idempotency_key
from redevops_connectors.transport import TransportTimeout

API_KEY = "sk_test_NOT_A_REAL_KEY_hardening"
KEY = "test-key-not-a-secret"
BASE = {"charge": "ch_TEST123", "amount": 400, "currency": "usd", "idempotency_key": KEY}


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


def make(fake, resolver, clock=None):
    return StripeAdapter(transport=fake, resolver=resolver, credential_ref="stripe:key", **({"clock": clock} if clock else {}))


def ex(a, **over):
    req = {**BASE, **over}
    req = {k: v for k, v in req.items() if v is not _DROP}
    return a.execute("billing.refund.execute", req, envelope=object())


def probe(a, **over):
    req = {"idempotency_key": KEY, "charge": "ch_TEST123", **over}
    req = {k: v for k, v in req.items() if v is not _DROP}
    return a.execute("billing.refund.probe", req)


_DROP = object()          # a request field that is left out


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
    assert ex(a, idempotency_key="k-partial").ok
    assert ex(a, amount=_DROP, full_refund=True, idempotency_key="k-full").ok
    assert [p["form"]["amount"] for p in fake.posts()] == ["400", "699"]


# ═════════════════════════ 2. mandatory, stable idempotency key ═════════════════════════════════════════════════════
@pytest.mark.parametrize("bad", [_DROP, "", "   ", None, 0, 12, "k\n", "k\r\nX-Evil: 1", "a b", "é", "x" * 256, "\t"])
def test_missing_or_blank_idempotency_key_is_refused_without_any_call(fake, resolver, bad):
    r = ex(make(fake, resolver), idempotency_key=bad)
    assert not r.ok and r.data["reason"] == "idempotency_key_required" and fake.calls == []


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
    assert ex(a, idempotency_key="k1", amount=400).ok and ex(a, idempotency_key="k2", amount=400).ok     # 299 left
    over = ex(a, idempotency_key="k3", amount=300)
    assert over.data["reason"] == "amount_exceeds_remaining" and len(fake.posts()) == 2
    assert ex(a, idempotency_key="k4", amount=299).ok
    done = ex(a, idempotency_key="k5", amount=1)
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
    assert ex(a, amount=_DROP, full_refund=True, currency="usd", idempotency_key="kf").ok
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
    assert ex(a, amount=3801, currency="jpy", idempotency_key="k2").data["reason"] == "amount_exceeds_remaining"
    assert ex(a, amount=_DROP, full_refund=True, currency="jpy", idempotency_key="k3").ok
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


@pytest.mark.parametrize("cents", [99_999_999, 10 ** 12 + 7, 2 ** 53 + 1])
def test_large_amounts_stay_exact_integers_in_minor_units(fake, resolver, cents):
    fake.charges["ch_TEST123"] = charge(amount=cents, amount_captured=cents)
    a = make(fake, resolver)
    assert ex(a, amount=cents).ok
    assert fake.posts()[0]["form"]["amount"] == str(cents) and fake.charges["ch_TEST123"]["amount_refunded"] == cents
    assert ex(a, amount=1, idempotency_key="k2").data["reason"] == "fully_refunded"


def test_an_absurdly_large_amount_is_refused_not_wrapped(fake, resolver):
    assert ex(make(fake, resolver), amount=10 ** 30).data["reason"] == "amount_exceeds_remaining" and fake.posts() == []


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
    a = StripeAdapter(transport=Boom(), resolver=resolver, credential_ref="stripe:key")
    r = ex(a)
    assert outcome(r) == "unknown" and r.retryable is False and ex(a).data["reason"] == "probe_required"


@pytest.mark.parametrize("mutate", [lambda d: d.update(amount=399), lambda d: d.update(charge="ch_OTHER"),
                                    lambda d: d.update(currency="eur"), lambda d: d.update(metadata={}),
                                    lambda d: d.update(id="xx_1")])
def test_a_200_that_does_not_match_the_request_is_unknown_not_success(fake, resolver, mutate):
    class Tamper:
        def request(self, method, url, **kw):
            resp = fake.request(method, url, **kw)
            if method == "POST":
                body = dict(resp.json); mutate(body)
                return Response(200, json=body)
            return resp
    r = ex(StripeAdapter(transport=Tamper(), resolver=resolver, credential_ref="stripe:key"))
    assert not r.ok and outcome(r) == "unknown"


def test_a_200_with_a_body_that_is_not_json_is_unknown(fake, resolver):
    class Junk:
        def request(self, method, url, **kw):
            return Response(200, text="<html>", json=None) if method == "POST" else fake.request(method, url, **kw)
    assert outcome(ex(StripeAdapter(transport=Junk(), resolver=resolver, credential_ref="stripe:key"))) == "unknown"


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
    assert ex(a).data["reason"] == "probe_required"                      # nothing clears the gate on a found refund
    assert ex(a, probe_token="0" * 32).data["reason"] == "probe_required"
    assert refund_count(fake) == 1 and len(fake.posts()) == 1


def test_a_probe_is_get_only_and_reads_the_whole_list(fake, resolver):
    a = make(fake, resolver)
    for i in range(3):
        ex(a, idempotency_key=f"k{i}", amount=100)
    fake.calls.clear(); fake.page_cap = 1
    p = probe(a, idempotency_key="k0")                                   # the OLDEST refund: page 3
    assert p.data["verdict"] == "found" and p.data["scanned"] == 3
    assert fake.writes() == [] and len([c for c in fake.calls if c["path"] == "/v1/refunds"]) == 3


def test_a_list_longer_than_the_page_budget_is_inconclusive_never_absent(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=10 ** 6, amount_captured=10 ** 6)
    a = make(fake, resolver)
    for i in range(12):
        ex(a, idempotency_key=f"k{i}", amount=100)
    fake.page_cap = 1
    p = probe(a, idempotency_key="not-there")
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
    assert probe(StripeAdapter(transport=Bad(), resolver=resolver, credential_ref="stripe:key")).data["verdict"] == "inconclusive"


def test_a_probe_matches_the_full_key_never_the_action_id_alone(fake, resolver):
    # one mission's refund must not be taken for another mission's, even when both use the same node/action id
    a = make(fake, resolver)
    assert ex(a, idempotency_key=refund_idempotency_key("mission-A", "node-1"), action_id="node-1", amount=300).ok
    p = probe(a, idempotency_key=refund_idempotency_key("mission-B", "node-1"), action_id="node-1")
    assert p.data["verdict"] == "absent"
    r = ex(a, idempotency_key=refund_idempotency_key("mission-B", "node-1"), action_id="node-1", amount=700)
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
    p = a.execute("billing.refund.probe", {"idempotency_key": KEY, "payment_intent": "pi_TEST789"})
    assert p.data["verdict"] == "found"


def test_several_refunds_carrying_one_key_are_inconclusive(fake, resolver):
    a = make(fake, resolver)
    ex(a)
    dup = dict(fake.refunds[0]); dup["id"] = "re_DUP"; fake.refunds.append(dup)
    assert probe(a).data["verdict"] == "inconclusive" and ex(a).data["reason"] == "several_refunds_for_key"


@pytest.mark.parametrize("bad", ["", "k\n", "a b", None, _DROP])
def test_a_probe_needs_a_valid_key_and_target(fake, resolver, bad):
    p = probe(make(fake, resolver), idempotency_key=bad)
    assert not p.ok and fake.calls == []
    assert not probe(make(fake, resolver), charge=_DROP).ok and fake.calls == []


def test_a_probe_token_is_single_use_and_bound_to_its_key_and_target(fake, resolver):
    fake.script.append(("timeout_before",))
    a = make(fake, resolver)
    ex(a)
    token = probe(a).data["probe_token"]
    assert ex(a, probe_token="f" * 32).data["reason"] == "probe_required"           # forged
    # the forged attempt consumed the clearance: a fresh probe is needed (single use, whatever happens)
    assert ex(a, probe_token=token).data["reason"] == "probe_required"
    token2 = probe(a).data["probe_token"]
    other = ex(a, idempotency_key="other-key", probe_token=token2)                  # another key: not gated, not cleared by it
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
    assert ex(a, idempotency_key="someone-else", amount=100).ok            # another action refunded 100 meanwhile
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
    assert outcome(ex(make(fake, resolver))) == "unknown"
    fresh = make(fake, resolver)                                          # a new process: no memory of the UNKNOWN
    r = ex(fresh)
    assert r.ok and r.data["replayed"] is True and refund_count(fake) == 1 and len(fake.posts()) == 1


def test_more_than_24_hours_later_the_refund_is_still_found_by_its_key_not_duplicated(fake, resolver):
    fake.script.append(("timeout_after",))
    ex(make(fake, resolver))
    fake.forget_keys()                                                    # Stripe has forgotten the key
    r = ex(make(fake, resolver))
    assert r.ok and refund_count(fake) == 1 and fake.charges["ch_TEST123"]["amount_refunded"] == 400


def test_if_the_refund_list_cannot_be_read_nothing_is_sent(fake, resolver):
    fake.list_error = ("status", 500)
    r = ex(make(fake, resolver))
    assert outcome(r) == "unknown" and r.data["reason"] == "precheck_lookup_failed" and r.retryable is False
    assert fake.posts() == []


def test_a_partial_list_is_never_taken_for_absence_before_a_send(fake, resolver):
    fake.charges["ch_TEST123"] = charge(amount=10 ** 6, amount_captured=10 ** 6)
    a = make(fake, resolver)
    for i in range(12):
        ex(a, idempotency_key=f"k{i}", amount=100)
    fake.page_cap = 1; fake.calls.clear()
    r = ex(a, idempotency_key="brand-new")
    assert outcome(r) == "unknown" and r.data["reason"] == "precheck_lookup_failed" and fake.posts() == []


def test_the_lookup_follows_has_more_to_find_a_refund_on_a_later_page(fake, resolver):
    a = make(fake, resolver)
    for i in range(4):
        ex(a, idempotency_key=f"k{i}", amount=100)
    fake.page_cap = 1
    r = ex(make(fake, resolver), idempotency_key="k0", amount=100)       # k0 is the oldest: page 4
    assert r.ok and r.data["replayed"] is True and refund_count(fake) == 4


def test_a_lookup_before_every_send(fake, resolver):
    ex(make(fake, resolver), idempotency_key="k-a")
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
    a = StripeAdapter(transport=fake, resolver=bad, credential_ref="stripe:key")
    r = ex(a)
    assert outcome(r) == "not_applied" and r.data["reason"] == "credential_unavailable" and fake.posts() == []
    assert ex(make(fake, resolver)).ok                                    # and the key was not blocked by it


def test_a_resolver_that_raises_before_sending_is_not_unknown(fake):
    class Broken:
        def resolve(self, ref):
            raise KeyError(ref)
    r = ex(StripeAdapter(transport=fake, resolver=Broken(), credential_ref="stripe:key"))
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
    a = StripeAdapter(transport=Slow(), resolver=resolver, credential_ref="stripe:key")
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
