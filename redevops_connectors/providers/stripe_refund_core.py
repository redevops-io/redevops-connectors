"""Stripe refund hardening: the pure parts (validation, key derivation, request signature, amount rules, classification).

Nothing here touches the network. The adapter (:mod:`.stripe`) owns the I/O and the state; this module owns the rules so
they can be tested one by one.

A refund moves money and cannot be taken back. Stripe treats an OMITTED ``amount`` as "refund the whole charge", and a
timed-out POST may or may not have been applied. So the rules are:

  * the request names its amount (a positive integer in minor units) OR says ``full_refund=True``, never both and never
    neither, and states the currency, which must equal the charge's;
  * the idempotency key is mandatory and stable (:func:`refund_idempotency_key` derives it from the mission and action
    identity); a retry sends the same key and the same body;
  * a timeout, a connection failure, a 5xx, a 429, a redirect, a 409 or an ``idempotency_error`` is an UNKNOWN outcome:
    never reported as retryable, never answered by a blind second send.

Every regular expression is applied with ``fullmatch``: Python's ``$`` also accepts a trailing newline, which would let a
newline into a header or a metadata value.
"""
from __future__ import annotations

import hashlib
import json as _json
import re
from typing import Any, Dict, Mapping, Optional, Tuple

#: refund metadata the adapter writes, so a probe can find "the refund for this request" without trusting amounts
META_IDEMPOTENCY_KEY = "agentic_idempotency_key"
META_REQUEST_SIG = "agentic_request_sig"
META_ACTION_ID = "agentic_action_id"          # diagnostic only: never used to match a refund to a request

#: Stripe keeps an idempotency key for 24 hours; after that a repeat with the same key is a NEW refund. An in-process
#: re-send is refused from 23 hours after the first attempt (an hour of margin).
IDEMPOTENCY_WINDOW_S = 23 * 3600.0

PROBE_PAGE_LIMIT, PROBE_MAX_PAGES = 100, 10
#: Stripe's largest amount is 8 digits for most currencies; anything beyond this is refused before it can be formatted or compared
MAX_AMOUNT = 10 ** 13

CHARGE_ID = re.compile(r"(?:ch|py)_[A-Za-z0-9]{1,64}")
PAYMENT_INTENT_ID = re.compile(r"pi_[A-Za-z0-9]{1,64}")
REFUND_ID = re.compile(r"re_[A-Za-z0-9]{1,64}")
CURRENCY = re.compile(r"[A-Za-z]{3}")
ACTION_ID = re.compile(r"[A-Za-z0-9._:\-]{1,200}")
#: printable ASCII without whitespace: a value that can sit in a header and in a metadata value
IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,255}")
REASONS = frozenset({"duplicate", "fraudulent", "requested_by_customer"})

# Zero-decimal currencies (JPY, KRW, ...): the amount is whole units. Nothing here ever scales an amount, so there is no
# zero-decimal table: 1000 JPY is amount=1000, exactly as given (pinned by a test).
#: three-decimal currencies: Stripe wants the amount to be a multiple of 10 (the last digit is not usable)
THREE_DECIMAL = frozenset({"bhd", "jod", "kwd", "omr", "tnd"})

# outcome vocabulary of a refund request (``ProviderResult.data["outcome"]``)
APPLIED = "applied"            # Stripe confirmed a SUCCEEDED refund (or one already existed for this request)
NOT_APPLIED = "not_applied"    # nothing was sent, or Stripe definitively rejected it
UNKNOWN = "unknown"            # a request may have reached Stripe and the answer was lost or ambiguous
PENDING = "pending"            # a refund EXISTS (pending / requires_action): not final, never send another
FAILED = "failed"              # a refund exists and Stripe reports it failed / canceled: a person decides what next

#: HTTP answers that are a definite refusal (the request was understood and rejected). Everything else is UNKNOWN.
DEFINITE_REJECTION_STATUSES = frozenset({400, 401, 402, 403, 404, 422})
#: refund statuses (Stripe docs): succeeded / pending / requires_action / failed / canceled
SETTLED, IN_PROGRESS, DEAD = "succeeded", frozenset({"pending", "requires_action"}), frozenset({"failed", "canceled"})


def is_int(v: Any) -> bool:
    return type(v) is int          # bool is a subclass of int and must not pass as an amount


def refund_idempotency_key(mission_id: str, action_id: str) -> str:
    """The stable idempotency key for ONE refund action: a pure function of the mission and action identity, so a retry of the
    same action reuses the same key and a different action never shares it. The same formula as the enterprise adapter's.
    Raises ValueError on a blank part."""
    for name, v in (("mission_id", mission_id), ("action_id", action_id)):
        if not isinstance(v, str) or not v.strip():
            raise ValueError(f"{name} is required to derive a refund idempotency key")
    digest = hashlib.sha256(_json.dumps([mission_id, action_id], separators=(",", ":")).encode()).hexdigest()
    return f"refund-{digest[:40]}"


def request_signature(charge_id: str, amount: Optional[int], currency: str, full: bool) -> str:
    """A digest of WHAT is being refunded: the charge, an amount or the full intent, the currency. Byte-identical to the enterprise
    adapter's ``request_signature`` (``sha256`` of the compact JSON ``[charge, "full" | amount, currency.lower()]``, first 32 hex
    characters), so a refund written by one adapter can be recognised by the other. It is written into the refund's metadata, so a
    later look-up can tell "the refund for this key and this request" from "a refund that reused this key for something else", and a
    pin or completed record carries it so a retry or a re-run is held to the original request. A full refund is signed as ``full``
    (not as the amount it resolved to), because that amount is whatever remained at the time. The charge is the RESOLVED charge: a
    payment intent is resolved to its charge first, so a charge and its payment intent are the same request, and another charge is not.
    The reason is not part of it (it is compared on its own, see :func:`same_reason`)."""
    body = _json.dumps([charge_id, "full" if full else amount, str(currency).lower()], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()[:32]


def same_reason(recorded: Any, requested: str) -> bool:
    """The reason a refund was recorded or created with, against the one now requested ("" and a missing reason are the same)."""
    return (recorded if isinstance(recorded, str) else "") == (requested or "")


class Refusal(Exception):
    """A request refused before anything was sent. ``reason`` is a short machine-readable code."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail = reason, detail


class RefundRequest:
    """A validated refund request. Built only by :func:`validate_refund_request`."""

    __slots__ = ("target_kind", "target_id", "amount", "full", "currency", "key", "action_id", "reason", "probe_token")

    def __init__(self, **kw: Any) -> None:
        for k in self.__slots__:
            setattr(self, k, kw[k])


def _str_field(req: Mapping[str, Any], name: str) -> str:
    v = req.get(name)
    return v if isinstance(v, str) else ""


def validate_idempotency_key(key: Any) -> str:
    if not (isinstance(key, str) and IDEMPOTENCY_KEY.fullmatch(key)):
        raise Refusal("idempotency_key_required",
                      "a non-empty idempotency key (printable ASCII, no spaces, at most 255 characters) is required; derive it with refund_idempotency_key(mission_id, action_id)")
    return key


def validate_target(req: Mapping[str, Any]) -> Tuple[str, str]:
    charge, pi = req.get("charge"), req.get("payment_intent")
    if charge not in (None, "") and pi not in (None, ""):
        raise Refusal("target_ambiguous", "give a charge OR a payment_intent, not both")
    if charge not in (None, ""):
        if not (isinstance(charge, str) and CHARGE_ID.fullmatch(charge)):
            raise Refusal("invalid_charge_id", "charge must be a Stripe charge id (ch_... or py_...)")
        return "charge", charge
    if pi not in (None, ""):
        if not (isinstance(pi, str) and PAYMENT_INTENT_ID.fullmatch(pi)):
            raise Refusal("invalid_payment_intent_id", "payment_intent must be a Stripe payment intent id (pi_...)")
        return "payment_intent", pi
    raise Refusal("target_required", "a charge or a payment_intent is required")


def validate_identity(req: Mapping[str, Any]) -> Tuple[str, str, str]:
    """The mission and action a refund belongs to, and the idempotency key derived from them. A key the caller supplies is
    accepted only if it EQUALS the derived one (so it cannot be minted afresh on a retry); a blank or other key is refused."""
    mission, action = req.get("mission_id"), req.get("action_id")
    for name, v in (("mission_id", mission), ("action_id", action)):
        if not (isinstance(v, str) and ACTION_ID.fullmatch(v)):
            raise Refusal(f"{name}_required", f"{name} is required (letters, digits and . _ : - only, at most 200 characters): the idempotency key is derived from the mission and action")
    key = refund_idempotency_key(mission, action)
    if "idempotency_key" in req and req.get("idempotency_key") != key:
        raise Refusal("idempotency_key_not_derived",
                      "the idempotency key must be the one derived from mission_id and action_id (refund_idempotency_key); omit it to have it derived")
    return mission, action, key


def validate_refund_request(req: Mapping[str, Any]) -> RefundRequest:
    """Validate everything that can be validated without reading Stripe. Raises :class:`Refusal`; nothing has been sent."""
    mission, action_id, key = validate_identity(req)
    kind, target = validate_target(req)
    full = req.get("full_refund", False)
    if not isinstance(full, bool):
        raise Refusal("invalid_full_refund", "full_refund must be True or False")
    amount = req.get("amount")
    if amount is not None and full:
        raise Refusal("amount_and_full_refund", "give an amount OR full_refund=True, not both")
    if amount is None and not full:
        raise Refusal("amount_required",
                      "an explicit amount (integer minor units) or an explicit full_refund=True is required: Stripe treats a missing amount as a refund of the WHOLE charge")
    if amount is not None and not (is_int(amount) and 0 < amount <= MAX_AMOUNT):
        raise Refusal("invalid_amount", f"amount must be a positive integer in minor units, at most {MAX_AMOUNT} (no float, no string, no bool)")
    currency = req.get("currency")
    if not (isinstance(currency, str) and CURRENCY.fullmatch(currency)):
        raise Refusal("currency_required", "an explicit three-letter currency is required")
    currency = currency.lower()
    if amount is not None and currency in THREE_DECIMAL and amount % 10:
        raise Refusal("amount_not_valid_for_currency", f"{currency} is a three-decimal currency: Stripe wants a multiple of 10")
    reason = req.get("reason", "")
    if reason not in ("", None) and reason not in REASONS:
        raise Refusal("invalid_reason", f"reason must be one of {sorted(REASONS)}")
    token = req.get("probe_token", "")
    if token not in ("", None) and not (isinstance(token, str) and re.fullmatch(r"[0-9a-f]{32}", token)):
        raise Refusal("invalid_probe_token", "probe_token must be the token a refund probe returned")
    reason = reason or ""
    return RefundRequest(target_kind=kind, target_id=target, amount=amount, full=full, currency=currency, key=key,
                         action_id=action_id, reason=reason, probe_token=token or "")


def charge_facts(charge: Mapping[str, Any], charge_id: str, currency: str) -> int:
    """Read what a charge says and refuse anything it does not say plainly. Returns the remaining refundable amount in minor units.
    Raises :class:`Refusal` for a charge that must not be refunded (or cannot be shown to be refundable)."""
    if charge.get("id") != charge_id:
        raise Refusal("charge_mismatch", "Stripe returned a different charge than the one asked for")
    if charge.get("status") != "succeeded" or charge.get("captured") is not True:
        raise Refusal("charge_not_refundable", "the charge is not a succeeded, captured charge (an uncaptured authorization is released, not refunded)")
    cur = charge.get("currency")
    if not (isinstance(cur, str) and CURRENCY.fullmatch(cur)):
        raise Refusal("charge_unverifiable", "the charge does not state its currency")
    if cur.lower() != currency:
        raise Refusal("currency_mismatch", f"the request is in {currency} but the charge is in {cur.lower()}")
    # fail closed on a missing OR malformed amount: never fall back to charge.amount (larger than the captured part on a partial capture)
    captured, refunded = charge.get("amount_captured"), charge.get("amount_refunded")
    if not (is_int(captured) and 0 < captured <= MAX_AMOUNT):
        raise Refusal("charge_unverifiable", "the charge does not state a positive integer amount_captured")
    if not (is_int(refunded) and 0 <= refunded <= captured):
        raise Refusal("charge_unverifiable", "the charge does not state a sane integer amount_refunded")
    disputed, dispute = charge.get("disputed"), charge.get("dispute")
    if not isinstance(disputed, bool):
        raise Refusal("charge_unverifiable", "the charge does not state its dispute status")
    if disputed or dispute:
        raise Refusal("charge_disputed", "the charge is disputed (any dispute, open or closed): a person decides, not this adapter")
    if charge.get("refunded") is True or captured - refunded <= 0:
        raise Refusal("fully_refunded", "the charge is already fully refunded")
    return captured - refunded


def metadata_for(req: RefundRequest, sig: str) -> Dict[str, str]:
    md = {META_IDEMPOTENCY_KEY: req.key, META_REQUEST_SIG: sig}
    if req.action_id:
        md[META_ACTION_ID] = req.action_id
    return md


def refund_summary(raw: Mapping[str, Any]) -> Dict[str, Any]:
    return {"id": raw.get("id"), "status": raw.get("status"), "amount": raw.get("amount"),
            "currency": raw.get("currency"), "charge": raw.get("charge")}
