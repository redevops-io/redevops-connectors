"""HubSpot — CRM contacts, notes, and the deal-to-cash surface (deals, line items, invoices, payments, tasks).

HubSpot's CRM API authenticates every call with ``Authorization: Bearer <token>`` — the token is either a
**private-app** token or an **OAuth** access token (30 minutes; refresh with the refresh token); both are used
identically here. Every call goes through the injected transport with the token resolved at the moment of use, so
the adapter is tested against SYNTHETIC fixtures with no live portal and no real token. Verified live ONCE, 2026-12-12, on one
HubSpot developer TEST account (deal search/read, contact/company/pipeline/property reads, deal property update with read-back, task
create, draft invoice create); everything else, and every customer tenant, is fixture-verified only (see
``docs/connectors/hubspot-deal-to-cash.md`` and ``hubspot-live-evidence-2026-12-12.md`` in agentic-os).

Capabilities
  existing (tier 2, write)
    * ``crm.contact.upsert``   create a contact; a 409 duplicate resolves to the existing id
    * ``crm.note.create``      create a note associated to a contact (and, new, a deal); with an ``idempotency_key``
                               the note is created at most once per key
  reads (tier 1)
    * ``crm.deal.search``      closed-won deals in a close-date window (Search API, paged, 10 000-result cap reported)
    * ``crm.deal.read``        one deal with its associated contact / company / line item / invoice ids and the line items
    * ``crm.contact.read`` / ``crm.company.read``   batch read by id
    * ``crm.pipeline.read``    deal pipelines and stages, with which stages are closed-won (never decided by label)
    * ``crm.property.read``    does a deal property exist (preflight for the write-back properties)
    * ``commerce.invoice.read``  invoices by id with their associated commerce payments
  writes
    * ``crm.deal.update``      (tier 3) PATCH deal properties; only ``redevops_*`` properties unless the adapter was
                               constructed with an explicit allowlist. It never moves a deal stage.
    * ``crm.task.create``      (tier 2) a task on a deal, created at most once per ``idempotency_key``
    * ``commerce.invoice.draft.create`` (tier 3) a DRAFT invoice associated to a deal. It is never opened or sent: HubSpot
                               needs a contact and a line item to open one, and sending an invoice to a customer stays human.

Not implemented, on purpose (what the official docs say the API does and does not do is in the runbook): recording a
payment against an invoice ("not possible via the API"), creating payments for processing, publishing quotes, changing a
deal stage, creating custom properties.

Idempotency. HubSpot has no ``Idempotency-Key`` header. A task or note carries ``[rdo:<key>]`` in its body and, before
creating, the adapter lists the deal's associated tasks/notes and returns the existing one when the marker is found. A
property update is naturally idempotent. A draft invoice is created only if the deal has no non-void invoice.

Typed references. The new capabilities return ``provider_object_id`` as ``<type>/<id>`` (``deals/501``, ``tasks/9``) and
``observe`` accepts the same form, so a runner that re-observes a write by its object id reads the right object. A bare id
still means a contact (the original contract).

Rate limits (official, 2026): private apps 100 requests / 10 s (Free, Starter), 190 (Professional, Enterprise), 250 with
the API-limit add-on, and a per-account daily cap shared by all private apps; OAuth apps 110 / 10 s per installing
account; the Search API 5 requests / s per account and returns no rate-limit headers. A 429 carries ``policyName``
(``TEN_SECONDLY_ROLLING`` is retried with backoff, ``DAILY`` is not).
"""
from __future__ import annotations

import json as _json
import re
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ..adapter import (
    BaseAdapter,
    Capability,
    ConnectionState,
    Observation,
    ProviderHealth,
    ProviderResult,
)
from ..base_url import path_segment
from ..credentials import redact
from ..oauth import OAuth2Config
from ..transport import Response, TransportTimeout
from .hubspot_auth import AuthMode, ExecutionIdentity, HubSpotAuth, HubSpotAuthError

_HOST = "https://api.hubapi.com"
#: HUBSPOT_DEFINED association type ids (official associations reference, read 2026-12-12).
NOTE_TO_CONTACT_TYPE_ID = 202
NOTE_TO_DEAL_TYPE_ID = 214
TASK_TO_DEAL_TYPE_ID = 216
INVOICE_TO_DEAL_TYPE_ID = 175
INVOICE_TO_CONTACT_TYPE_ID = 177

_EXISTING_ID = re.compile(r"Existing ID:\s*(\S+)")
_ID = re.compile(r"^[0-9]{1,20}$")
_REF = re.compile(r"^(contacts|companies|deals|notes|tasks|invoices|commerce_payments|line_items)/([0-9]{1,20})$")
_WRITABLE_PROP = re.compile(r"^redevops_[a-z0-9_]{1,60}$")
_MARKER = "[rdo:%s]"

#: Official OAuth endpoints and scope profiles. The READ profile is the default connect; the WRITE-BACK profile is a separate
#: consent, asked for only when write-back is switched on. Scope names verified against the official scopes reference
#: 2026-12-12; ``crm.objects.invoices.write`` and the notes/tasks (engagement) scopes are NOT confirmed there (see the runbook).
OAUTH_AUTHORIZE_URL = "https://app.hubspot.com/oauth/authorize"
OAUTH_TOKEN_URL = "https://api.hubspot.com/oauth/v3/token"      # host as written in the official OAuth v3 guide
SCOPES_READ: Tuple[str, ...] = (
    "crm.objects.deals.read", "crm.objects.contacts.read", "crm.objects.companies.read",
    "crm.objects.line_items.read", "crm.objects.invoices.read")
SCOPES_READ_OPTIONAL: Tuple[str, ...] = ("crm.objects.commercepayments.read", "crm.schemas.deals.read")
SCOPES_WRITEBACK: Tuple[str, ...] = ("crm.objects.deals.write",)
SCOPES_WRITEBACK_OPTIONAL: Tuple[str, ...] = ("crm.objects.contacts.write", "crm.objects.invoices.write")

DEAL_PROPERTIES: Tuple[str, ...] = (
    "dealname", "amount", "closedate", "dealstage", "pipeline", "hs_is_closed_won", "hs_is_closed",
    "deal_currency_code", "hubspot_owner_id", "createdate", "hs_lastmodifieddate",
    "redevops_payment_status", "redevops_invoice_ref", "redevops_exception")
#: Invoice amount properties are not listed in the official invoices guide. These names were read from the property schema of a developer
#: test account and the values observed on draft, open, partly paid, paid and overdue invoices there (2026-12-12; see the runbook):
#: ``hs_amount_billed`` (total), ``hs_balance_due`` (outstanding), ``hs_amount_paid`` (calculated), ``hs_invoice_status_details``
#: (``partially_paid`` ...). Traps seen there: ``hs_payment_status`` stayed EMPTY on unpaid, partly paid and paid invoices (do not rely on
#: it); ``hs_days_overdue`` is a DATE (the due date) once overdue, not a count of days; a fresh draft has no ``hs_amount_billed`` yet.
INVOICE_PROPERTIES: Tuple[str, ...] = (
    "hs_invoice_status", "hs_currency", "hs_invoice_date", "hs_due_date", "hs_number", "hs_amount_billed", "hs_balance_due",
    "hs_amount_paid", "hs_invoice_status_details")
PAYMENT_PROPERTIES: Tuple[str, ...] = (
    "hs_initial_amount", "hs_latest_status", "hs_refunds_amount", "hs_processor_type", "hs_initiated_date")
CONTACT_PROPERTIES: Tuple[str, ...] = ("email", "firstname", "lastname", "phone", "company")
COMPANY_PROPERTIES: Tuple[str, ...] = ("name", "domain")
LINE_ITEM_PROPERTIES: Tuple[str, ...] = ("name", "quantity", "price", "amount", "hs_sku", "hs_product_id")
ASSOCIATED_TYPES: Tuple[str, ...] = ("contacts", "companies", "line_items", "invoices")
_BATCH = 100

#: Search API: 5 requests per second per account, and at most 10 000 results for any one query (paging past it is rejected).
SEARCH_MIN_INTERVAL_S = 0.21
SEARCH_RESULT_CAP = 10_000


def hubspot_oauth_config(*, client_id: str, client_secret_ref: str, redirect_uri: str,
                         write_back: bool = False) -> OAuth2Config:
    """The OAuth2 config for HubSpot at minimum scope. Required scopes go in ``scope``; the rest in ``optional_scope`` (HubSpot
    drops an optional scope the account lacks, so the token's granted scopes must be read from the token response)."""
    required = SCOPES_READ + (SCOPES_WRITEBACK if write_back else ())
    optional = SCOPES_READ_OPTIONAL + (SCOPES_WRITEBACK_OPTIONAL if write_back else ())
    return OAuth2Config(
        provider="hubspot", authorize_url=OAUTH_AUTHORIZE_URL, token_url=OAUTH_TOKEN_URL, client_id=client_id,
        client_secret_ref=client_secret_ref, scopes=required, redirect_uri=redirect_uri,
        extra_authorize_params={"optional_scope": " ".join(optional)})


class _Reply:
    """One HubSpot answer, normalized. ``error`` is non-empty when no usable HTTP answer arrived (timeout / no response)."""
    __slots__ = ("status", "data", "headers", "error", "policy", "auth_code", "auth_retryable")

    def __init__(self, status: int, data: Mapping[str, Any], headers: Mapping[str, str], error: str = "", policy: str = "",
                 auth_code: str = "", auth_retryable: bool = False) -> None:
        self.status, self.data, self.headers, self.error, self.policy = status, dict(data or {}), dict(headers or {}), error, policy
        self.auth_code, self.auth_retryable = auth_code, auth_retryable     # set when NO request was made because the authorization could not supply a bearer

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 300

    @property
    def retryable(self) -> bool:
        if self.auth_code:                       # no request left: retrying is only meaningful when the token endpoint was unreachable (same credential)
            return self.auth_retryable
        return bool(self.error) or (self.status == 429 and self.policy != "DAILY") or self.status >= 500


class HubSpotAdapter(BaseAdapter):
    provider = "hubspot"

    def __init__(self, *, transport, resolver, credential_ref="",
                 sleep: Optional[Callable[[float], None]] = None, clock: Optional[Callable[[], float]] = None,
                 max_retries: int = 3, max_backoff_s: float = 10.0,
                 extra_writable_properties: Iterable[str] = (), auth: Optional[HubSpotAuth] = None) -> None:
        """``auth``: the authorization this adapter acts under (``hubspot_auth.HubSpotAuth``: ONE connection's token and the identity it is made as).
        With ``auth`` the adapter uses that credential and no other: ``credential_ref`` and any ref passed to ``connect`` are ignored, and nothing
        retries a refused call with another credential. Without it the adapter behaves as before (a bearer resolved from ``credential_ref``: a
        service key or a pasted token)."""
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._auth = auth
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic
        self._max_retries = max(0, int(max_retries))
        self._max_backoff = float(max_backoff_s)
        self._extra_writable = frozenset(str(p) for p in extra_writable_properties)
        self._last_search = float("-inf")
        self.last_rate_limit: Dict[str, str] = {}

    def capabilities(self) -> Tuple[Capability, ...]:
        return (
            Capability("crm.contact.upsert", tier=2, write=True),
            Capability("crm.note.create", tier=2, write=True),
            Capability("crm.deal.search", tier=1, write=False),
            Capability("crm.deal.read", tier=1, write=False),
            Capability("crm.contact.read", tier=1, write=False),
            Capability("crm.company.read", tier=1, write=False),
            Capability("crm.pipeline.read", tier=1, write=False),
            Capability("crm.property.read", tier=1, write=False),
            Capability("commerce.invoice.read", tier=1, write=False),
            Capability("crm.deal.update", tier=3, write=True),
            Capability("crm.task.create", tier=2, write=True),
            Capability("commerce.invoice.draft.create", tier=3, write=True),
        )

    # ── identity ────────────────────────────────────────────────────────────────
    @property
    def identity(self) -> Optional[ExecutionIdentity]:
        """Who this adapter's calls are made as; None for the legacy bearer-from-ref path (no authorization mode was declared)."""
        return self._auth.identity if self._auth is not None else None

    @property
    def auth_mode(self) -> Optional[AuthMode]:
        return self._auth.mode if self._auth is not None else None

    def execute(self, capability: str, request: Mapping[str, Any], envelope: Optional[object] = None) -> ProviderResult:
        """As the base ``execute``; a result of an adapter with an authorization also carries the identity the call was made as under
        ``data["_identity"]`` (ids only), so a receipt records the effective principal, not the process that happened to run it."""
        res = super().execute(capability, request, envelope)
        if self._auth is None:
            return res
        import dataclasses as _dc  # noqa: PLC0415
        data = dict(res.data)
        data["_identity"] = self._auth.identity.as_record()
        return _dc.replace(res, data=data)

    # ── connection ──────────────────────────────────────────────────────────────
    def connect(self, config: Mapping[str, Any], credential_ref: str) -> ConnectionState:
        r = self._call("GET", "/crm/v3/objects/contacts", {"limit": "1"}, credential_ref=credential_ref, retry=True)
        if not r.ok:
            return ConnectionState(provider=self.provider, connected=False, detail=self._why(r))
        return ConnectionState(provider=self.provider, connected=True, detail="ok")

    def health(self) -> ProviderHealth:
        r = self._call("GET", "/crm/v3/objects/contacts", {"limit": "1"}, retry=True)
        return ProviderHealth(healthy=r.ok, detail="ok" if r.ok else self._why(r))

    # ── execute ───────────────────────────────────────────────────────────────
    def _do_execute(self, capability: Capability, request: Dict[str, Any],
                    envelope: Optional[object]) -> ProviderResult:
        handler = {
            "crm.contact.upsert": self._contact_upsert, "crm.note.create": self._note_create,
            "crm.deal.search": self._deal_search, "crm.deal.read": self._deal_read,
            "crm.contact.read": lambda c, r: self._batch_read(c, r, "contacts", "contact_ids", CONTACT_PROPERTIES),
            "crm.company.read": lambda c, r: self._batch_read(c, r, "companies", "company_ids", COMPANY_PROPERTIES),
            "crm.pipeline.read": self._pipeline_read, "crm.property.read": self._property_read,
            "commerce.invoice.read": self._invoice_read, "crm.deal.update": self._deal_update,
            "crm.task.create": self._task_create, "commerce.invoice.draft.create": self._invoice_draft_create,
        }.get(capability.name)
        if handler is None:
            return ProviderResult(ok=False, capability=capability.name, error="unhandled capability")
        return handler(capability, request)

    # ── contacts + notes (original contract; additive deal / idempotency support on notes) ──
    def _contact_upsert(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        props = dict(request.get("properties") or {})
        for k in ("email", "firstname", "lastname", "phone", "company", "website"):
            v = request.get(k)
            if v:
                props.setdefault(k, v)
        r = self._call("POST", "/crm/v3/objects/contacts", body={"properties": props})
        if r.error:
            return self._fail(capability, r, wrote=True)
        if r.status in (200, 201):
            return ProviderResult(ok=True, capability=capability.name,
                                  provider_object_id=str(r.data.get("id", "")),
                                  data={"properties": r.data.get("properties", {})})
        if r.status == 409:  # already exists — HubSpot names the existing id in the message
            dup = _duplicate_id(r.data)
            if dup:
                return ProviderResult(ok=True, capability=capability.name, provider_object_id=dup)
        return self._fail(capability, r, wrote=True)

    def _note_create(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        props = dict(request.get("properties") or {})
        body_text = request.get("body") or props.get("hs_note_body") or ""
        key = str(request.get("idempotency_key") or "")
        deal_id = str(request["deal_id"]) if request.get("deal_id") else ""
        contact_id = request.get("contact_id")
        if deal_id and not _ID.match(deal_id):
            return self._invalid(capability, "deal_id is not a HubSpot object id")
        if key:
            if not deal_id:
                return self._invalid(capability, "idempotency_key needs a deal_id: the marker is looked up on the deal's notes")
            found = self._find_marked(deal_id, "notes", "hs_note_body", key)
            if isinstance(found, ProviderResult):
                return ProviderResult(ok=False, capability=capability.name, error=found.error, retryable=found.retryable)
            if found:
                return ProviderResult(ok=True, capability=capability.name, provider_object_id=found,
                                      data={"deduplicated": True, "object_type": "note"})
            body_text = f"{body_text}\n\n{_MARKER % key}".strip()
        if body_text:
            props["hs_note_body"] = body_text
        props.setdefault("hs_timestamp", request.get("timestamp") or datetime.now(timezone.utc).isoformat())
        body: Dict[str, Any] = {"properties": props}
        assoc: List[Dict[str, Any]] = []
        if contact_id:
            assoc.append(_assoc(str(contact_id), NOTE_TO_CONTACT_TYPE_ID))
        if deal_id:
            assoc.append(_assoc(deal_id, NOTE_TO_DEAL_TYPE_ID))
        if assoc:
            body["associations"] = assoc
        r = self._call("POST", "/crm/v3/objects/notes", body=body)
        if r.error:
            return self._fail(capability, r, wrote=True)
        if r.status in (200, 201):
            new_id = str(r.data.get("id", ""))
            typed = f"notes/{new_id}" if (key or deal_id) and new_id else new_id
            return ProviderResult(ok=True, capability=capability.name, provider_object_id=typed,
                                  data={"properties": r.data.get("properties", {}), "object_type": "note"})
        return self._fail(capability, r, wrote=True)

    # ── reads ─────────────────────────────────────────────────────────────────
    def _deal_search(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        filters: List[Dict[str, Any]] = []
        if request.get("closed_won", True):
            filters.append({"propertyName": "hs_is_closed_won", "operator": "EQ", "value": "true"})
        for op, key in (("GTE", "close_date_from"), ("LTE", "close_date_to")):
            if request.get(key):
                ms = _to_ms(request[key], end_of_day=(key == "close_date_to"))
                if ms is None:
                    return self._invalid(capability, f"{key} must be YYYY-MM-DD or an ISO timestamp")
                filters.append({"propertyName": "closedate", "operator": op, "value": str(ms)})
        if request.get("pipeline"):
            filters.append({"propertyName": "pipeline", "operator": "EQ", "value": str(request["pipeline"])})
        limit = max(1, min(int(request.get("limit") or 100), 200))
        max_pages = max(1, min(int(request.get("max_pages") or 10), 100))
        props = list(request.get("properties") or DEAL_PROPERTIES)
        deals: List[Dict[str, Any]] = []
        after: Optional[str] = None
        pages, truncated, total = 0, False, None
        while pages < max_pages:
            body: Dict[str, Any] = {"filterGroups": [{"filters": filters}] if filters else [], "properties": props,
                                    "sorts": [{"propertyName": "closedate", "direction": "ASCENDING"}], "limit": limit}
            if after:
                body["after"] = after
            r = self._call("POST", "/crm/v3/objects/deals/search", body=body, retry=True, search=True)
            if not r.ok:
                return self._fail(capability, r)
            pages += 1
            total = r.data.get("total", total)
            deals += [{"id": str(d.get("id", "")), "properties": d.get("properties", {})} for d in r.data.get("results", [])]
            after = (((r.data.get("paging") or {}).get("next")) or {}).get("after")
            if not after:
                break
            if len(deals) >= SEARCH_RESULT_CAP:     # the Search API stops at 10 000 results per query: asking for more is a 400
                truncated = True
                break
        else:
            truncated = bool(after)
        if not truncated and isinstance(total, int) and total > len(deals):
            truncated = True                        # the query matches more than was returned (the cap, or the page budget): never report it as complete
        return ProviderResult(ok=True, capability=capability.name,
                              data={"object_type": "deal_search", "deals": deals, "pages": pages, "total": total,
                                    "truncated": truncated})

    def _deal_read(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        deal_id = str(request.get("deal_id") or "")
        if not _ID.match(deal_id):
            return self._invalid(capability, "deal_id is not a HubSpot object id")
        q = {"properties": ",".join(request.get("properties") or DEAL_PROPERTIES), "associations": ",".join(ASSOCIATED_TYPES)}
        r = self._call("GET", f"/crm/v3/objects/deals/{path_segment(deal_id)}", q, retry=True)
        if not r.ok:
            return self._fail(capability, r)
        if str(r.data.get("id", "")) != deal_id:
            return ProviderResult(ok=False, capability=capability.name, error="deal read returned a different id")
        assoc, assoc_truncated = _association_ids(r.data.get("associations"))
        line_items: List[Dict[str, Any]] = []
        if request.get("include_line_items", True) and assoc.get("line_items"):
            lr = self._batch_post("line_items", assoc["line_items"], LINE_ITEM_PROPERTIES)
            if isinstance(lr, _Reply):
                return self._fail(capability, lr)
            line_items = lr
        return ProviderResult(ok=True, capability=capability.name, provider_object_id=f"deals/{deal_id}",
                              data={"object_type": "deal", "id": deal_id, "properties": r.data.get("properties", {}),
                                    "associations": assoc, "associations_truncated": assoc_truncated,
                                    "line_items": line_items})

    def _batch_read(self, capability: Capability, request: Dict[str, Any], object_type: str, ids_key: str,
                    default_props: Sequence[str]) -> ProviderResult:
        ids = [str(i) for i in (request.get(ids_key) or ())]
        if any(not _ID.match(i) for i in ids):
            return self._invalid(capability, f"{ids_key} holds an id that is not a HubSpot object id")
        res = self._batch_post(object_type, ids, request.get("properties") or default_props)
        if isinstance(res, _Reply):
            return self._fail(capability, res)
        return ProviderResult(ok=True, capability=capability.name,
                              data={"object_type": f"{object_type}_batch", "results": res,
                                    "missing": sorted(set(ids) - {x["id"] for x in res})})

    def _pipeline_read(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        r = self._call("GET", "/crm/v3/pipelines/deals", {}, retry=True)
        if not r.ok:
            return self._fail(capability, r)
        pipelines = []
        for p in r.data.get("results", []):
            stages = []
            for s in p.get("stages", []):
                meta = s.get("metadata") or {}
                closed = str(meta.get("isClosed", "")).lower() == "true"
                prob = _float(meta.get("probability"))
                # closed-won = closed AND probability 1.0. The label ("Closed won") is never trusted: the official
                # docs show a stage labelled that way that is neither closed nor at probability 1.0.
                stages.append({"id": str(s.get("id", "")), "label": s.get("label", ""), "is_closed": closed,
                               "probability": prob, "is_won": bool(closed and prob == 1.0)})
            pipelines.append({"id": str(p.get("id", "")), "label": p.get("label", ""), "stages": stages})
        return ProviderResult(ok=True, capability=capability.name,
                              data={"object_type": "pipelines", "pipelines": pipelines})

    def _property_read(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        name = str(request.get("name") or "")
        if not re.match(r"^[a-z][a-z0-9_]{0,99}$", name):
            return self._invalid(capability, "name is not a HubSpot property name")
        r = self._call("GET", f"/crm/v3/properties/deals/{path_segment(name)}", {}, retry=True)
        if r.status == 404:
            return ProviderResult(ok=True, capability=capability.name,
                                  data={"object_type": "property", "exists": False, "name": name})
        if not r.ok:
            return self._fail(capability, r)
        return ProviderResult(ok=True, capability=capability.name,
                              data={"object_type": "property", "exists": True, "name": name,
                                    "type": r.data.get("type"), "field_type": r.data.get("fieldType")})

    def _invoice_read(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        ids = [str(i) for i in (request.get("invoice_ids") or ())]
        if any(not _ID.match(i) for i in ids):
            return self._invalid(capability, "invoice_ids holds an id that is not a HubSpot object id")
        invoices = self._batch_post("invoices", ids, request.get("properties") or INVOICE_PROPERTIES)
        if isinstance(invoices, _Reply):
            return self._fail(capability, invoices)
        payments: List[Dict[str, Any]] = []
        links: Dict[str, List[str]] = {}
        if request.get("include_payments", True) and invoices:
            ar = self._call("POST", "/crm/v4/associations/invoices/commerce_payments/batch/read",
                            body={"inputs": [{"id": i["id"]} for i in invoices]}, retry=True)
            if ar.status == 403:      # commerce payments scope / access: report it, do not fail the invoices
                return ProviderResult(ok=True, capability=capability.name,
                                      data={"object_type": "invoices", "invoices": invoices, "payments": [], "payment_links": {},
                                            "payments_unavailable": self._why(ar)})
            if not ar.ok:
                return self._fail(capability, ar)
            pay_ids: List[str] = []
            for res in ar.data.get("results", []):
                fid = str((res.get("from") or {}).get("id", ""))
                tos = [str(t.get("toObjectId", "")) for t in res.get("to", [])]
                links[fid] = tos
                pay_ids += tos
            pay_ids = sorted(set(pay_ids))
            if pay_ids:
                pr = self._batch_post("commerce_payments", pay_ids, request.get("payment_properties") or PAYMENT_PROPERTIES)
                if isinstance(pr, _Reply):
                    return self._fail(capability, pr)
                payments = pr
        return ProviderResult(ok=True, capability=capability.name,
                              data={"object_type": "invoices", "invoices": invoices, "payments": payments, "payment_links": links})

    # ── writes ────────────────────────────────────────────────────────────────
    def _deal_update(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        deal_id = str(request.get("deal_id") or "")
        props = dict(request.get("properties") or {})
        if not _ID.match(deal_id):
            return self._invalid(capability, "deal_id is not a HubSpot object id")
        if not props:
            return self._invalid(capability, "no properties to update")
        refused = [k for k in props if not (_WRITABLE_PROP.match(str(k)) or str(k) in self._extra_writable)]
        if refused:      # standard properties (stage, amount, close date, owner…) are not this capability's to change
            return self._invalid(capability, f"property not allowed for write-back: {sorted(refused)[0]}")
        if any(isinstance(v, bool) or not isinstance(v, (str, int, float)) or len(str(v)) > 65_000 for v in props.values()):
            return self._invalid(capability, "property values must be short strings or numbers")
        expected = dict(request.get("expected") or {})
        if expected:       # optimistic precondition: refuse to overwrite a value that is not the one the proposal saw
            cur = self._call("GET", f"/crm/v3/objects/deals/{path_segment(deal_id)}",
                             {"properties": ",".join(sorted(expected))}, retry=True)
            if not cur.ok:
                return self._fail(capability, cur)
            have = cur.data.get("properties", {}) or {}
            drift = [k for k, v in expected.items() if _norm(have.get(k)) != _norm(v)]
            if drift:
                return ProviderResult(ok=False, capability=capability.name, retryable=False,
                                      error=f"precondition failed: {sorted(drift)[0]} changed since the proposal was made")
        r = self._call("PATCH", f"/crm/v3/objects/deals/{path_segment(deal_id)}",
                       body={"properties": {k: str(v) for k, v in props.items()}})
        if r.error:
            return self._fail(capability, r, wrote=True)
        if r.status == 200 and str(r.data.get("id", "")) == deal_id:
            return ProviderResult(ok=True, capability=capability.name, provider_object_id=f"deals/{deal_id}",
                                  data={"object_type": "deal", "id": deal_id, "properties": r.data.get("properties", {})})
        return self._fail(capability, r, wrote=True)

    def _task_create(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        deal_id = str(request.get("deal_id") or "")
        key = str(request.get("idempotency_key") or "")
        if not _ID.match(deal_id):
            return self._invalid(capability, "deal_id is not a HubSpot object id")
        if not key:
            return self._invalid(capability, "idempotency_key is required: a task is created at most once per key")
        if not request.get("subject"):
            return self._invalid(capability, "subject is required")
        found = self._find_marked(deal_id, "tasks", "hs_task_body", key)
        if isinstance(found, ProviderResult):
            return ProviderResult(ok=False, capability=capability.name, error=found.error, retryable=found.retryable)
        if found:
            return ProviderResult(ok=True, capability=capability.name, provider_object_id=found,
                                  data={"deduplicated": True, "object_type": "task"})
        due = request.get("due")
        due_ms = _to_ms(due, end_of_day=False) if due else int(datetime.now(timezone.utc).timestamp() * 1000)
        if due_ms is None:
            return self._invalid(capability, "due must be YYYY-MM-DD or an ISO timestamp")
        props = {"hs_task_subject": str(request["subject"])[:255],
                 "hs_task_body": f"{request.get('body', '')}\n\n{_MARKER % key}".strip(),
                 "hs_timestamp": str(due_ms), "hs_task_status": "NOT_STARTED",
                 "hs_task_type": str(request.get("task_type") or "TODO"),
                 "hs_task_priority": str(request.get("priority") or "MEDIUM")}
        if request.get("owner_id"):
            props["hubspot_owner_id"] = str(request["owner_id"])
        r = self._call("POST", "/crm/v3/objects/tasks",
                       body={"properties": props, "associations": [_assoc(deal_id, TASK_TO_DEAL_TYPE_ID)]})
        if r.error:
            return self._fail(capability, r, wrote=True)
        if r.status in (200, 201) and r.data.get("id"):
            return ProviderResult(ok=True, capability=capability.name, provider_object_id=f"tasks/{r.data['id']}",
                                  data={"object_type": "task", "id": str(r.data["id"]),
                                        "properties": r.data.get("properties", {})})
        return self._fail(capability, r, wrote=True)

    def _invoice_draft_create(self, capability: Capability, request: Dict[str, Any]) -> ProviderResult:
        deal_id = str(request.get("deal_id") or "")
        currency = str(request.get("currency") or "").upper()
        if not _ID.match(deal_id):
            return self._invalid(capability, "deal_id is not a HubSpot object id")
        if not re.match(r"^[A-Z]{3}$", currency):
            return self._invalid(capability, "currency must be a 3-letter ISO code")
        contact_id = str(request.get("contact_id") or "")
        if contact_id and not _ID.match(contact_id):
            return self._invalid(capability, "contact_id is not a HubSpot object id")
        # a deal that already has a live (non-void) invoice is already billed: return it instead of creating a second
        ids = self._associated_ids("deals", deal_id, "invoices")
        if isinstance(ids, _Reply):
            return self._fail(capability, ids)
        if ids:
            existing = self._batch_post("invoices", ids, ("hs_invoice_status",))
            if isinstance(existing, _Reply):
                return self._fail(capability, existing)
            live = [i for i in existing if str((i["properties"] or {}).get("hs_invoice_status", "")).lower() != "voided"]
            if live:
                return ProviderResult(ok=True, capability=capability.name, provider_object_id=f"invoices/{live[0]['id']}",
                                      data={"deduplicated": True, "object_type": "invoice"})
        assoc = [_assoc(deal_id, INVOICE_TO_DEAL_TYPE_ID)]
        if contact_id:
            assoc.append(_assoc(contact_id, INVOICE_TO_CONTACT_TYPE_ID))
        r = self._call("POST", "/crm/v3/objects/invoices",
                       body={"properties": {"hs_currency": currency}, "associations": assoc})
        if r.error:
            return self._fail(capability, r, wrote=True)
        if r.status in (200, 201) and r.data.get("id"):
            return ProviderResult(ok=True, capability=capability.name, provider_object_id=f"invoices/{r.data['id']}",
                                  data={"object_type": "invoice", "id": str(r.data["id"]),
                                        "properties": r.data.get("properties", {})})
        return self._fail(capability, r, wrote=True)

    # ── locate + observe: recovery lookup, and the independent re-read by (typed) id ──
    def locate(self, capability: str, request: Mapping[str, Any]) -> Observation:
        """Read-only recovery lookup: did the write ``capability(request)`` already happen? Used after an UNCERTAIN outcome (the request
        was sent and no usable answer came back, or the caller restarted), so a write that may exist is looked up instead of repeated.

        Returns an :class:`Observation` whose ``data["authoritative"]`` says whether the lookup COMPLETED. ``found=True`` carries the
        object as :meth:`observe` reads it (``resource_ref`` is the typed reference). ``found=False`` with ``authoritative=True`` means
        the lookup finished and the object is not there; ``authoritative=False`` (``data["error"]``) means it could not be told. Never
        writes. A property update has no marker to look for: the caller compares the deal itself (it holds the proposal)."""
        def unknown(why: str) -> Observation:
            return Observation(resource_ref="", data={"authoritative": False, "error": why}, found=False)
        deal_id = str(request.get("deal_id") or "")
        if capability in ("crm.task.create", "crm.note.create"):
            key = str(request.get("idempotency_key") or "")
            if not (_ID.match(deal_id) and key):
                return unknown("locate needs deal_id and idempotency_key")
            otype, prop = ("tasks", "hs_task_body") if capability == "crm.task.create" else ("notes", "hs_note_body")
            found = self._find_marked(deal_id, otype, prop, key)
        elif capability == "commerce.invoice.draft.create":
            if not _ID.match(deal_id):
                return unknown("locate needs deal_id")
            ids = self._associated_ids("deals", deal_id, "invoices")
            if isinstance(ids, _Reply):
                return unknown(self._why(ids))
            found = ""
            if ids:
                inv = self._batch_post("invoices", ids, ("hs_invoice_status",))
                if isinstance(inv, _Reply):
                    return unknown(self._why(inv))
                live = [i for i in inv if str((i["properties"] or {}).get("hs_invoice_status", "")).lower() != "voided"]
                found = f"invoices/{live[0]['id']}" if live else ""
        else:
            return unknown(f"locate is not supported for {capability}")
        if isinstance(found, ProviderResult):
            return unknown(found.error)
        if not found:
            return Observation(resource_ref="", data={"authoritative": True}, found=False)
        obs = self.observe(found)
        return Observation(resource_ref=found, data={**dict(obs.data), "authoritative": True}, found=obs.found)

    def observe(self, resource_ref: str) -> Observation:
        if not resource_ref:
            return Observation(resource_ref=resource_ref, found=False)
        m = _REF.match(resource_ref)
        if m:
            otype, oid = m.group(1), m.group(2)
        else:                                                   # a bare id is a contact (the original contract)
            otype, oid = "contacts", resource_ref
        q: Dict[str, str] = {}
        if otype == "deals":
            q = {"properties": ",".join(DEAL_PROPERTIES), "associations": ",".join(ASSOCIATED_TYPES)}
        elif otype in ("notes", "tasks"):
            q = {"properties": ("hs_note_body,hs_timestamp" if otype == "notes"
                                else "hs_task_subject,hs_task_body,hs_task_status,hs_timestamp,hs_task_type,hs_task_priority"),
                 "associations": "deals,contacts,companies"}
        elif otype == "invoices":
            q = {"properties": ",".join(INVOICE_PROPERTIES), "associations": "deals,contacts"}
        r = self._call("GET", f"/crm/v3/objects/{otype}/{path_segment(oid)}", q, retry=True)
        found = r.ok and str(r.data.get("id", "")) == oid
        if not found:
            return Observation(resource_ref=resource_ref, data={}, found=False)
        data = dict(r.data)
        if "associations" in data:
            data["associations"], _ = _association_ids(data["associations"])
        return Observation(resource_ref=resource_ref, data=data, found=True)

    # ── internals ───────────────────────────────────────────────────────────────
    def _auth_header(self, credential_ref: str = "") -> Dict[str, str]:
        if self._auth is not None:                    # the bound connection's token, whatever ref the caller named: there is no second credential
            return {"Authorization": f"Bearer {self._auth.bearer()}"}
        mat = self._material(credential_ref)
        token = mat.get("access_token") or mat.get("api_key") or ""
        return {"Authorization": f"Bearer {token}"}

    def _secrets(self) -> Tuple[str, ...]:
        if self._auth is not None:
            return self._auth.known_secrets()
        try:
            return tuple(v for v in self._material("").values() if v)
        except Exception:  # noqa: BLE001 - no material to redact
            return ()

    def _why(self, r: _Reply) -> str:
        """A one-line, credential-free reason for a failed call."""
        if r.error:
            return r.error
        msg = _error_message(r.data)
        scopes = _missing_scopes(r.data)
        if r.status == 401:
            msg = "unauthorized: the token is missing, expired or revoked"
        elif r.status == 403 and scopes:
            msg = f"missing scopes: {', '.join(scopes)}"
        elif r.status == 429:
            msg = f"rate limited ({r.policy or 'RATE_LIMIT'}): {msg}"
        return redact(msg, self._secrets())[:300]

    def _fail(self, capability: Capability, r: _Reply, *, wrote: bool = False) -> ProviderResult:
        """``wrote=True`` marks the failed call as the WRITE itself (POST/PATCH). A write that got no usable answer (a timeout, no response, a
        5xx) may nevertheless have been applied: ``data["outcome_unknown"]`` says so, so a caller records it as UNCERTAIN and looks it up
        rather than treating it as a plain failure to retry. A 4xx (or a 429 that was not processed) is a definite refusal."""
        data: Dict[str, Any] = {}
        scopes = _missing_scopes(r.data)
        if scopes:
            data["missing_scopes"] = scopes
        if wrote and (r.error or r.status >= 500) and not r.auth_code:      # auth_code: no request left, so nothing can have been applied
            data["outcome_unknown"] = True
        data["http_status"] = r.status
        kind = _authorization_outcome(r, scopes)
        if kind:
            # the authorization (or HubSpot, for this person) said no. Reported as such; never retried with a broader or different credential.
            data["authorization_denied"] = kind
            data["credential_fallback"] = "none"
            if self._auth is not None:
                data["_identity"] = self._auth.identity.as_record()
        return ProviderResult(ok=False, capability=capability.name, error=self._why(r), retryable=r.retryable, data=data)

    @staticmethod
    def _invalid(capability: Capability, why: str) -> ProviderResult:
        return ProviderResult(ok=False, capability=capability.name, error=f"invalid request: {why}", retryable=False)

    def _call(self, method: str, path: str, query: Optional[Mapping[str, Any]] = None, *, body: Optional[Mapping[str, Any]] = None,
              credential_ref: str = "", retry: bool = False, search: bool = False) -> _Reply:
        """One HubSpot call with rate-limit handling. ``retry=True`` (reads) also retries a 5xx or a timeout; a 429 is retried for
        every call (the request was not processed) unless the daily limit is the one that was hit. Backoff is capped."""
        url = _HOST + path + ("?" + urllib.parse.urlencode(query) if query else "")
        payload = _json.dumps(body).encode("utf-8") if body is not None else None
        attempt = 0
        while True:
            # the bearer is asked for on EVERY attempt (a backoff can outlast the 30-minute token), and from this connection's authorization only
            try:
                headers = self._auth_header(credential_ref)
            except HubSpotAuthError as e:
                return _Reply(0, {}, {}, error=f"authorization unavailable ({e.code}): {e.reason}"[:300], auth_code=e.code, auth_retryable=e.retryable)
            if body is not None:
                headers["Content-Type"] = "application/json"
            if search:
                wait = SEARCH_MIN_INTERVAL_S - (self._clock() - self._last_search)
                if wait > 0:
                    self._sleep(wait)
                self._last_search = self._clock()
            try:
                resp: Response = self._transport.request(method, url, headers=headers, body=payload)
                reply = self._reply(resp)
            except TransportTimeout:
                reply = _Reply(0, {}, {}, error="timeout")
            self._note_rate_limit(reply)
            # 401 and 403 are answers, not obstacles: they are never retried here, and never with another credential (there is none to try)
            again = (reply.status == 429 and reply.policy != "DAILY") or (retry and (bool(reply.error) or reply.status >= 500))
            if not again or attempt >= self._max_retries:
                return reply
            self._sleep(self._backoff(reply, attempt))
            attempt += 1

    @staticmethod
    def _reply(resp: Response) -> _Reply:
        data = resp.json if isinstance(resp.json, dict) else {}
        headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
        policy = str(data.get("policyName", "")) if resp.status == 429 else ""
        if resp.status == 599:
            return _Reply(resp.status, data, headers, error="no response from HubSpot")
        return _Reply(resp.status, data, headers, policy=policy)

    def _backoff(self, reply: _Reply, attempt: int) -> float:
        hinted = _float(reply.headers.get("retry-after"))
        delay = hinted if hinted is not None else 1.0 * (2 ** attempt)
        return max(0.0, min(delay, self._max_backoff))

    def _note_rate_limit(self, reply: _Reply) -> None:
        for k in ("x-hubspot-ratelimit-max", "x-hubspot-ratelimit-remaining", "x-hubspot-ratelimit-interval-milliseconds"):
            if k in reply.headers:
                self.last_rate_limit[k] = reply.headers[k]

    def _batch_post(self, object_type: str, ids: Sequence[str], props: Iterable[str]):
        """Batch-read ``ids`` (100 per call). Returns the list of ``{id, properties}`` or the failed :class:`_Reply`."""
        out: List[Dict[str, Any]] = []
        ids = list(dict.fromkeys(str(i) for i in ids))
        for i in range(0, len(ids), _BATCH):
            chunk = ids[i:i + _BATCH]
            r = self._call("POST", f"/crm/v3/objects/{object_type}/batch/read",
                           body={"properties": list(props), "inputs": [{"id": c} for c in chunk]}, retry=True)
            if not r.ok:
                return r
            out += [{"id": str(x.get("id", "")), "properties": x.get("properties", {})} for x in r.data.get("results", [])]
        return out

    def _associated_ids(self, from_type: str, from_id: str, to_type: str):
        """The ids of ``to_type`` records associated to one record (v4, paged) or the failed :class:`_Reply`."""
        ids: List[str] = []
        after: Optional[str] = None
        for _ in range(20):
            q: Dict[str, str] = {"limit": "500"}
            if after:
                q["after"] = after
            r = self._call("GET", f"/crm/v4/objects/{from_type}/{path_segment(from_id)}/associations/{to_type}", q, retry=True)
            if not r.ok:
                return r
            ids += [str(x.get("toObjectId", "")) for x in r.data.get("results", [])]
            after = (((r.data.get("paging") or {}).get("next")) or {}).get("after")
            if not after:
                break
        return ids

    def _find_marked(self, deal_id: str, otype: str, body_prop: str, key: str):
        """The typed ref of the deal's note/task carrying ``[rdo:<key>]``, ``""`` if none, or a failed ProviderResult (fail closed:
        an unreadable duplicate check must not become a second write)."""
        ids = self._associated_ids("deals", deal_id, otype)
        if isinstance(ids, _Reply):
            return ProviderResult(ok=False, capability="", error=self._why(ids), retryable=ids.retryable)
        if not ids:
            return ""
        objs = self._batch_post(otype, ids, (body_prop,))
        if isinstance(objs, _Reply):
            return ProviderResult(ok=False, capability="", error=self._why(objs), retryable=objs.retryable)
        marker = _MARKER % key
        for o in objs:
            if marker in str((o["properties"] or {}).get(body_prop, "")):
                return f"{otype}/{o['id']}"
        return ""


# ── helpers ─────────────────────────────────────────────────────────────────────
def _assoc(to_id: str, type_id: int) -> Dict[str, Any]:
    return {"to": {"id": str(to_id)},
            "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": type_id}]}


def _association_ids(block: Any) -> Tuple[Dict[str, List[str]], bool]:
    """``{"contacts": {"results": [{"id": "1", "type": …}], "paging": …}}`` → ``({"contacts": ["1"]}, truncated)``.

    Two shapes seen in a live developer test account (2026-12-12) that the synthetic fixtures did not have: the key for line items
    comes back as ``"line items"`` (with a space), so keys are normalised to the object-type name (``line_items``); and a record
    associated under more than one association type (labelled and unlabelled) is listed once per type, so ids are de-duplicated
    (order kept)."""
    out: Dict[str, List[str]] = {}
    truncated = False
    if isinstance(block, dict):
        for k, v in block.items():
            if isinstance(v, dict):
                ids = [str(x.get("id", "")) for x in v.get("results", []) if isinstance(x, dict)]
                key = str(k).replace(" ", "_")
                out[key] = list(dict.fromkeys(out.get(key, []) + ids))
                truncated = truncated or bool(((v.get("paging") or {}).get("next")))
    return out, truncated


def _to_ms(value: Any, *, end_of_day: bool) -> Optional[int]:
    """``YYYY-MM-DD`` (UTC; the end of that day when ``end_of_day``) or an ISO timestamp → epoch milliseconds."""
    text = str(value or "").strip()
    try:
        if re.match(r"^\d{4}-\d{2}-\d{2}$", text):
            dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000) + (86_399_999 if end_of_day else 0)
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _norm(v: Any) -> str:
    return "" if v is None else str(v)


def _float(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _authorization_outcome(r: "_Reply", scopes: Sequence[str]) -> str:
    """Why a call was refused for authorization reasons, or "" when it was not. ``unauthorized`` (401), ``insufficient_scope`` (403 naming scopes),
    ``forbidden`` (403: the token is valid but this person may not do or see this), ``authorization_unavailable`` (no bearer could be supplied)."""
    if r.auth_code:
        return "authorization_unavailable"
    if r.status == 401:
        return "unauthorized"
    if r.status == 403:
        return "insufficient_scope" if scopes else "forbidden"
    return ""


def _error_message(data: Any) -> str:
    """HubSpot errors are ``{"status":"error","message":…,"category":…}``."""
    if isinstance(data, dict) and data.get("message"):
        return str(data["message"])
    return "error"


def _missing_scopes(data: Any) -> List[str]:
    """The scopes a 403 MISSING_SCOPES says are required (``errors[].context.requiredGranularScopes``)."""
    out: List[str] = []
    if isinstance(data, dict):
        for e in data.get("errors", []) or []:
            ctx = (e or {}).get("context") or {}
            out += [str(s) for s in ctx.get("requiredGranularScopes", []) or []]
    return sorted(set(out))


def _duplicate_id(data: Any) -> str:
    """Parse the existing contact id out of a 409 CONFLICT message:
    ``"Contact already exists. Existing ID: 701"``."""
    if isinstance(data, dict):
        m = _EXISTING_ID.search(str(data.get("message", "")))
        if m:
            return m.group(1)
    return ""
