"""Xero — accounting reads and RECONCILIATION-READY, approval-gated writes, via OAuth2 (Xero Accounting API 2.0).

Xero's Accounting API cannot reconcile a bank statement line (see :mod:`.xero_core` and agentic-os docs/XERO_INTEGRATION.md), so this
adapter never claims to: it posts entries a person can confirm in Xero's reconcile screen, proves they exist and balance, and later READS
``IsReconciled``. It refuses to send ``IsReconciled`` and nothing drives Xero's UI (Developer Terms cl. 29).

Capabilities:
  * ``accounting.invoice.read`` / ``payment`` / ``bank_transaction`` / ``account`` / ``credit_note`` / ``manual_journal`` (tier 1) — one
    object by ``{"id": <guid>}`` or a filtered, paginated list (``{"where": {...}, "all_pages": true}``); amounts as integer minor units.
  * ``accounting.reconciliation.status.read`` (tier 1) — READ-ONLY human-confirmation check: ``reconciled_in_xero`` only when Xero reports it.
  * ``accounting.bank_transaction.create`` (tier 3) — ONE balanced RECEIVE bank transaction for a reconciled payout (accounting policy v1:
    Dr bank net, Dr fees, Dr refund settlement, Dr dispute hold (an open ASSET item, never written off), Cr clearing).
  * ``accounting.payment.create`` (tier 3) — a payment of an AUTHORISED invoice from a bank account.
  * ``accounting.manual_journal.create`` (tier 3) — a POSTED balanced journal on NON-bank accounts only.
  * ``accounting.credit_note.create`` (tier 3) — a credit note on a non-bank account.
  Every write: ``Idempotency-Key`` + a deterministic reference looked up before and after, independent read-back (GET by id + a second list),
  refusal without an execution envelope (the membrane decides; this adapter executes). No update, delete, void, write-off or reconcile.

Auth: OAuth2 authorization code with ``offline_access``; **refresh tokens rotate** (persisted through the resolver BEFORE the new access
token is used; never printed). Xero authenticates the client with HTTP Basic at the token endpoint. The tenant (organisation) id comes from
``GET /connections``: :class:`XeroOAuthFlow` records it as the grant's ``account_ref`` when exactly one organisation was authorised; an
accounting firm with many clients passes ``tenant_id`` per adapter (:func:`list_tenants` enumerates them).

FIXTURE-VERIFIED ONLY. Tested against synthetic fixtures and a stateful fake of Xero's documented protocol; nothing here has been run
against a live Xero organisation or the Demo Company. All logic lives in :mod:`.xero_core` (stdlib-only, byte-identical to agentic-os's copy).
"""
from __future__ import annotations

import dataclasses
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ..adapter import BaseAdapter, Capability, ConnectionState, Observation, ProviderHealth, ProviderResult
from ..credentials import SecretResolver
from ..oauth import OAuth2Config, OAuthFlow, TokenGrant
from ..transport import Response, Transport, TransportTimeout
from . import xero_core as core

XERO_OAUTH_SCOPES: Tuple[str, ...] = core.SCOPES_WRITE
XERO_OAUTH_SCOPES_READ_ONLY: Tuple[str, ...] = core.SCOPES_READ

_READS = {f"accounting.{k}.read": k for k in core.READ_ENTITIES}
_STATUS = "accounting.reconciliation.status.read"
_BT, _PAY, _MJ, _CN = ("accounting.bank_transaction.create", "accounting.payment.create", "accounting.manual_journal.create",
                       "accounting.credit_note.create")
WRITES = (_BT, _PAY, _MJ, _CN)


def xero_oauth_config(*, client_id: str, redirect_uri: str, client_secret_ref: str = "xero:client", read_only: bool = False) -> OAuth2Config:
    """The consent-link configuration. ``offline_access`` is in the scopes so Xero issues a refresh token."""
    return OAuth2Config(provider="xero", authorize_url=core.AUTHORIZE_URL, token_url=core.TOKEN_URL, client_id=client_id,
                        client_secret_ref=client_secret_ref, scopes=XERO_OAUTH_SCOPES_READ_ONLY if read_only else XERO_OAUTH_SCOPES,
                        redirect_uri=redirect_uri)


class _BasicAuth:
    def __init__(self, inner: Transport, header: str):
        self._inner, self._header = inner, header

    def request(self, method, url, *, headers=None, body=None, timeout=30.0) -> Response:
        return self._inner.request(method, url, headers={**(headers or {}), "Authorization": self._header}, body=body, timeout=timeout)


def _seam(t: Transport) -> core.Request:
    def request(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes]):
        try:
            resp = t.request(method, url, headers=headers, body=body)
        except TransportTimeout:
            raise TimeoutError(url) from None
        data: Any = {}
        if resp.text:
            try:
                data = core.loads_exact(resp.text)
            except ValueError:
                data = {}
        elif resp.json is not None:
            data = resp.json
        return resp.status, {str(k).lower(): v for k, v in (resp.headers or {}).items()}, data
    return request


def list_tenants(transport: Transport, access_token: str) -> List[Dict[str, str]]:
    """The organisations the user authorised (``GET /connections``): for an accounting firm, the client list."""
    return core.list_connections(_seam(transport), access_token)


@dataclasses.dataclass
class XeroOAuthFlow(OAuthFlow):
    """:class:`OAuthFlow` that authenticates the client the way Xero's token endpoint expects (HTTP Basic, neither id nor secret in the
    form body) and, after the code exchange, asks ``/connections`` which organisation was authorised: exactly one becomes the grant's
    ``account_ref`` (the tenant id); several leave it empty so the caller chooses with :func:`list_tenants` (an accounting firm)."""

    def _token_call(self, form: Mapping[str, str], *, now: Optional[float]) -> TokenGrant:
        header = core.basic_auth_header(self.config.client_id, form.get("client_secret", ""))
        clean = {k: v for k, v in form.items() if k not in ("client_id", "client_secret")}
        wrapped = dataclasses.replace(self, transport=_BasicAuth(self.transport, header))
        return OAuthFlow._token_call(wrapped, clean, now=now)

    def exchange_code(self, code: str, *, now: Optional[float] = None) -> TokenGrant:
        grant = super().exchange_code(code, now=now)
        try:
            tenants = core.list_connections(_seam(self.transport), grant.access_token)
        except core.XeroError:
            return grant
        if len(tenants) == 1 and not grant.account_ref:
            grant = dataclasses.replace(grant, account_ref=tenants[0]["tenant_id"])
        return grant


class XeroResolverTokenStore(core.TokenStore):
    """Token record kept behind a ``CredentialRef`` in the deployment's secret resolver/broker. ``save`` needs a resolver that can write
    (``put``); a read-only one is an error, not a silent drop."""

    def __init__(self, resolver: SecretResolver, ref: str):
        self._r, self._ref = resolver, ref

    def load(self) -> Optional[Dict[str, Any]]:
        try:
            m = dict(self._r.resolve(self._ref))
        except KeyError:
            return None
        rec: Dict[str, Any] = {k: v for k, v in m.items() if k in ("access_token", "refresh_token", "tenant_id")}
        if not rec.get("tenant_id") and m.get("account_ref"):
            rec["tenant_id"] = m["account_ref"]
        for k in ("expires_at",):
            try:
                if m.get(k):
                    rec[k] = float(m[k])
            except (TypeError, ValueError):
                pass
        return rec

    def save(self, record: Mapping[str, Any]) -> None:
        put = getattr(self._r, "put", None)
        if put is None:
            raise OSError("this resolver cannot persist a rotated refresh token; supply a token_store")
        existing: Dict[str, Any] = {}
        try:
            existing = dict(self._r.resolve(self._ref))
        except KeyError:
            pass
        put(self._ref, {**existing, **{k: str(v) for k, v in record.items()}, "api_key": str(record.get("access_token", ""))})


class XeroAdapter(BaseAdapter):
    provider = "xero"

    def __init__(self, *, transport: Transport, resolver: SecretResolver, credential_ref: str = "xero:token", client_id: str = "",
                 client_secret_ref: str = "xero:client", tenant_id: str = "", accounts: Optional[core.Accounts] = None,
                 token_store: Optional[core.TokenStore] = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, txn_date: str = "", contact_id: str = "") -> None:
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._client_id, self._secret_ref, self._tenant_cfg = client_id, client_secret_ref, tenant_id
        self._accounts, self._txn_date, self._contact = accounts, txn_date, contact_id
        self._store = token_store or XeroResolverTokenStore(resolver, credential_ref)
        self._clock, self._sleep = clock, sleep
        self._tokens: Optional[core.XeroTokenManager] = None
        self._cl: Optional[core.XeroClient] = None

    # ── surface ────────────────────────────────────────────────────────────────────────────────────────
    def capabilities(self) -> Tuple[Capability, ...]:
        reads = tuple(Capability(name, tier=1, write=False) for name in (*_READS, _STATUS))
        return reads + tuple(Capability(name, tier=3, write=True) for name in WRITES)

    def connect(self, config: Mapping[str, Any], credential_ref: str) -> ConnectionState:
        try:
            cl = self._client()
            cl.list("account")
        except core.XeroError as e:
            return ConnectionState(provider=self.provider, connected=False, detail=e.code)
        return ConnectionState(provider=self.provider, connected=True, account_ref=cl.tenant_id, detail="accounting-api-2.0")

    def health(self) -> ProviderHealth:
        try:
            self._client().list("account")
            return ProviderHealth(healthy=True, detail="ok")
        except core.XeroError as e:
            return ProviderHealth(healthy=False, detail=e.code)

    def observe(self, resource_ref: str) -> Observation:
        ref = str(resource_ref or "")
        kind, _, ident = ref.rpartition(":")
        kind = kind or "bank_transaction"
        if kind not in core.READ_ENTITIES or not core._GUID.match(ident):
            return Observation(resource_ref=resource_ref, found=False)
        try:
            raw = self._client().get(kind, ident)
        except core.XeroError:
            return Observation(resource_ref=resource_ref, found=False)
        if raw is None:
            return Observation(resource_ref=resource_ref, found=False)
        return Observation(resource_ref=resource_ref, data=self._norm(kind, raw), found=True)

    # ── execute ────────────────────────────────────────────────────────────────────────────────────────
    def _do_execute(self, capability: Capability, request: Dict[str, Any], envelope: Optional[object]) -> ProviderResult:
        name = capability.name
        try:
            if name in _READS:
                return self._read(name, _READS[name], request)
            if name == _STATUS:
                return self._status(request)
            return self._write(name, request)
        except core.XeroError as e:
            retry = e.code in ("rate_limited", "provider_unavailable", "timeout")
            return ProviderResult(ok=False, capability=name, error=f"{e.code}: {e.detail}"[:300], retryable=retry)

    def _read(self, cap: str, kind: str, request: Mapping[str, Any]) -> ProviderResult:
        cl = self._client()
        if request.get("id") not in (None, ""):
            raw = cl.get(kind, str(request["id"]))
            if raw is None:
                return ProviderResult(ok=False, capability=cap, error="object_not_found")
            f = self._norm(kind, raw)
            return ProviderResult(ok=True, capability=cap, provider_object_id=f["id"], data=f)
        where = request.get("where") or {}
        if not isinstance(where, Mapping):
            return ProviderResult(ok=False, capability=cap, error="where must be an object")
        rows = cl.list(kind, dict(where), all_pages=bool(request.get("all_pages", False)))
        items = [self._norm(kind, r) for r in rows]
        return ProviderResult(ok=True, capability=cap, data={"items": items, "count": len(items)})

    def _status(self, request: Mapping[str, Any]) -> ProviderResult:
        acc = self._need_accounts(_STATUS)
        res = core.confirm_human_reconciliation(self._client(), acc, str(request.get("bank_transaction_id", "")),
                                                confirmed_by=str(request.get("confirmed_by", "")), note=str(request.get("note", "")),
                                                clock=self._clock)
        return ProviderResult(ok=True, capability=_STATUS, provider_object_id=res["bank_transaction_id"], data=res)

    def _write(self, name: str, request: Mapping[str, Any]) -> ProviderResult:
        cl = self._client()
        if name == _BT:
            acc = self._need_accounts(name)
            plan = core.plan_from_fields(request, home_currency=acc.home_currency, txn_date=str(request.get("txn_date") or self._txn_date),
                                         contact_id=str(request.get("contact_id") or self._contact))
            res = core.post_ready_entry(cl, acc, plan)
            return ProviderResult(ok=True, capability=name, provider_object_id=res["id"],
                                  data={**res["entry"], "created": res["created"], "fingerprint": plan.fingerprint(acc)})
        if name == _PAY:
            pp = core.payment_plan_from_fields(request)
            res = core.post_payment(cl, pp)
            return ProviderResult(ok=True, capability=name, provider_object_id=res["id"],
                                  data={**res["payment"], "created": res["created"], "fingerprint": pp.fingerprint()})
        if name == _MJ:
            jp = core.journal_plan_from_fields(request)
            res = core.post_manual_journal(cl, jp)
            return ProviderResult(ok=True, capability=name, provider_object_id=res["id"],
                                  data={**res["journal"], "created": res["created"], "fingerprint": jp.fingerprint()})
        cp = core.credit_note_plan_from_fields(request)
        res = core.post_credit_note(cl, cp)
        return ProviderResult(ok=True, capability=name, provider_object_id=res["id"],
                              data={**res["credit_note"], "created": res["created"], "fingerprint": cp.fingerprint()})

    # ── plumbing ───────────────────────────────────────────────────────────────────────────────────────
    def _need_accounts(self, cap: str) -> core.Accounts:
        if self._accounts is None:
            raise core.XeroError("validation_failed", f"no account mapping configured for {cap}")
        return self._accounts

    def _norm(self, kind: str, raw: Mapping[str, Any]) -> Dict[str, Any]:
        if kind == "bank_transaction" and self._accounts is not None:
            return core.normalise_bank_transaction(raw, accounts=self._accounts)
        return core.normalise_entity(kind, raw)

    def _client(self) -> core.XeroClient:
        if self._cl is None:
            def post_form(url: str, headers: Mapping[str, str], body: bytes):
                try:
                    r = self._transport.request("POST", url, headers=headers, body=body)
                except TransportTimeout:
                    return 0, {}
                return r.status, (r.json if r.json is not None else {})

            self._tokens = core.XeroTokenManager(
                client_id=self._client_id, client_secret=lambda: str(self._resolver.resolve(self._secret_ref).get("client_secret", "")),
                store=self._store, post_form=post_form, clock=self._clock)
            rec = self._store.load() or {}
            tenant = self._tenant_cfg or str(rec.get("tenant_id", ""))
            self._cl = core.XeroClient(tokens=self._tokens, request=_seam(self._transport), tenant_id=tenant, sleep=self._sleep)
        return self._cl
