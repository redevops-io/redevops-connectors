"""QuickBooks Online — accounting reads and ONE approval-gated write, via OAuth2 (Intuit Accounting API v3).

Capabilities:
  * ``accounting.invoice.read`` / ``payment`` / ``deposit`` / ``account`` / ``journal_entry`` / ``credit_memo`` /
    ``refund_receipt`` / ``customer`` (tier 1, read) — through the documented query endpoint
    (``GET /v3/company/{realm}/query``), one entity by ``{"id": …}`` or a filtered, paginated list
    (``{"where": {…}, "all_pages": true}``). Amounts come back as integer minor units.
  * ``accounting.journal_entry.create`` (tier 3, write) — a balanced clearing JournalEntry for a reconciled Stripe
    payout: Dr bank (net), Dr fees (per fee), Dr refund settlement (per refund, naming its invoice), Dr dispute hold
    (per dispute: an open ASSET item, NEVER written off), Cr clearing (gross charges). Accounting policy v1, the same one
    agentic-os's accounting contract prescribes. Idempotent (``requestid`` + a deterministic DocNumber looked up before and after), and read
    back by querying the entity. Refuses without an execution envelope (the membrane decides; this adapter executes).

Auth: OAuth2 authorization-code with **refresh-token rotation** — the refresh token changes on every refresh; the new
one is persisted through the resolver (or a supplied token store) BEFORE the new access token is used. Intuit requires
HTTP Basic client authentication at the token endpoint, so :class:`QuickBooksOAuthFlow` sends it that way. The realm id
comes back on the consent redirect (``realmId``), not in the token response; :class:`LoopbackConnect` carries it into the
grant's ``account_ref``. ``environment`` is ``sandbox`` (default) or ``production``.

All logic lives in :mod:`.quickbooks_core` (stdlib-only, byte-identical to the copy in agentic-os); this module only maps
types. Tested against synthetic fixtures and a stateful fake of Intuit's documented protocol; nothing here has been
run against a live Intuit account.
"""
from __future__ import annotations

import dataclasses
import re
import time
import urllib.parse
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ..adapter import (
    BaseAdapter, Capability, ConnectionState, Observation, ProviderHealth, ProviderResult,
)
from ..credentials import SecretResolver
from ..oauth import OAuth2Config, OAuthFlow, TokenGrant
from ..transport import Response, Transport, TransportTimeout
from . import quickbooks_core as core

QUICKBOOKS_OAUTH_SCOPES: Tuple[str, ...] = (core.SCOPE_ACCOUNTING,)

_READS = {f"accounting.{k}.read": (k, v) for k, v in core.READ_ENTITIES.items()}
_CREATE = "accounting.journal_entry.create"


def quickbooks_oauth_config(*, client_id: str, redirect_uri: str, client_secret_ref: str = "quickbooks:client") -> OAuth2Config:
    """The consent-link configuration. Intuit returns a refresh token for the accounting scope without extra params."""
    return OAuth2Config(provider="quickbooks", authorize_url=core.AUTHORIZE_URL, token_url=core.TOKEN_URL,
                        client_id=client_id, client_secret_ref=client_secret_ref, scopes=QUICKBOOKS_OAUTH_SCOPES,
                        redirect_uri=redirect_uri)


class _BasicAuth:
    """Transport wrapper: adds the Basic client-auth header to the token call."""

    def __init__(self, inner: Transport, header: str):
        self._inner, self._header = inner, header

    def request(self, method, url, *, headers=None, body=None, timeout=30.0) -> Response:
        return self._inner.request(method, url, headers={**(headers or {}), "Authorization": self._header},
                                   body=body, timeout=timeout)


@dataclasses.dataclass
class QuickBooksOAuthFlow(OAuthFlow):
    """:class:`OAuthFlow` that authenticates the client the way Intuit's token endpoint requires: HTTP Basic
    (``client_id:client_secret``), with neither in the form body."""

    def _token_call(self, form: Mapping[str, str], *, now: Optional[float]) -> TokenGrant:
        header = core.basic_auth_header(self.config.client_id, form.get("client_secret", ""))
        clean = {k: v for k, v in form.items() if k not in ("client_id", "client_secret")}
        wrapped = dataclasses.replace(self, transport=_BasicAuth(self.transport, header))
        return OAuthFlow._token_call(wrapped, clean, now=now)


class ResolverTokenStore(core.TokenStore):
    """Token record kept behind a ``CredentialRef`` in the deployment's secret resolver/broker. ``save`` needs a
    resolver that can write (``put``); a read-only one is an error, not a silent drop."""

    def __init__(self, resolver: SecretResolver, ref: str):
        self._r, self._ref = resolver, ref

    def load(self) -> Optional[Dict[str, Any]]:
        try:
            m = dict(self._r.resolve(self._ref))
        except KeyError:
            return None
        rec: Dict[str, Any] = {k: v for k, v in m.items() if k in ("access_token", "refresh_token", "realm_id")}
        if not rec.get("realm_id") and m.get("account_ref"):
            rec["realm_id"] = m["account_ref"]
        for k in ("expires_at", "refresh_expires_at"):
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
        existing = {}
        try:
            existing = dict(self._r.resolve(self._ref))
        except KeyError:
            pass
        put(self._ref, {**existing, **{k: str(v) for k, v in record.items()}, "api_key": str(record.get("access_token", ""))})


class QuickBooksAdapter(BaseAdapter):
    provider = "quickbooks"

    def __init__(self, *, transport: Transport, resolver: SecretResolver, credential_ref: str = "quickbooks:token",
                 client_id: str = "", client_secret_ref: str = "quickbooks:client", realm_id: str = "",
                 environment: str = "sandbox", accounts: Optional[core.Accounts] = None,
                 token_store: Optional[core.TokenStore] = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, txn_date: str = "") -> None:
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._client_id, self._secret_ref = client_id, client_secret_ref
        self._realm_cfg, self._env, self._accounts, self._txn_date = realm_id, environment, accounts, txn_date
        self._store = token_store or ResolverTokenStore(resolver, credential_ref)
        self._clock, self._sleep = clock, sleep
        self._tokens: Optional[core.QuickBooksTokenManager] = None
        self._cl: Optional[core.QuickBooksClient] = None

    # ── surface ────────────────────────────────────────────────────────────────────────────────────────
    def capabilities(self) -> Tuple[Capability, ...]:
        reads = tuple(Capability(name, tier=1, write=False) for name in _READS)
        return reads + (Capability(_CREATE, tier=3, write=True),)

    def connect(self, config: Mapping[str, Any], credential_ref: str) -> ConnectionState:
        try:
            cl = self._client()
            cl.query("Account", max_results=1)
        except core.QboError as e:
            return ConnectionState(provider=self.provider, connected=False, detail=e.code)
        return ConnectionState(provider=self.provider, connected=True, account_ref=cl.realm_id, detail=cl.environment)

    def health(self) -> ProviderHealth:
        try:
            self._client().query("Account", max_results=1)
            return ProviderHealth(healthy=True, detail="ok")
        except core.QboError as e:
            return ProviderHealth(healthy=False, detail=e.code)

    def observe(self, resource_ref: str) -> Observation:
        ref = str(resource_ref or "")
        entity, _, ident = ref.rpartition(":")
        entity = entity or "JournalEntry"
        if entity not in core.READ_ENTITIES.values() or not re.match(r"^\d{1,20}$", ident):
            return Observation(resource_ref=resource_ref, found=False)
        try:
            raw = self._client().get_by_id(entity, ident)
        except core.QboError:
            return Observation(resource_ref=resource_ref, found=False)
        if raw is None:
            return Observation(resource_ref=resource_ref, found=False)
        return Observation(resource_ref=resource_ref, data=self._norm(entity, raw), found=True)

    # ── execute ────────────────────────────────────────────────────────────────────────────────────────
    def _do_execute(self, capability: Capability, request: Dict[str, Any], envelope: Optional[object]) -> ProviderResult:
        try:
            if capability.name in _READS:
                return self._read(capability.name, request)
            if capability.name == _CREATE:
                return self._create(request)
        except core.QboError as e:
            retry = e.code in ("rate_limited", "provider_unavailable", "timeout")
            return ProviderResult(ok=False, capability=capability.name, error=f"{e.code}: {e.detail}"[:300], retryable=retry)
        return ProviderResult(ok=False, capability=capability.name, error="unhandled capability")

    def _read(self, cap: str, request: Mapping[str, Any]) -> ProviderResult:
        _, entity = _READS[cap]
        cl = self._client()
        if request.get("id") not in (None, ""):
            raw = cl.get_by_id(entity, str(request["id"]))
            if raw is None:
                return ProviderResult(ok=False, capability=cap, error="object_not_found")
            f = self._norm(entity, raw)
            return ProviderResult(ok=True, capability=cap, provider_object_id=f["id"], data=f)
        where = request.get("where") or {}
        if not isinstance(where, Mapping):
            return ProviderResult(ok=False, capability=cap, error="where must be an object")
        rows = cl.query(entity, dict(where), max_results=int(request.get("max_results", core.DEFAULT_PAGE)),
                        all_pages=bool(request.get("all_pages", False)))
        items = [self._norm(entity, r) for r in rows]
        return ProviderResult(ok=True, capability=cap, data={"items": items, "count": len(items)})

    def _create(self, request: Mapping[str, Any]) -> ProviderResult:
        if self._accounts is None:
            return ProviderResult(ok=False, capability=_CREATE, error="validation_failed: no account mapping configured")
        plan = core.plan_from_fields(request, home_currency=self._accounts.home_currency,
                                     txn_date=str(request.get("txn_date") or self._txn_date))
        res = core.post_clearing_entry(self._client(), self._accounts, plan)
        data = {**res["entry"], "created": res["created"], "fingerprint": plan.fingerprint()}
        return ProviderResult(ok=True, capability=_CREATE, provider_object_id=res["id"], data=data)

    # ── plumbing ───────────────────────────────────────────────────────────────────────────────────────
    def _norm(self, entity: str, raw: Mapping[str, Any]) -> Dict[str, Any]:
        if entity == "JournalEntry" and self._accounts is not None:
            return core.normalise_journal_entry(raw, accounts=self._accounts)
        return core.normalise_entity(entity, raw)

    def _request(self) -> core.Request:
        t = self._transport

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
            return resp.status, data
        return request

    def _client(self) -> core.QuickBooksClient:
        if self._cl is None:
            req = self._request()

            def post_form(url: str, headers: Mapping[str, str], body: bytes):
                try:
                    r = self._transport.request("POST", url, headers=headers, body=body)
                except TransportTimeout:
                    return 0, {}
                return r.status, (r.json if r.json is not None else {})

            client_id = self._client_id
            self._tokens = core.QuickBooksTokenManager(
                client_id=client_id,
                client_secret=lambda: str(self._resolver.resolve(self._secret_ref).get("client_secret", "")),
                store=self._store, post_form=post_form, clock=self._clock)
            rec = self._store.load() or {}
            realm = self._realm_cfg or str(rec.get("realm_id", ""))
            self._cl = core.QuickBooksClient(tokens=self._tokens, request=req, realm_id=realm, environment=self._env,
                                             sleep=self._sleep)
        return self._cl
