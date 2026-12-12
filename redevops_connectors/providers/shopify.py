"""Shopify — READ-ONLY payout and balance-transaction detail for reconciliation (storefront payout -> processor/ledger).

Auth is a per-shop access token sent as ``X-Shopify-Access-Token`` to the shop's own Admin GraphQL endpoint
(``https://<shop>.myshopify.com/admin/api/<version>/graphql.json``). The token comes from either route, and the adapter does not care
which: the authorization-code grant (:class:`ShopifyOAuthFlow` for the existing connect flow, :func:`verify_callback` for the
signed redirect) or an access token that a single-merchant custom app already holds (stored behind a ``CredentialRef`` with
material ``{"access_token": "...", "shop": "<name>.myshopify.com"}``).

Capabilities (all tier 1, ``write=False``; there is no write capability and no code path that could send a mutation):
  * ``billing.payout.read``              — one payout by ``spo_<id>`` (``payout_id``) or the payouts of the shop, cursor-paginated.
  * ``billing.balance_transaction.list`` — the balance transactions of ONE payout, paginated to completion and normalised into the
    reconciliation engine's lines (charge / fee / refund / dispute / adjustment, integer minor units; anything not understood is an
    ``unknown`` line so a reconciler fails closed), with Shopify's own payout summary as an independent cross-check.
  * ``billing.dispute.read``             — disputes (needs the optional ``read_shopify_payments_disputes`` scope).

Contract-tested against SYNTHETIC fixtures only. Shopify cannot generate payouts on a development store, so no payout path of this
adapter has been exercised against Shopify: see docs/SHOPIFY_PAYOUTS_INTEGRATION.md in agentic-os for the evidence and for what a
real merchant store would have to confirm. Normalisation, pagination and rate-limit handling are shared with agentic-os through
:mod:`.shopify_payments_core` (byte-identical, sha256-pinned in both repositories).
"""
from __future__ import annotations

import hashlib
import hmac
import time
import urllib.parse
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ..adapter import (
    BaseAdapter,
    Capability,
    ConnectionState,
    Observation,
    ProviderHealth,
    ProviderResult,
)
from ..credentials import CredentialRef, redact
from ..oauth import OAuth2Config, OAuthError, OAuthFlow, TokenGrant
from ..transport import RedirectNotFollowed, TransportTimeout
from . import shopify_payments_core as core

#: scopes asked for on the consent screen: read-only, no orders, no customers (no protected customer data)
SHOPIFY_SCOPES: Tuple[str, ...] = core.REQUIRED_SCOPES + core.OPTIONAL_SCOPES


def shopify_oauth_config(*, shop: str, client_id: str, redirect_uri: str, client_secret_ref: CredentialRef = "shopify:client",
                         scopes: Tuple[str, ...] = core.REQUIRED_SCOPES) -> OAuth2Config:
    """The authorization-code configuration for ONE shop (Shopify's endpoints are per shop). DOC: ``scope`` is comma-separated, so
    the scopes travel as one comma-joined element (the flow joins elements with a space)."""
    host = core.valid_shop(shop)
    bad = [s for s in scopes if not s.startswith("read_")]
    if bad:
        raise ValueError(f"this connector requests read scopes only: {bad}")
    return OAuth2Config(provider="shopify", authorize_url=f"https://{host}/admin/oauth/authorize",
                        token_url=f"https://{host}/admin/oauth/access_token", client_id=client_id,
                        client_secret_ref=client_secret_ref, scopes=(",".join(scopes),), redirect_uri=redirect_uri)


@dataclass
class ShopifyOAuthFlow(OAuthFlow):
    """:class:`OAuthFlow` with Shopify's differences: new apps take EXPIRING offline tokens (DOC: ``expiring=1``; the answer then
    carries ``refresh_token`` and ``expires_in``), the answer's ``scope`` is comma-separated, and the grant is tied to the shop."""

    def exchange_code(self, code: str, *, now: Optional[float] = None) -> TokenGrant:
        secret = self.resolver.resolve(self.config.client_secret_ref).get("client_secret", "")
        grant = self._token_call({"code": code, "client_id": self.config.client_id, "client_secret": secret, "expiring": "1"}, now=now)
        return self._shop_grant(grant)

    def refresh(self, refresh_token: str, *, now: Optional[float] = None) -> TokenGrant:
        return self._shop_grant(super().refresh(refresh_token, now=now))

    def _shop_grant(self, grant: TokenGrant) -> TokenGrant:
        scopes = tuple(s for part in grant.scopes for s in part.split(",") if s)
        host = urllib.parse.urlsplit(self.config.token_url).hostname or ""
        return replace(grant, scopes=scopes, account_ref=host)


def verify_callback(params: Mapping[str, str], *, client_secret: str, expected_state: str, expected_shop: str = "",
                    now: Optional[float] = None, max_age: float = 600.0) -> str:
    """Validate the redirect Shopify sends back (DOC, authorization code grant): ``state`` equals the stored nonce, ``hmac`` is the
    HMAC-SHA256 (hex) of the other parameters sorted by key and joined as ``key=value`` with ``&``, and ``shop`` matches the anchored
    ``*.myshopify.com`` pattern. Returns the shop host or raises :class:`OAuthError`. Compare is constant time. ``timestamp`` older
    than ``max_age`` seconds is refused (replay). ``&`` and ``%`` inside a key or value are percent-encoded before signing, as Shopify's
    own examples do."""
    got = str(params.get("hmac", ""))
    if not got or not client_secret:
        raise OAuthError("shopify callback: no signature")
    if not expected_state or not hmac.compare_digest(str(params.get("state", "")), expected_state):
        raise OAuthError("shopify callback: state mismatch")
    try:
        shop = core.valid_shop(params.get("shop"))
    except core.ShopifyShapeError:
        raise OAuthError("shopify callback: shop is not a myshopify.com host") from None
    if expected_shop and shop != core.valid_shop(expected_shop):
        raise OAuthError("shopify callback: shop is not the one the connect was started for")

    def esc(x: str) -> str:
        return str(x).replace("%", "%25").replace("&", "%26")
    message = "&".join(f"{esc(k)}={esc(v)}" for k, v in sorted((k, v) for k, v in params.items() if k != "hmac"))
    want = hmac.new(client_secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, got.lower()):
        raise OAuthError("shopify callback: signature does not verify")
    try:
        ts = float(params.get("timestamp", ""))
    except ValueError:
        raise OAuthError("shopify callback: no timestamp") from None
    if abs((now if now is not None else time.time()) - ts) > max_age:
        raise OAuthError("shopify callback: timestamp outside the allowed window")
    return shop


class ShopifyAdapter(BaseAdapter):
    provider = "shopify"

    def __init__(self, *, transport, resolver, credential_ref: CredentialRef = "", shop: str = "",
                 api_version: str = core.API_VERSION, sleep: Callable[[float], None] = time.sleep) -> None:
        super().__init__(transport=transport, resolver=resolver, credential_ref=credential_ref)
        self._shop_cfg = shop
        self._version = api_version
        self._gql = core.GraphQLClient(self._send, sleep=sleep)
        self._ref_override = ""

    def capabilities(self) -> Tuple[Capability, ...]:
        return (
            Capability("billing.payout.read", tier=1, write=False),
            Capability("billing.balance_transaction.list", tier=1, write=False),
            Capability("billing.dispute.read", tier=1, write=False),
        )

    # ── transport: every request is one of core.QUERIES, POSTed to the validated shop host ──────────────
    def _scrub(self, text: Any) -> str:
        """Error text with every credential value removed (a server may echo what it was sent)."""
        try:
            secrets = tuple(self._material(self._ref_override).values())
        except Exception:                               # noqa: BLE001 - no material means nothing to scrub
            secrets = ()
        return redact(core.clean_text(text, 400), secrets)

    def _send(self, body: bytes):
        mat = self._material(self._ref_override)
        try:
            url = core.endpoint(self._shop_cfg or mat.get("shop", ""), self._version)
        except core.ShopifyShapeError as e:             # nothing is sent: the token never goes to a host that is not a myshopify.com shop
            raise core.ShopifyApiError("unsupported", core.clean_text(e)) from None
        headers = {"X-Shopify-Access-Token": mat.get("access_token", ""), "Content-Type": "application/json",
                   "Accept": "application/json"}
        try:
            resp = self._transport.request("POST", url, headers=headers, body=body)
        except TransportTimeout:
            raise TimeoutError(url) from None
        except RedirectNotFollowed as e:               # a shop that moved is not followed: the token stays with this host
            return e.status, {}
        return resp.status, (resp.json or {})

    # ── connection ──────────────────────────────────────────────────────────────────────────────────────
    def connect(self, config: Mapping[str, Any], credential_ref: CredentialRef) -> ConnectionState:
        self._ref_override = credential_ref or ""
        if config.get("shop"):
            self._shop_cfg = str(config["shop"])
        try:
            data = self._gql.run("connect", allow_partial=True)
            ident = core.normalise_connect(data, self._gql.last_errors)
        except core.ShopifyApiError as e:
            return ConnectionState(provider=self.provider, connected=False, detail=self._scrub(f"{e.kind}: {e.message}"))
        except core.ShopifyShapeError as e:
            return ConnectionState(provider=self.provider, connected=False, detail=self._scrub(f"schema_changed: {e}"))
        if not ident["payments_scope"]:
            detail = "connected, but Shopify Payments scopes were not granted (re-authorise with read_shopify_payments_payouts and _accounts)"
        elif not ident["payments_account"]:
            detail = "connected; this shop has no Shopify Payments account (no payouts can exist here, as on any development store)"
        else:
            detail = "connected; Shopify Payments account visible"
        return ConnectionState(provider=self.provider, connected=True, account_ref=ident["shop"],
                               scopes=core.REQUIRED_SCOPES if ident["payments_scope"] else (), detail=detail)

    def health(self) -> ProviderHealth:
        try:
            self._gql.run("connect", allow_partial=True)
            return ProviderHealth(healthy=True, detail="ok")
        except core.ShopifyApiError as e:
            return ProviderHealth(healthy=False, detail=self._scrub(f"{e.kind}: {e.message}"))
        except core.ShopifyShapeError as e:
            return ProviderHealth(healthy=False, detail=self._scrub(f"validation_failed: {e}"))

    # ── execute (reads only) ────────────────────────────────────────────────────────────────────────────
    def _do_execute(self, capability: Capability, request: Dict[str, Any], envelope: Optional[object]) -> ProviderResult:
        try:
            if capability.name == "billing.payout.read":
                return self._payout_read(capability, request)
            if capability.name == "billing.balance_transaction.list":
                return self._balance_transactions(capability, request)
            if capability.name == "billing.dispute.read":
                return self._disputes(capability, request)
        except core.ShopifyApiError as e:
            return ProviderResult(ok=False, capability=capability.name, error=self._scrub(f"{e.kind}: {e.message}"),
                                  retryable=e.kind in ("rate_limited", "unavailable", "timeout"))
        except core.ShopifyTruncated as e:
            return ProviderResult(ok=False, capability=capability.name, error=self._scrub(f"partial_success: {e}"))
        except core.ShopifyShapeError as e:
            return ProviderResult(ok=False, capability=capability.name, error=self._scrub(f"schema_changed: {e}"))
        return ProviderResult(ok=False, capability=capability.name, error="unhandled capability")

    def _fetch_payout(self, ref: str) -> Optional[Dict[str, Any]]:
        data = self._gql.run("payout", {"id": core.payout_gid(ref)})
        node = data.get("node")
        if node is None or (isinstance(node, Mapping) and not node):
            return None
        payout = core.normalise_payout(node)
        if payout["id"] != ref:
            raise core.ShopifyShapeError("provider returned a different payout")
        return payout

    def _payout_read(self, cap: Capability, request: Mapping[str, Any]) -> ProviderResult:
        pid = str(request.get("payout_id") or request.get("id") or "")
        if pid:
            if not core.is_payout_ref(pid):
                return ProviderResult(ok=False, capability=cap.name, error="validation_failed: payout id is not an spo_<digits> reference")
            payout = self._fetch_payout(pid)
            if payout is None:
                return ProviderResult(ok=False, capability=cap.name, error="object_not_found: payout")
            return ProviderResult(ok=True, capability=cap.name, provider_object_id=pid, data=payout)
        terms = []
        if request.get("status"):
            terms.append(f"status:{request['status']}")
        if request.get("currency"):
            terms.append(f"currency:{str(request['currency']).lower()}")
        if request.get("issued_since"):
            terms.append(f"issued_at:>={request['issued_since']}")
        query = core.search_filter(*terms) if terms else None
        nodes = self._gql.connection("payouts", {"query": query}, "payouts", first=core.PAYOUT_PAGE_LIMIT,
                                     max_pages=int(request.get("max_pages", core.DEFAULT_MAX_PAGES)))
        return ProviderResult(ok=True, capability=cap.name, data={"payouts": [core.normalise_payout(n) for n in nodes]})

    def _balance_transactions(self, cap: Capability, request: Mapping[str, Any]) -> ProviderResult:
        pid = str(request.get("payout_id") or request.get("payout") or "")
        if not core.is_payout_ref(pid):
            return ProviderResult(ok=False, capability=cap.name, error="validation_failed: payout id is not an spo_<digits> reference")
        payout = self._fetch_payout(pid)
        if payout is None:
            return ProviderResult(ok=False, capability=cap.name, error="object_not_found: payout")
        if not payout["itemisable"]:
            return ProviderResult(ok=False, capability=cap.name, error=(
                f"validation_failed: payout is a {payout['transaction_type']} with status {payout['status']}: it has no bank deposit to "
                "reconcile against, so its lines are not itemised"))
        nodes = self._gql.connection("balance_transactions", {"query": core.payout_transactions_filter(pid)}, "balanceTransactions",
                                     first=core.PAGE_LIMIT, max_pages=int(request.get("max_pages", core.DEFAULT_MAX_PAGES)))
        lines = core.normalise_balance_transactions(nodes, payout_gid_expected=core.payout_gid(pid))
        if any(ln["currency"] != payout["currency"] for ln in lines):
            return ProviderResult(ok=False, capability=cap.name, error="validation_failed: payout lines are in another currency")
        totals: Dict[str, int] = {}
        for ln in lines:
            totals[ln["type"]] = totals.get(ln["type"], 0) + ln["amount"]
        return ProviderResult(ok=True, capability=cap.name, provider_object_id=pid, data={
            "payout": payout, "lines": lines, "balance_transactions": [ln["id"] for ln in lines], "totals": totals,
            "currency": payout["currency"], "summary_check": core.summary_check(payout, lines),
            "contains_test_transactions": any(ln["test"] for ln in lines)})

    def _disputes(self, cap: Capability, request: Mapping[str, Any]) -> ProviderResult:
        nodes = self._gql.connection("disputes", {"query": None}, "disputes", first=core.PAGE_LIMIT,
                                     max_pages=int(request.get("max_pages", core.DEFAULT_MAX_PAGES)))
        return ProviderResult(ok=True, capability=cap.name, data={"disputes": [core.normalise_dispute(n) for n in nodes]})

    # ── observe (re-read by the id this adapter handed out) ─────────────────────────────────────────────
    def observe(self, resource_ref: str) -> Observation:
        try:
            if core.is_payout_ref(resource_ref):
                payout = self._fetch_payout(resource_ref)
                return Observation(resource_ref=resource_ref, data=payout or {}, found=payout is not None)
            if core.is_txn_ref(resource_ref):
                data = self._gql.run("balance_transaction", {"id": core.txn_gid(resource_ref)})
                node = data.get("node")
                if not node:
                    return Observation(resource_ref=resource_ref, data={}, found=False)
                lines = core.normalise_balance_transaction(node)
                match = [ln for ln in lines if ln["id"] == resource_ref]
                return Observation(resource_ref=resource_ref, data=match[0] if match else {}, found=bool(match))
        except (core.ShopifyApiError, core.ShopifyShapeError):
            pass
        return Observation(resource_ref=resource_ref, data={}, found=False)
