"""HubSpot authorization: three modes, one bearer per connection, and the effective identity of every call.

Why this module exists (docs/connectors/hubspot-authorization-terms.md in agentic-os): HubSpot's Marketplace rules say an app in which an AI
decides which CRM actions to take "must enforce user-level permissions ... Standard OAuth tokens are not sufficient for this purpose". An
account-level OAuth token "can view all contacts in the account and not only those owned by the authorizing user", and a service key is an
account-wide credential "not tied to an individual employee". So there are three authorization modes and they are not interchangeable:

  ``USER_LEVEL_OAUTH``  a user-level app (``isUserLevel: true``, platform version 2026.09, OAuth only). The token acts as the person who
                        authorized it: HubSpot computes the permissions from who is using the app. The default for any interactive,
                        AI-driven workflow.
  ``ACCOUNT_OAUTH``     an ordinary OAuth app. The token carries the app's scopes, not the person's permissions.
  ``SERVICE_KEY``       a static, account-wide key. Technical testing and unattended non-AI work only.

Which mode may serve which workload is POLICY and is decided by agentic-os (``hubspot_authz``), through its existing policy gate. This module
supplies the mechanics and the facts the policy needs: how the token was obtained, whose it is, and which mode it really is (the token
introspection says whether it is a user-level token; a connection whose token does not match the app's declared mode is refused and revoked).

What is here
  * authorization-code flow with PKCE (S256) and a one-shot ``state`` bound to the initiating principal;
  * refresh on the token's time-to-live (not on a 401: HubSpot's usage guidelines say a 401 is not a refresh signal), with rotation handled
    (a changed refresh token is persisted BEFORE the new access token is used);
  * revoke (``DELETE /oauth/v1/refresh-tokens/{token}``, the only documented revocation; it does NOT kill an access token that was already
    issued, so the residual window is reported) and local deletion of the credential;
  * per-principal tokens stored by reference through the existing ``SecretResolver`` (``put`` / ``resolve`` / ``delete``). The access token is
    held in memory only; the store holds the refresh token and non-secret metadata;
  * an :class:`ExecutionIdentity` on every call: the mode, the principal (the person), the agent acting for them, the portal and the HubSpot user.

What is NOT here, on purpose: any fallback. A token source serves exactly the one connection it was built for. A 401, a 403, a missing scope or a
record the user cannot see is the answer; nothing here (or in the adapter) retries with another token, an account-level token, a service key or
another user's token. ``tests/test_hubspot_oauth.py`` proves it against a stateful fake that holds all of those credentials side by side.

Nothing here prints, logs or raises a token, a code, a client secret or a verifier: errors carry a fixed code and a short reason.
"""
from __future__ import annotations

import base64
import enum
import hashlib
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ..credentials import CredentialRef, SecretResolver
from ..transport import Response, Transport, TransportTimeout

OAUTH_AUTHORIZE_URL = "https://app.hubspot.com/oauth/authorize"
OAUTH_TOKEN_URL = "https://api.hubspot.com/oauth/v3/token"                    # host as written in the official OAuth v3 guide
OAUTH_INTROSPECT_URL = "https://api.hubspot.com/oauth/v3/token/introspect"
REFRESH_TOKEN_DELETE_URL_V1 = "https://api.hubapi.com/oauth/v1/refresh-tokens/"   # DELETE; documented in the v1 guide only

#: HubSpot access tokens last 30 minutes. A refresh is made this long BEFORE the recorded expiry (clock skew, an in-flight request).
ACCESS_TOKEN_TTL_S = 1800.0
REFRESH_SKEW_S = 60.0
#: A pending authorization (the browser trip) is valid this long, once.
PENDING_TTL_S = 600.0
MAX_PENDING_PER_PRINCIPAL = 4

STATUS_ACTIVE, STATUS_NEEDS_RECONNECT, STATUS_REVOKED = "ACTIVE", "NEEDS_RECONNECT", "REVOKED"


class AuthMode(str, enum.Enum):
    USER_LEVEL_OAUTH = "USER_LEVEL_OAUTH"
    ACCOUNT_OAUTH = "ACCOUNT_OAUTH"
    SERVICE_KEY = "SERVICE_KEY"

    @property
    def is_oauth(self) -> bool:
        return self is not AuthMode.SERVICE_KEY


class HubSpotAuthError(Exception):
    """An authorization step failed. ``code`` is a fixed token (never provider text); the message never contains a credential.

    ``retryable`` is True only where the SAME credential may be tried again later (the token endpoint was unreachable). It never means "try another
    credential": there is no such path."""

    def __init__(self, code: str, message: str = "", *, retryable: bool = False) -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.reason, self.retryable = code, message, retryable


# ── identity ────────────────────────────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class ExecutionIdentity:
    """Who a HubSpot call is made as. Holds no secret: it travels into receipts, journals and cache tags.

    ``principal`` is the PERSON (the platform identity the connection belongs to); ``agent`` is the agent acting for them (``""`` when a person
    drives the call directly); ``hubspot_user_id`` is the HubSpot user the token acts as (``""`` for account-level OAuth and for a service key,
    which act as no user)."""
    mode: AuthMode
    principal: str
    tenant: str = ""
    agent: str = ""
    hub_id: str = ""
    hubspot_user_id: str = ""
    connection_id: str = ""

    def as_record(self) -> Dict[str, str]:
        return {"mode": self.mode.value, "principal": self.principal, "tenant": self.tenant, "agent": self.agent, "hub_id": self.hub_id,
                "hubspot_user_id": self.hubspot_user_id, "connection_id": self.connection_id}

    def acting_agent(self, agent: str) -> "ExecutionIdentity":
        from dataclasses import replace  # noqa: PLC0415
        return replace(self, agent=agent)


@dataclass(frozen=True)
class HubSpotConnection:
    """A connection as the platform sees it: ids, scopes and status. No token."""
    connection_id: str
    ref: CredentialRef
    mode: AuthMode
    principal: str
    tenant: str
    hub_id: str
    hubspot_user_id: str
    scopes: Tuple[str, ...]
    status: str = STATUS_ACTIVE

    def identity(self, *, agent: str = "") -> ExecutionIdentity:
        return ExecutionIdentity(self.mode, self.principal, self.tenant, agent, self.hub_id, self.hubspot_user_id, self.connection_id)


# ── PKCE and state (RFC 7636 S256; the harness uses the same functions) ───────────────────────────────────────
def new_code_verifier(nbytes: int = 48) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).rstrip(b"=").decode("ascii")


def code_challenge_s256(verifier: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9\-._~]{43,128}", verifier):
        raise ValueError("code_verifier must be 43-128 unreserved characters")
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


# ── app configuration ───────────────────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class HubSpotAppConfig:
    """One HubSpot OAuth app. A user-level app cannot be converted from an account-level one, so they are two apps with two client ids."""
    mode: AuthMode
    client_id: str
    client_secret_ref: CredentialRef
    redirect_uri: str
    scopes: Tuple[str, ...]
    optional_scopes: Tuple[str, ...] = ()
    #: when set, a token for any other portal is refused and its refresh token deleted (the qualification guard for a developer test account)
    expected_hub_id: str = ""

    def __post_init__(self) -> None:
        if not self.mode.is_oauth:
            raise ValueError("a HubSpot OAuth app is USER_LEVEL_OAUTH or ACCOUNT_OAUTH; a service key has no app")
        if not self.client_id or not self.client_secret_ref or not self.scopes:
            raise ValueError("an OAuth app needs a client id, a client secret reference and its required scopes")
        p = urllib.parse.urlsplit(self.redirect_uri)
        local = p.scheme == "http" and p.hostname == "localhost"
        if not (p.scheme == "https" or local) or p.query or p.fragment:
            raise ValueError("the redirect URI must be https (http://localhost is allowed for testing), with no query or fragment")


@dataclass(frozen=True)
class AuthorizationRequest:
    """What the caller sends the browser to. ``url`` carries no secret (client id, redirect, scopes, state, the PKCE challenge)."""
    url: str
    state: str
    expires_at: float


@dataclass
class _Pending:
    principal: str
    tenant: str
    verifier: str = field(repr=False)
    created: float
    redirect_uri: str


@dataclass(frozen=True)
class RevocationResult:
    """The outcome of deleting a refresh token. ``revoked``: HubSpot deleted it. ``already_invalid``: HubSpot did not know it (deleted before, or expired).
    ``unavailable``: no usable answer; the token may still be live and the caller must retry. ``refused``: HubSpot rejected the call."""
    state: str
    http_status: int = 0
    #: epoch seconds until which an access token issued BEFORE the revocation may still be accepted (HubSpot does not revoke those); 0 = none issued
    residual_access_until: float = 0.0

    @property
    def done(self) -> bool:
        return self.state in ("revoked", "already_invalid")


# ── the OAuth client ────────────────────────────────────────────────────────────────────────────────────────
class HubSpotOAuthClient:
    """Authorization-code + PKCE, refresh, introspection and revocation for ONE app (one mode), with per-principal storage by reference.

    ``resolver`` is the platform's secret resolver. It must support ``put`` (a rotated or first refresh token must be persisted somewhere) and,
    for disconnect, ``delete``. The access token never reaches it."""

    def __init__(self, config: HubSpotAppConfig, *, resolver: SecretResolver, transport: Transport, clock: Callable[[], float] = time.time,
                 ref_prefix: str = "hubspot:oauth") -> None:
        self.config = config
        self._resolver, self._transport, self._clock = resolver, transport, clock
        self._prefix = ref_prefix
        self._pending: Dict[str, _Pending] = {}
        self._access: Dict[CredentialRef, Tuple[str, float]] = {}        # ref -> (access token, expires_at): memory only
        self._locks: Dict[CredentialRef, threading.RLock] = {}
        self._lock = threading.RLock()

    # ── step 1: the consent link ────────────────────────────────────────────────────────────────────────────
    def begin(self, principal: str, *, tenant: str = "") -> AuthorizationRequest:
        """Start a connect for ``principal`` (the authenticated person). One-shot state, bound to them; the verifier stays here."""
        if not principal:
            raise HubSpotAuthError("principal_required", "a connection belongs to an authenticated person")
        now = self._clock()
        with self._lock:
            self._expire(now)
            if sum(1 for p in self._pending.values() if p.principal == principal) >= MAX_PENDING_PER_PRINCIPAL:
                raise HubSpotAuthError("too_many_pending", "too many pending connects for this person; finish or wait")
            state, verifier = secrets.token_urlsafe(24), new_code_verifier()
            self._pending[state] = _Pending(principal, tenant, verifier, now, self.config.redirect_uri)
        params = {"client_id": self.config.client_id, "redirect_uri": self.config.redirect_uri, "scope": " ".join(self.config.scopes),
                  "state": state, "code_challenge": code_challenge_s256(verifier), "code_challenge_method": "S256"}
        if self.config.optional_scopes:
            params["optional_scope"] = " ".join(self.config.optional_scopes)
        url = OAUTH_AUTHORIZE_URL + "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return AuthorizationRequest(url, state, now + PENDING_TTL_S)

    def _expire(self, now: float) -> None:
        for s in [k for k, p in self._pending.items() if now - p.created > PENDING_TTL_S]:
            self._pending.pop(s, None)

    # ── step 2: the callback ────────────────────────────────────────────────────────────────────────────────
    def complete(self, code: str, state: str, *, principal: str, tenant: Optional[str] = None) -> HubSpotConnection:
        """Exchange the code (with the PKCE verifier), find out whose token it is and what kind, and store the refresh token under a ref bound to that
        person. ``principal`` is the person the CALLBACK is authenticated as and is required: it must equal the person who began the connect, otherwise
        a state that was handed to someone else (login CSRF) would attach that person's HubSpot grant to the initiator's identity. ``tenant``, when
        given, must equal the tenant the connect was begun in."""
        now = self._clock()
        with self._lock:
            self._expire(now)
            pending = self._pending.pop(state, None)          # one-shot: a replayed state finds nothing
        if pending is None:
            raise HubSpotAuthError("state_invalid", "unknown, expired or already used state")
        if not principal:
            raise HubSpotAuthError("principal_required", "the callback must be authenticated as the person who began the connect")
        if principal != pending.principal:
            raise HubSpotAuthError("state_principal_mismatch", "this connect was begun by someone else")
        if tenant is not None and tenant != pending.tenant:
            raise HubSpotAuthError("state_tenant_mismatch", "this connect was begun in another tenant")
        if not code:
            raise HubSpotAuthError("code_missing", "the redirect carried no authorization code")
        grant = self._token_call({"grant_type": "authorization_code", "code": code, "redirect_uri": pending.redirect_uri,
                                  "code_verifier": pending.verifier})
        access, refresh = grant["access_token"], grant.get("refresh_token", "")
        if not refresh:
            raise HubSpotAuthError("no_refresh_token", "the token response carried no refresh token")
        try:
            info = self._introspect(access)
        except HubSpotAuthError:
            self._delete_refresh_token(refresh)               # a grant we cannot identify is not kept
            raise
        problem = self._check_install(info)
        if problem:
            self._delete_refresh_token(refresh)               # nothing is stored for a token we refuse
            raise HubSpotAuthError(problem[0], problem[1])
        hub, user = str(info.get("hub_id") or ""), str(info.get("user_id") or "")
        cid = self.connection_id(self.config.mode, pending.principal, hub, user, pending.tenant)
        ref = f"{self._prefix}:{cid}"
        expires = now + float(grant.get("expires_in") or ACCESS_TOKEN_TTL_S)
        old = self._load(ref)
        record = {"refresh_token": refresh, "principal": pending.principal, "tenant": pending.tenant, "mode": self.config.mode.value,
                  "hub_id": hub, "hubspot_user_id": user, "scopes": " ".join(sorted(info.get("scopes") or ())), "status": STATUS_ACTIVE,
                  "access_expires_at": repr(expires), "connection_id": cid, "client_id": self.config.client_id}
        self._store(ref, record)
        with self._lock:
            self._access[ref] = (access, expires)
        if old and old.get("refresh_token") and old["refresh_token"] != refresh:
            self._delete_refresh_token(old["refresh_token"])  # a reconnect replaces the earlier grant: do not leave it live
        return self._connection(ref, record)

    @staticmethod
    def connection_id(mode: AuthMode, principal: str, hub_id: str, hubspot_user_id: str, tenant: str = "") -> str:
        """One connection per (mode, tenant, person, portal, HubSpot user): the same person's account-level and user-level connections never share a
        record, and neither do two tenants that happen to use the same principal id."""
        tpart = f"|{tenant}" if tenant else ""
        return "hsc_" + hashlib.sha256(f"{mode.value}|{principal}|{hub_id}|{hubspot_user_id}{tpart}".encode()).hexdigest()[:20]

    def _check_install(self, info: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
        """Does the token the app returned match the app's declared mode, portal and required scopes? Returns (code, reason) or None."""
        if not info.get("active"):
            return ("token_inactive", "the new access token is not active")
        signed = info.get("signed_access_token") if isinstance(info.get("signed_access_token"), Mapping) else {}
        user_level = bool(signed.get("isUserLevel"))
        if self.config.mode is AuthMode.USER_LEVEL_OAUTH and not user_level:
            return ("mode_mismatch", "this app was configured as a user-level app but the token is not user-level: refusing it, because an account-level "
                                     "token does not carry the person's permissions")
        if self.config.mode is AuthMode.ACCOUNT_OAUTH and user_level:
            return ("mode_mismatch", "this app was configured as an account-level app but the token is user-level")
        if self.config.mode is AuthMode.USER_LEVEL_OAUTH and not info.get("user_id"):
            return ("user_unknown", "a user-level token must name the user it acts as")
        hub = str(info.get("hub_id") or "")
        if self.config.expected_hub_id and hub != self.config.expected_hub_id:
            return ("portal_mismatch", f"the token is for portal {hub or '?'}, not the portal this connection is allowed for")
        missing = sorted(set(self.config.scopes) - set(info.get("scopes") or ()))
        if missing:
            return ("scope_missing", "the grant lacks required scopes: " + ", ".join(missing))
        return None

    # ── tokens ──────────────────────────────────────────────────────────────────────────────────────────────
    def access_token(self, ref: CredentialRef, principal: str, tenant: Optional[str] = None) -> str:
        """A bearer for THIS connection's person. Refreshes on the recorded time-to-live, never on a 401. Refuses a connection that is not
        ``principal``'s, one that needs reconnecting, and one that was revoked. There is no other credential to fall back to."""
        with self._ref_lock(ref):
            rec = self._load(ref)
            self._bind(rec, ref, principal, tenant)
            if rec.get("status") != STATUS_ACTIVE:
                raise HubSpotAuthError("connection_not_active", f"the connection is {str(rec.get('status') or 'unknown').lower()}: reconnect")
            now = self._clock()
            cached = self._access.get(ref)
            if cached and cached[1] - REFRESH_SKEW_S > now:
                return cached[0]
            return self._refresh(ref, rec, now)

    def _refresh(self, ref: CredentialRef, rec: Dict[str, str], now: float) -> str:
        try:
            grant = self._token_call({"grant_type": "refresh_token", "refresh_token": rec["refresh_token"]})
        except HubSpotAuthError as e:
            if e.code == "grant_rejected":                    # BAD_REFRESH_TOKEN: revoked, expired or uninstalled. Final until the person reconnects
                rec["status"] = STATUS_NEEDS_RECONNECT
                self._store(ref, rec)
                with self._lock:
                    self._access.pop(ref, None)
                raise HubSpotAuthError("refresh_rejected", "the refresh token is no longer valid: the person must reconnect") from None
            raise
        rotated = grant.get("refresh_token") or ""
        if rotated and rotated != rec["refresh_token"]:
            rec["refresh_token"] = rotated                    # persist BEFORE the new access token is used: the old one may already be dead
        expires = now + float(grant.get("expires_in") or ACCESS_TOKEN_TTL_S)
        rec["access_expires_at"] = repr(expires)
        self._store(ref, rec)
        with self._lock:
            self._access[ref] = (grant["access_token"], expires)
        return grant["access_token"]

    # ── revocation ──────────────────────────────────────────────────────────────────────────────────────────
    def revoke(self, ref: CredentialRef, principal: str, tenant: Optional[str] = None) -> RevocationResult:
        """Delete the refresh token at HubSpot and drop the access token locally. HubSpot does NOT invalidate an access token it already issued, so
        ``residual_access_until`` says how long one could still be accepted (the recorded expiry of the last one). Idempotent: a refresh token HubSpot
        no longer knows is ``already_invalid``. The stored credential is NOT deleted here (the lifecycle does that after it has recorded this step)."""
        with self._ref_lock(ref):
            rec = self._load(ref)
            self._bind(rec, ref, principal, tenant)
            residual = self._residual(ref, rec)
            token = rec.get("refresh_token", "")
            with self._lock:
                self._access.pop(ref, None)                  # no further call is made with the cached access token
            if not token:
                return RevocationResult("already_invalid", 0, residual)
            result = self._delete_refresh_token(token)
            if result.done:
                rec["status"] = STATUS_REVOKED
                rec["refresh_token"] = ""
                self._store(ref, rec)
            return RevocationResult(result.state, result.http_status, residual)

    def _residual(self, ref: CredentialRef, rec: Mapping[str, str]) -> float:
        cached = self._access.get(ref)
        exp = cached[1] if cached else _num(rec.get("access_expires_at", ""))
        return exp if exp > self._clock() else 0.0

    def credential_present(self, ref: CredentialRef) -> bool:
        """Is anything stored under ``ref``? (A verification question: it reads the record's existence, never returns it.)"""
        return bool(self._load(ref))

    def known_secrets(self, ref: CredentialRef) -> Tuple[str, ...]:
        """The in-memory access token and the stored refresh token of this connection (for redaction only; never refreshes)."""
        cached = self._access.get(ref)
        rec = self._load(ref)
        return tuple(x for x in ((cached[0] if cached else ""), rec.get("refresh_token", "")) if x)

    def delete_credential(self, ref: CredentialRef, principal: str, tenant: Optional[str] = None) -> bool:
        """Remove the stored credential (refresh token and metadata) and the in-memory access token. Returns True when nothing remains."""
        with self._ref_lock(ref):
            rec = self._load(ref)
            if rec:
                self._bind(rec, ref, principal, tenant)
            with self._lock:
                self._access.pop(ref, None)
            deleter = getattr(self._resolver, "delete", None)
            if not callable(deleter):
                raise HubSpotAuthError("store_cannot_delete", "this credential store cannot delete a credential")
            deleter(ref)
            return self._load(ref) == {}

    def _delete_refresh_token(self, token: str) -> RevocationResult:
        url = REFRESH_TOKEN_DELETE_URL_V1 + urllib.parse.quote(token, safe="")
        try:
            resp = self._transport.request("DELETE", url, headers={"Accept": "application/json"})
        except TransportTimeout:
            return RevocationResult("unavailable", 0)
        if 200 <= resp.status < 300:
            return RevocationResult("revoked", resp.status)
        if resp.status in (400, 404):
            return RevocationResult("already_invalid", resp.status)
        if resp.status >= 500 or resp.status == 429:
            return RevocationResult("unavailable", resp.status)
        return RevocationResult("refused", resp.status)

    # ── internals ───────────────────────────────────────────────────────────────────────────────────────────
    def _ref_lock(self, ref: CredentialRef) -> threading.RLock:
        with self._lock:
            return self._locks.setdefault(ref, threading.RLock())

    def _load(self, ref: CredentialRef) -> Dict[str, str]:
        try:
            return {k: str(v) for k, v in dict(self._resolver.resolve(ref)).items()}
        except KeyError:
            return {}

    def _store(self, ref: CredentialRef, record: Mapping[str, str]) -> None:
        put = getattr(self._resolver, "put", None)
        if not callable(put):
            raise HubSpotAuthError("store_cannot_persist", "this credential store cannot persist a refresh token: refusing to connect")
        put(ref, dict(record))

    def _bind(self, rec: Mapping[str, str], ref: CredentialRef, principal: str, tenant: Optional[str] = None) -> None:
        """The record must be this person's, in this app's mode (and, when the caller names one, this tenant's). A ref alone never grants access to
        someone else's token."""
        if not rec:
            raise HubSpotAuthError("connection_unknown", "no such connection")
        if not principal or rec.get("principal") != principal:
            raise HubSpotAuthError("connection_not_yours", "this connection belongs to another principal")
        if tenant is not None and rec.get("tenant", "") != tenant:
            raise HubSpotAuthError("connection_not_yours", "this connection belongs to another tenant")
        if rec.get("mode") != self.config.mode.value:
            raise HubSpotAuthError("mode_mismatch", "this connection was made under a different authorization mode")

    def _connection(self, ref: CredentialRef, rec: Mapping[str, str]) -> HubSpotConnection:
        return HubSpotConnection(connection_id=rec["connection_id"], ref=ref, mode=AuthMode(rec["mode"]), principal=rec["principal"],
                                 tenant=rec.get("tenant", ""), hub_id=rec.get("hub_id", ""), hubspot_user_id=rec.get("hubspot_user_id", ""),
                                 scopes=tuple((rec.get("scopes") or "").split()), status=rec.get("status", STATUS_ACTIVE))

    def connection(self, ref: CredentialRef, principal: str, tenant: Optional[str] = None) -> HubSpotConnection:
        rec = self._load(ref)
        self._bind(rec, ref, principal, tenant)
        return self._connection(ref, rec)

    def _secret(self) -> str:
        return str(self._resolver.resolve(self.config.client_secret_ref).get("client_secret", ""))

    def _post_form(self, url: str, form: Mapping[str, str]) -> Response:
        secret = self._secret()
        full = {"client_id": self.config.client_id, "client_secret": secret, **form}
        try:
            return self._transport.request("POST", url, headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                                           body=urllib.parse.urlencode(full).encode("utf-8"))
        except TransportTimeout:
            return Response(599, text="timeout")

    def _token_call(self, form: Mapping[str, str]) -> Dict[str, Any]:
        resp = self._post_form(OAUTH_TOKEN_URL, form)
        data = resp.json if isinstance(resp.json, dict) else {}
        if resp.status >= 500 or resp.status in (408, 429):          # rate-limited or unreachable: the SAME grant may be tried again; it is not a rejection of it
            raise HubSpotAuthError("token_endpoint_unavailable", f"HubSpot's token endpoint did not answer usably (HTTP {resp.status})", retryable=True)
        if resp.status >= 400 or data.get("error"):
            # 400 invalid_grant / BAD_REFRESH_TOKEN / BAD_AUTH_CODE: a rejection of this grant, final for it
            raise HubSpotAuthError("grant_rejected", f"HubSpot rejected the grant (HTTP {resp.status}, {_slug(data.get('error') or data.get('status'))})")
        if not isinstance(data.get("access_token"), str) or not data["access_token"]:
            raise HubSpotAuthError("no_access_token", "the token response carried no access token")
        return data

    def _introspect(self, access_token: str) -> Dict[str, Any]:
        resp = self._post_form(OAUTH_INTROSPECT_URL, {"token_type_hint": "access_token", "access_token": access_token})
        if resp.status != 200 or not isinstance(resp.json, dict):
            raise HubSpotAuthError("introspection_failed", f"the new token could not be introspected (HTTP {resp.status}): refusing to store it")
        return dict(resp.json)


def _num(v: str) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _slug(v: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "", str(v or "unknown"))[:40] or "unknown"


# ── what the adapter holds ──────────────────────────────────────────────────────────────────────────────────
class HubSpotAuth:
    """The one credential a :class:`~.hubspot.HubSpotAdapter` call is made with, and the identity it is made as. Built per connection. Has no list of
    alternatives and no way to ask for another: ``bearer()`` returns this connection's token or raises."""

    def __init__(self, identity: ExecutionIdentity, bearer: Callable[[], str], known: Optional[Callable[[], Tuple[str, ...]]] = None) -> None:
        self.identity = identity
        self._bearer = bearer
        self._known = known

    def known_secrets(self) -> Tuple[str, ...]:
        """The credential strings this authorization currently holds in memory, for redaction. Never makes a network call (it does not refresh)."""
        try:
            return tuple(x for x in (self._known() if self._known else ()) if x)
        except Exception:  # noqa: BLE001
            return ()

    @property
    def mode(self) -> AuthMode:
        return self.identity.mode

    def bearer(self) -> str:
        return self._bearer()

    # ── constructors ────────────────────────────────────────────────────────────────────────────────────────
    @classmethod
    def oauth(cls, client: HubSpotOAuthClient, connection: HubSpotConnection, *, agent: str = "") -> "HubSpotAuth":
        if connection.mode is not client.config.mode:
            raise HubSpotAuthError("mode_mismatch", "the connection and the OAuth client are different modes")
        ref, principal, tenant = connection.ref, connection.principal, connection.tenant
        return cls(connection.identity(agent=agent), lambda: client.access_token(ref, principal, tenant), lambda: client.known_secrets(ref))

    @classmethod
    def service_key(cls, resolver: SecretResolver, ref: CredentialRef, *, principal: str = "", tenant: str = "", hub_id: str = "", agent: str = "",
                    ) -> "HubSpotAuth":
        """A static key. ``principal`` is whoever the platform attributes the key's use to (an operator, a service). It acts as no HubSpot user."""
        def bearer() -> str:
            try:
                mat = resolver.resolve(ref)
            except KeyError:
                mat = {}
            token = mat.get("api_key") or mat.get("access_token") or ""
            if not token:
                raise HubSpotAuthError("key_missing", "the service key is not available")
            return token
        def known() -> Tuple[str, ...]:
            try:
                mat = resolver.resolve(ref)
            except KeyError:
                return ()
            return tuple(v for v in (mat.get("api_key"), mat.get("access_token")) if v)
        cid = "hsk_" + hashlib.sha256(f"{ref}".encode()).hexdigest()[:20]
        return cls(ExecutionIdentity(AuthMode.SERVICE_KEY, principal, tenant, agent, hub_id, "", cid), bearer, known)


__all__ = ["AuthMode", "HubSpotAuthError", "ExecutionIdentity", "HubSpotConnection", "HubSpotAppConfig", "AuthorizationRequest", "RevocationResult",
           "HubSpotOAuthClient", "HubSpotAuth", "new_code_verifier", "code_challenge_s256", "ACCESS_TOKEN_TTL_S", "STATUS_ACTIVE",
           "STATUS_NEEDS_RECONNECT", "STATUS_REVOKED"]
