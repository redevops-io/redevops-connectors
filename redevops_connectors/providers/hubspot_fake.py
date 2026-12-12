"""A stateful FAKE of the parts of HubSpot the authorization work touches. For tests and offline development only: nothing here is HubSpot.

It models, from HubSpot's public documentation (read 2026-12-12), what the authorization tests need and nothing else:

  * two kinds of app, account-level and user-level (``isUserLevel``), each with a client id and secret;
  * the authorization-code grant with PKCE (S256), single-use codes, 30-minute access tokens, refresh (optionally rotating the refresh token),
    introspection (``active``, ``hub_id``, ``user_id``, ``scopes``, ``signed_access_token.isUserLevel``) and the v1 refresh-token DELETE, which
    does NOT invalidate an access token that was already issued;
  * users with different CRM record access: a user sees ALL deals or only the deals THEY OWN. A user-level token sees what its user sees; an
    account-level token and a service key see every deal in the portal ("the resulting access token can view all contacts in the account");
  * scope enforcement (403 ``MISSING_SCOPES`` with ``requiredGranularScopes``), 401 for an unknown, expired or revoked-and-expired token, and a
    403 for a record the user may not see.

What it does NOT know, and the tests must not pretend it does: how real HubSpot answers for a record outside a user's permissions on each endpoint
(403 here, configurable to 404), team-based or field-level permissions, rate limits, the properties API at user level, or anything about billing
objects. The status for "record not visible" is an ASSUMPTION; the live qualification records the real one.

Every request is logged as ``(method, path, who, status)`` where ``who`` is a label such as ``user:2:user-level-app`` or ``service_key``: never a token.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from ..transport import Response

ACCESS_TTL_S = 1800
CODE_TTL_S = 600


@dataclass
class FakeApp:
    client_id: str
    client_secret: str
    user_level: bool
    scopes: Tuple[str, ...]
    optional_scopes: Tuple[str, ...] = ()
    label: str = ""


@dataclass
class FakeUser:
    user_id: str
    visibility: str = "all"            # "all" | "owned"
    can_write: bool = True


@dataclass
class _Token:
    kind: str                          # access | refresh
    app: str                           # client id
    user_id: str
    scopes: Tuple[str, ...]
    expires_at: float = 0.0            # access tokens only
    revoked: bool = False


@dataclass
class Call:
    method: str
    path: str
    who: str
    status: int


class FakeHubSpot:
    """A ``Transport`` (``request(method, url, headers=, body=, timeout=)``) plus the setup and inspection methods a test needs."""

    def __init__(self, *, now: Optional[Callable[[], float]] = None, portal_id: str = "4242", account_type: str = "DEVELOPER_TEST",
                 rotate_refresh_tokens: bool = False, revoke_kills_access_tokens: bool = False, not_visible_status: int = 403) -> None:
        self._now = now or (lambda: self.t)
        self.t = 1_000_000.0
        self.portal_id, self.account_type = portal_id, account_type
        self.rotate_refresh_tokens = rotate_refresh_tokens
        self.revoke_kills_access_tokens = revoke_kills_access_tokens
        self.not_visible_status = not_visible_status
        self.apps: Dict[str, FakeApp] = {}
        self.users: Dict[str, FakeUser] = {}
        self.deals: Dict[str, Dict[str, Any]] = {}
        self.service_keys: Dict[str, Tuple[str, ...]] = {}
        self.tokens: Dict[str, _Token] = {}
        self._codes: Dict[str, Dict[str, Any]] = {}
        self.calls: List[Call] = []
        self.token_requests: List[Dict[str, str]] = []          # grant_type, client label, outcome: never a token
        self.down: Set[str] = set()                              # url substrings that answer 503
        self.write_log: List[Tuple[str, str, str]] = []          # (who, deal_id, property names)

    # ── setup ───────────────────────────────────────────────────────────────────────────────────────────────
    def add_app(self, client_id: str, client_secret: str, *, user_level: bool, scopes: Tuple[str, ...], optional_scopes: Tuple[str, ...] = (),
                label: str = "") -> FakeApp:
        app = FakeApp(client_id, client_secret, user_level, tuple(scopes), tuple(optional_scopes), label or ("user-level-app" if user_level else "account-app"))
        self.apps[client_id] = app
        return app

    def add_user(self, user_id: str, *, visibility: str = "all", can_write: bool = True) -> FakeUser:
        u = FakeUser(str(user_id), visibility, can_write)
        self.users[u.user_id] = u
        return u

    def add_deal(self, deal_id: str, *, owner: str, name: str = "", amount: str = "1000.00", closed_won: bool = True, **props: str) -> None:
        self.deals[str(deal_id)] = {"id": str(deal_id), "owner": str(owner), "properties": {
            "dealname": name or f"Deal {deal_id}", "amount": amount, "hubspot_owner_id": str(owner), "hs_is_closed_won": "true" if closed_won else "false",
            "closedate": "2026-11-20T00:00:00Z", "dealstage": "closedwon", "pipeline": "default", "deal_currency_code": "USD", **props}}

    def add_service_key(self, token: str, scopes: Tuple[str, ...]) -> None:
        self.service_keys[token] = tuple(scopes)

    def advance(self, seconds: float) -> None:
        self.t += seconds

    def consent(self, client_id: str, user_id: str, query: Mapping[str, str]) -> str:
        """The browser trip: the user approves on HubSpot's own page. ``query`` is the authorize URL's query. Returns the redirect URL the browser is sent to."""
        app = self.apps[client_id]
        scopes = tuple(s for s in (query.get("scope", "") + " " + query.get("optional_scope", "")).split() if s)
        code = secrets.token_urlsafe(16)
        self._codes[code] = {"client": client_id, "user": user_id, "redirect_uri": query["redirect_uri"], "scopes": scopes,
                             "challenge": query.get("code_challenge", ""), "method": query.get("code_challenge_method", ""), "at": self._now(), "used": False}
        return query["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": query.get("state", "")})

    # ── inspection (labels, never tokens) ───────────────────────────────────────────────────────────────────
    def who_made(self, path_part: str) -> List[str]:
        return [c.who for c in self.calls if path_part in c.path]

    def crm_calls(self) -> List[Call]:
        return [c for c in self.calls if c.path.startswith("/crm/")]

    def credentials_used(self) -> Set[str]:
        return {c.who for c in self.crm_calls()}

    # ── the Transport ───────────────────────────────────────────────────────────────────────────────────────
    def request(self, method: str, url: str, *, headers: Optional[Mapping[str, str]] = None, body: Optional[bytes] = None, timeout: float = 30.0) -> Response:
        u = urllib.parse.urlsplit(url)
        path, query = u.path, dict(urllib.parse.parse_qsl(u.query))
        method = method.upper()
        who = "anonymous"
        try:
            if any(s in url for s in self.down):
                resp = Response(503, json={"status": "error", "message": "service unavailable"})
            elif path == "/oauth/v3/token" and method == "POST":
                resp = self._token(body)
            elif path == "/oauth/v3/token/introspect" and method == "POST":
                resp = self._introspect(body)
            elif path.startswith("/oauth/v1/refresh-tokens/") and method == "DELETE":
                resp = self._delete_refresh(urllib.parse.unquote(path.rsplit("/", 1)[1]))
            elif path.startswith("/crm/"):
                who, resp = self._crm(method, path, query, headers or {}, body)
            else:
                resp = Response(404, json={"status": "error", "message": "no such endpoint in the fake"})
        except Exception as e:  # noqa: BLE001 - a fake that raises would hide the test's point
            resp = Response(500, json={"status": "error", "message": f"fake error {type(e).__name__}"})
        self.calls.append(Call(method, path, who, resp.status))
        return resp

    # ── OAuth ───────────────────────────────────────────────────────────────────────────────────────────────
    @staticmethod
    def _form(body: Optional[bytes]) -> Dict[str, str]:
        return dict(urllib.parse.parse_qsl(body.decode("utf-8") if body else ""))

    def _bad(self, status: int, error: str, hs_status: str) -> Response:
        return Response(status, json={"status": hs_status, "error": error, "message": "rejected"})

    def _client(self, form: Mapping[str, str]) -> Optional[FakeApp]:
        app = self.apps.get(form.get("client_id", ""))
        return app if app is not None and secrets.compare_digest(app.client_secret, form.get("client_secret", "")) else None

    def _token(self, body: Optional[bytes]) -> Response:
        form = self._form(body)
        app = self._client(form)
        grant = form.get("grant_type", "")
        log = {"grant_type": grant, "client": app.label if app else "unknown"}
        self.token_requests.append(log)
        if app is None:
            log["outcome"] = "invalid_client"
            return self._bad(401, "invalid_client", "BAD_CLIENT_SECRET")
        if grant == "authorization_code":
            rec = self._codes.get(form.get("code", ""))
            if (rec is None or rec["used"] or rec["client"] != app.client_id or self._now() - rec["at"] > CODE_TTL_S
                    or rec["redirect_uri"] != form.get("redirect_uri", "")):
                log["outcome"] = "bad_code"
                return self._bad(400, "invalid_grant", "BAD_AUTH_CODE")
            rec["used"] = True                                   # single use, even when the PKCE check below fails
            if rec["challenge"]:
                v = form.get("code_verifier", "")
                import base64
                digest = base64.urlsafe_b64encode(hashlib.sha256(v.encode("ascii", "replace")).digest()).rstrip(b"=").decode()
                if not v or digest != rec["challenge"]:
                    log["outcome"] = "pkce_failed"
                    return self._bad(400, "invalid_grant", "BAD_AUTH_CODE")
            granted = tuple(s for s in rec["scopes"] if s in app.scopes or s in app.optional_scopes)
            access, refresh = self._issue(app, rec["user"], granted)
            log["outcome"] = "issued"
            return Response(200, json={"token_type": "bearer", "access_token": access, "refresh_token": refresh, "expires_in": ACCESS_TTL_S})
        if grant == "refresh_token":
            old = self.tokens.get(form.get("refresh_token", ""))
            if old is None or old.kind != "refresh" or old.revoked or old.app != app.client_id:
                log["outcome"] = "bad_refresh"
                return self._bad(400, "invalid_grant", "BAD_REFRESH_TOKEN")
            access = self._mint("access", app, old.user_id, old.scopes, self._now() + ACCESS_TTL_S)
            refresh = form["refresh_token"]
            if self.rotate_refresh_tokens:
                old.revoked = True
                refresh = self._mint("refresh", app, old.user_id, old.scopes)
            log["outcome"] = "refreshed"
            return Response(200, json={"token_type": "bearer", "access_token": access, "refresh_token": refresh, "expires_in": ACCESS_TTL_S})
        log["outcome"] = "unsupported_grant"
        return self._bad(400, "unsupported_grant_type", "BAD_GRANT_TYPE")

    def _mint(self, kind: str, app: FakeApp, user_id: str, scopes: Tuple[str, ...], expires_at: float = 0.0) -> str:
        tok = ("pat-fake-" if kind == "access" else "rt-fake-") + secrets.token_hex(12)
        self.tokens[tok] = _Token(kind, app.client_id, user_id, scopes, expires_at)
        return tok

    def _issue(self, app: FakeApp, user_id: str, scopes: Tuple[str, ...]) -> Tuple[str, str]:
        return (self._mint("access", app, user_id, scopes, self._now() + ACCESS_TTL_S), self._mint("refresh", app, user_id, scopes))

    def _introspect(self, body: Optional[bytes]) -> Response:
        form = self._form(body)
        if self._client(form) is None:
            return self._bad(401, "invalid_client", "BAD_CLIENT_SECRET")
        tok = self.tokens.get(form.get("access_token") or form.get("refresh_token") or "")
        if tok is None or self._expired(tok) or (tok.revoked and tok.kind == "refresh"):
            return Response(200, json={"active": False})
        app = self.apps[tok.app]
        return Response(200, json={"active": True, "hub_id": int(self.portal_id), "user_id": int(tok.user_id) if tok.user_id.isdigit() else tok.user_id,
                                   "scopes": list(tok.scopes), "token_type": tok.kind, "expires_in": max(0, int(tok.expires_at - self._now())) if tok.expires_at else None,
                                   "signed_access_token": {"isUserLevel": app.user_level}})

    def _delete_refresh(self, token: str) -> Response:
        tok = self.tokens.get(token)
        if tok is None or tok.kind != "refresh" or tok.revoked:
            return Response(404, json={"status": "error", "message": "refresh token not found"})
        tok.revoked = True
        if self.revoke_kills_access_tokens:
            for t in self.tokens.values():
                if t.kind == "access" and t.app == tok.app and t.user_id == tok.user_id:
                    t.revoked = True
        return Response(204)

    def _expired(self, tok: _Token) -> bool:
        return bool(tok.expires_at) and self._now() >= tok.expires_at

    # ── CRM ─────────────────────────────────────────────────────────────────────────────────────────────────
    def _principal(self, headers: Mapping[str, str]) -> Tuple[str, Optional[Tuple[str, str, Tuple[str, ...]]]]:
        """(label, (kind, user_id, scopes)) for the bearer, or (label, None) when it is not a valid credential."""
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        if token in self.service_keys:
            return "service_key", ("service_key", "", self.service_keys[token])
        tok = self.tokens.get(token)
        if tok is None or tok.kind != "access":
            return "invalid_token", None
        app = self.apps[tok.app]
        label = f"user:{tok.user_id}:{app.label}" if app.user_level else f"account_token:{app.label}"      # the credential PRESENTED, even when it is dead
        if self._expired(tok) or tok.revoked:
            return label, None
        return label, (("user_level" if app.user_level else "account_level"), tok.user_id, tok.scopes)

    def _visible(self, kind: str, user_id: str, deal: Mapping[str, Any]) -> bool:
        if kind != "user_level":
            return True                                    # an account-level token and a service key see everything in the portal
        u = self.users.get(user_id)
        return bool(u) and (u.visibility == "all" or deal["owner"] == user_id)

    def _err(self, status: int, category: str, message: str, scopes: Tuple[str, ...] = ()) -> Response:
        body: Dict[str, Any] = {"status": "error", "message": message, "correlationId": "fake-" + secrets.token_hex(4), "category": category}
        if scopes:
            body["errors"] = [{"message": f"One or more of the following scopes are required: [{', '.join(scopes)}]", "context": {"requiredGranularScopes": list(scopes)}}]
        return Response(status, json=body)

    def _crm(self, method: str, path: str, query: Mapping[str, str], headers: Mapping[str, str], body: Optional[bytes]) -> Tuple[str, Response]:
        who, ident = self._principal(headers)
        if ident is None:
            return who, self._err(401, "INVALID_AUTHENTICATION", "Authentication credentials not found.")
        kind, user_id, scopes = ident
        need = self._scopes_for(method, path)
        if need and not set(need) <= set(scopes):
            return who, self._err(403, "MISSING_SCOPES", "This app hasn't been granted all required scopes to make this call.", tuple(need))
        data = json.loads(body.decode()) if body else {}
        m = re.fullmatch(r"/crm/v3/objects/deals/(\d+)", path)
        if method == "POST" and path == "/crm/v3/objects/deals/search":
            return who, self._search(kind, user_id, data)
        if m and method == "GET":
            deal = self.deals.get(m.group(1))
            if deal is None:
                return who, self._err(404, "OBJECT_NOT_FOUND", "resource not found")
            if not self._visible(kind, user_id, deal):
                return who, self._err(self.not_visible_status, "FORBIDDEN" if self.not_visible_status == 403 else "OBJECT_NOT_FOUND", "no access to this record")
            props = [p for p in (query.get("properties") or "").split(",") if p]
            return who, Response(200, json={"id": deal["id"], "properties": {k: v for k, v in deal["properties"].items() if not props or k in props},
                                            "associations": {}})
        if m and method == "PATCH":
            deal = self.deals.get(m.group(1))
            if deal is None:
                return who, self._err(404, "OBJECT_NOT_FOUND", "resource not found")
            if not self._visible(kind, user_id, deal) or (kind == "user_level" and not self.users[user_id].can_write):
                return who, self._err(403, "FORBIDDEN", "no access to change this record")
            deal["properties"].update({k: str(v) for k, v in (data.get("properties") or {}).items()})
            self.write_log.append((who, deal["id"], ",".join(sorted((data.get("properties") or {}).keys()))))
            return who, Response(200, json={"id": deal["id"], "properties": dict(deal["properties"])})
        if method == "GET" and path == "/crm/v3/pipelines/deals":
            return who, Response(200, json={"results": [{"id": "default", "label": "Sales", "stages": [
                {"id": "closedwon", "label": "Closed won", "metadata": {"isClosed": "true", "probability": "1.0"}}]}]})
        if method == "GET" and path == "/crm/v3/objects/contacts":
            return who, Response(200, json={"results": []})
        if method == "POST" and path.startswith("/crm/v3/objects/") and path.endswith("/batch/read"):
            return who, Response(200, json={"status": "COMPLETE", "results": []})
        return who, self._err(404, "NOT_FOUND", "no such endpoint in the fake")

    @staticmethod
    def _scopes_for(method: str, path: str) -> Tuple[str, ...]:
        if path.startswith("/crm/v3/objects/deals") or path.startswith("/crm/v3/pipelines/deals"):
            return ("crm.objects.deals.write",) if method == "PATCH" else ("crm.objects.deals.read",)
        m = re.match(r"/crm/v3/objects/(contacts|companies|line_items|invoices)", path)
        if m:
            return (f"crm.objects.{m.group(1)}.read",)
        return ()

    def _search(self, kind: str, user_id: str, data: Mapping[str, Any]) -> Response:
        rows = [d for d in self.deals.values() if self._visible(kind, user_id, d)]
        for group in data.get("filterGroups") or []:
            for f in group.get("filters") or []:
                name, op, val = f.get("propertyName"), f.get("operator"), str(f.get("value", ""))
                if op == "EQ":
                    rows = [d for d in rows if str(d["properties"].get(name, "")) == val]
        rows.sort(key=lambda d: int(d["id"]))
        limit = int(data.get("limit") or 100)
        start = int(data.get("after") or 0)
        page = rows[start:start + limit]
        out: Dict[str, Any] = {"total": len(rows), "results": [{"id": d["id"], "properties": dict(d["properties"])} for d in page]}
        if start + limit < len(rows):
            out["paging"] = {"next": {"after": str(start + limit)}}
        return Response(200, json=out)
