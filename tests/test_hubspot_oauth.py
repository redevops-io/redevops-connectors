"""HubSpot authorization (account-level OAuth, user-level OAuth, service key) against a STATEFUL FAKE, offline.

Nothing here touched HubSpot. The fake (``providers/hubspot_fake.py``) models two apps (account-level and user-level), two users with different record
visibility (user 1 sees every deal, user 2 only the deals they own), 30-minute access tokens, refresh with optional rotation, introspection, the v1
refresh-token DELETE (which leaves an issued access token alive) and 401/403 answers. Whether real HubSpot answers the same way is what the live
qualification (owner-created apps and two test users) is for; this file proves OUR behaviour under those answers.
"""
from __future__ import annotations

import urllib.parse

import pytest

from redevops_connectors import InMemorySecretResolver
from redevops_connectors.providers.hubspot import SCOPES_READ, SCOPES_WRITEBACK, HubSpotAdapter
from redevops_connectors.providers.hubspot_auth import (
    ACCESS_TOKEN_TTL_S, STATUS_ACTIVE, STATUS_NEEDS_RECONNECT, STATUS_REVOKED, AuthMode, HubSpotAppConfig, HubSpotAuth, HubSpotAuthError,
    HubSpotOAuthClient, code_challenge_s256, new_code_verifier)
from redevops_connectors.providers.hubspot_fake import FakeHubSpot
from redevops_connectors.transport import Response

REDIRECT = "http://localhost:8976/callback"
SERVICE_KEY = "pat-fake-service-key-account-wide"
WRITE_SCOPES = SCOPES_READ + SCOPES_WRITEBACK


class World:
    """One fake portal with two apps, two users, three deals, a service key, and one secret resolver holding every credential side by side."""

    def __init__(self, **fake_kw):
        self.fake = FakeHubSpot(**fake_kw)
        f = self.fake
        f.add_app("client-user", "secret-user", user_level=True, scopes=SCOPES_READ, label="user-level-app")
        f.add_app("client-acct", "secret-acct", user_level=False, scopes=SCOPES_READ, label="account-app")
        f.add_app("client-user-w", "secret-user-w", user_level=True, scopes=WRITE_SCOPES, label="user-level-write")
        f.add_user("1", visibility="all")
        f.add_user("2", visibility="owned")
        f.add_deal("501", owner="1", name="Deal one")
        f.add_deal("502", owner="2", name="Deal two")
        f.add_deal("503", owner="1", name="Deal three")
        f.add_service_key(SERVICE_KEY, WRITE_SCOPES)
        self.resolver = InMemorySecretResolver()
        for ref, secret in (("hubspot:client:user", "secret-user"), ("hubspot:client:acct", "secret-acct"), ("hubspot:client:user-w", "secret-user-w")):
            self.resolver.put(ref, {"client_secret": secret})
        self.resolver.put("hubspot:service", {"api_key": SERVICE_KEY})
        self.user_client = self.client(AuthMode.USER_LEVEL_OAUTH, "client-user", "hubspot:client:user")
        self.acct_client = self.client(AuthMode.ACCOUNT_OAUTH, "client-acct", "hubspot:client:acct")

    def client(self, mode, client_id, secret_ref, *, scopes=SCOPES_READ, **kw) -> HubSpotOAuthClient:
        cfg = HubSpotAppConfig(mode=mode, client_id=client_id, client_secret_ref=secret_ref, redirect_uri=REDIRECT, scopes=scopes, **kw)
        return HubSpotOAuthClient(cfg, resolver=self.resolver, transport=self.fake, clock=self.fake._now)

    def connect(self, client: HubSpotOAuthClient, principal: str, hubspot_user: str, *, tenant: str = "acme"):
        req = client.begin(principal, tenant=tenant)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.url).query))
        redirect = self.fake.consent(client.config.client_id, hubspot_user, query)
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(redirect).query))
        return client.complete(q["code"], q["state"], principal=principal)

    def adapter(self, client: HubSpotOAuthClient, conn, *, agent: str = "") -> HubSpotAdapter:
        return HubSpotAdapter(transport=self.fake, resolver=self.resolver, auth=HubSpotAuth.oauth(client, conn, agent=agent),
                              sleep=lambda s: self.fake.advance(s), clock=self.fake._now)


@pytest.fixture
def w() -> World:
    return World()


def search(adapter):
    return adapter.execute("crm.deal.search", {"closed_won": True})


def deal_ids(res):
    assert res.ok, res.error
    return sorted(d["id"] for d in res.data["deals"])


# ── the flow: authorization code + PKCE + state ───────────────────────────────────────────────────────────────
def test_pkce_s256_is_in_the_consent_url_and_the_verifier_stays_server_side(w):
    req = w.user_client.begin("alice", tenant="acme")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.url).query))
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43
    assert q["client_id"] == "client-user" and q["state"] == req.state and q["redirect_uri"] == REDIRECT
    assert set(q["scope"].split()) == set(SCOPES_READ)
    pend = w.user_client._pending[req.state]
    assert q["code_challenge"] == code_challenge_s256(pend.verifier)
    assert pend.verifier not in req.url and "secret-user" not in req.url
    v = new_code_verifier()
    assert 43 <= len(v) <= 128 and code_challenge_s256(v) != v


def test_user_level_connect_binds_the_token_to_the_person_and_reads_the_mode_from_introspection(w):
    conn = w.connect(w.user_client, "alice", "2")
    assert (conn.mode, conn.principal, conn.hubspot_user_id, conn.hub_id, conn.status) == (AuthMode.USER_LEVEL_OAUTH, "alice", "2", "4242", STATUS_ACTIVE)
    assert set(conn.scopes) >= set(SCOPES_READ)
    stored = dict(w.resolver.resolve(conn.ref))
    assert stored["refresh_token"] and stored["principal"] == "alice" and stored["mode"] == "USER_LEVEL_OAUTH"
    assert "access_token" not in stored and "api_key" not in stored        # the access token is in memory only
    ident = conn.identity(agent="agent:sidekick")
    assert ident.as_record()["principal"] == "alice" and ident.agent == "agent:sidekick" and ident.hubspot_user_id == "2"


def test_account_level_connect_acts_as_no_user(w):
    conn = w.connect(w.acct_client, "admin", "1")
    assert conn.mode is AuthMode.ACCOUNT_OAUTH
    assert w.fake.token_requests[-1]["client"] == "account-app"


def test_state_is_one_shot_bound_to_the_initiator_and_expires(w):
    req = w.user_client.begin("alice")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.url).query))
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(w.fake.consent("client-user", "1", q)).query))["code"]
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.complete(code, "not-the-state", principal="alice")
    assert e.value.code == "state_invalid"
    with pytest.raises(HubSpotAuthError) as e:                                   # someone else's callback with the right state
        w.user_client.complete(code, req.state, principal="mallory")
    assert e.value.code == "state_principal_mismatch"
    with pytest.raises(HubSpotAuthError) as e:                                   # the state was consumed by the mismatching attempt: a replay finds nothing
        w.user_client.complete(code, req.state, principal="alice")
    assert e.value.code == "state_invalid"
    req2 = w.user_client.begin("alice")
    w.fake.advance(601)
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.complete("c", req2.state, principal="alice")
    assert e.value.code == "state_invalid"


def test_a_callback_that_is_not_authenticated_as_the_initiator_is_refused_and_nothing_is_stored(w):
    """Login CSRF: a state handed to someone else must never attach THEIR HubSpot grant to the initiator's identity."""
    req = w.user_client.begin("alice", tenant="acme")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.url).query))
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(w.fake.consent("client-user", "1", q)).query))["code"]
    n = len(w.fake.token_requests)
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.complete(code, req.state, principal="")                     # an unauthenticated callback is not accepted
    assert e.value.code == "principal_required"
    assert len(w.fake.token_requests) == n                                         # the code was never exchanged
    assert not [k for k in w.resolver._store if k.startswith("hubspot:oauth")]
    req2 = w.user_client.begin("alice", tenant="acme")
    with pytest.raises(HubSpotAuthError) as e:                                     # right person, another tenant's session
        w.user_client.complete(code, req2.state, principal="alice", tenant="globex")
    assert e.value.code == "state_tenant_mismatch"
    assert not [k for k in w.resolver._store if k.startswith("hubspot:oauth")]


def test_a_denied_consent_or_a_callback_without_a_code_consumes_the_state_and_stores_nothing(w):
    req = w.user_client.begin("alice")
    with pytest.raises(HubSpotAuthError) as e:                                     # ?error=access_denied&state=...: no code
        w.user_client.complete("", req.state, principal="alice")
    assert e.value.code == "code_missing"
    with pytest.raises(HubSpotAuthError) as e:                                     # the same state replayed
        w.user_client.complete("anything", req.state, principal="alice")
    assert e.value.code == "state_invalid"
    assert not [k for k in w.resolver._store if k.startswith("hubspot:oauth")] and not w.fake.token_requests


def test_a_tampered_pkce_challenge_is_rejected_by_the_provider_and_nothing_is_stored(w):
    req = w.user_client.begin("alice")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(req.url).query))
    q["code_challenge"] = code_challenge_s256(new_code_verifier())               # a different verifier than the one we hold
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(w.fake.consent("client-user", "1", q)).query))["code"]
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.complete(code, req.state, principal="alice")
    assert e.value.code == "grant_rejected"
    assert not [k for k in w.resolver._store if k.startswith("hubspot:oauth")]


def test_a_user_level_connection_whose_token_is_not_user_level_is_refused_and_its_refresh_token_deleted(w):
    # the configuration says user-level, the client id belongs to an ordinary app: the token would carry the app's scopes, not the person's permissions
    cfg_wrong = w.client(AuthMode.USER_LEVEL_OAUTH, "client-acct", "hubspot:client:acct")
    with pytest.raises(HubSpotAuthError) as e:
        w.connect(cfg_wrong, "alice", "2")
    assert e.value.code == "mode_mismatch"
    assert not [k for k in w.resolver._store if k.startswith("hubspot:oauth")]
    assert all(t.revoked for t in w.fake.tokens.values() if t.kind == "refresh")        # the refused grant was not left live
    opposite = w.client(AuthMode.ACCOUNT_OAUTH, "client-user", "hubspot:client:user")
    with pytest.raises(HubSpotAuthError) as e:
        w.connect(opposite, "alice", "2")
    assert e.value.code == "mode_mismatch"


def test_the_portal_guard_refuses_and_deletes_a_grant_for_another_portal(w):
    guarded = w.client(AuthMode.USER_LEVEL_OAUTH, "client-user", "hubspot:client:user", expected_hub_id="999")
    with pytest.raises(HubSpotAuthError) as e:
        w.connect(guarded, "alice", "2")
    assert e.value.code == "portal_mismatch"
    assert all(t.revoked for t in w.fake.tokens.values() if t.kind == "refresh")


def test_a_grant_missing_a_required_scope_is_refused(w):
    asks_more = w.client(AuthMode.USER_LEVEL_OAUTH, "client-user", "hubspot:client:user", scopes=SCOPES_READ + ("crm.objects.tickets.read",))
    with pytest.raises(HubSpotAuthError) as e:
        w.connect(asks_more, "alice", "2")
    assert e.value.code == "scope_missing"
    assert all(t.revoked for t in w.fake.tokens.values() if t.kind == "refresh")


def test_the_redirect_uri_must_be_https_or_localhost():
    with pytest.raises(ValueError):
        HubSpotAppConfig(AuthMode.USER_LEVEL_OAUTH, "c", "ref", "http://example.com/cb", SCOPES_READ)
    with pytest.raises(ValueError):
        HubSpotAppConfig(AuthMode.SERVICE_KEY, "c", "ref", REDIRECT, SCOPES_READ)


# ── refresh on the time-to-live, rotation, and failure ────────────────────────────────────────────────────────
def test_the_token_is_refreshed_on_its_ttl_not_on_a_401(w):
    conn = w.connect(w.user_client, "alice", "1")
    a = w.adapter(w.user_client, conn)
    n0 = len(w.fake.token_requests)
    assert deal_ids(search(a)) == ["501", "502", "503"]
    w.fake.advance(ACCESS_TOKEN_TTL_S - 120)                              # still valid: no token call
    assert deal_ids(search(a)) == ["501", "502", "503"]
    assert len(w.fake.token_requests) == n0
    w.fake.advance(100)                                                   # inside the skew window: refreshed BEFORE it expires
    assert deal_ids(search(a)) == ["501", "502", "503"]
    assert [t["grant_type"] for t in w.fake.token_requests[n0:]] == ["refresh_token"]
    w.fake.advance(ACCESS_TOKEN_TTL_S * 3)                                # long idle: one refresh, then the call; the old token was never sent
    assert deal_ids(search(a)) == ["501", "502", "503"]
    assert len(w.fake.token_requests) == n0 + 2
    assert 401 not in [c.status for c in w.fake.crm_calls()]


def test_a_401_from_hubspot_is_reported_not_answered_with_a_refresh_or_another_token(w):
    conn = w.connect(w.user_client, "alice", "1")
    a = w.adapter(w.user_client, conn)
    assert search(a).ok
    for t in w.fake.tokens.values():                                       # HubSpot invalidates the token behind our back (an uninstall)
        t.revoked = True
    n_tok, n_crm = len(w.fake.token_requests), len(w.fake.crm_calls())
    res = search(a)
    assert not res.ok and res.data["authorization_denied"] == "unauthorized" and res.data["credential_fallback"] == "none"
    assert res.retryable is False
    assert len(w.fake.token_requests) == n_tok                              # no refresh: a 401 is not a refresh signal
    assert len(w.fake.crm_calls()) == n_crm + 1                             # one request, no retry
    assert w.fake.credentials_used() == {"user:1:user-level-app"}


def test_a_rotated_refresh_token_is_persisted_before_the_new_access_token_is_used(w):
    w2 = World(rotate_refresh_tokens=True)
    conn = w2.connect(w2.user_client, "alice", "1")
    first = dict(w2.resolver.resolve(conn.ref))["refresh_token"]
    a = w2.adapter(w2.user_client, conn)
    w2.fake.advance(ACCESS_TOKEN_TTL_S)
    assert deal_ids(search(a)) == ["501", "502", "503"]
    second = dict(w2.resolver.resolve(conn.ref))["refresh_token"]
    assert second != first and w2.fake.tokens[first].revoked and not w2.fake.tokens[second].revoked
    w2.fake.advance(ACCESS_TOKEN_TTL_S)
    assert deal_ids(search(a)) == ["501", "502", "503"]                    # the rotated token works: it, not the dead one, was presented


def test_a_rotation_that_cannot_be_persisted_is_a_failed_refresh_not_a_silent_loss():
    class ReadOnly(InMemorySecretResolver):
        put_enabled = True

        def put(self, ref, material):
            if not self.put_enabled:
                raise OSError("read-only store")
            return super().put(ref, material)

    w2 = World(rotate_refresh_tokens=True)
    ro = ReadOnly()
    ro._store = w2.resolver._store
    w2.resolver = ro
    w2.user_client._resolver = ro
    conn = w2.connect(w2.user_client, "alice", "1")
    ro.put_enabled = False
    w2.fake.advance(ACCESS_TOKEN_TTL_S)
    with pytest.raises(OSError):
        w2.user_client.access_token(conn.ref, "alice")


def test_a_rejected_refresh_token_needs_a_reconnect_and_nothing_else_is_tried(w):
    conn = w.connect(w.user_client, "alice", "2")
    a = w.adapter(w.user_client, conn)
    assert search(a).ok
    for t in w.fake.tokens.values():
        if t.kind == "refresh":
            t.revoked = True                                                # the user uninstalled the app in HubSpot
    w.fake.advance(ACCESS_TOKEN_TTL_S)
    res = search(a)
    assert not res.ok and res.data["authorization_denied"] == "authorization_unavailable" and res.retryable is False
    assert "outcome_unknown" not in res.data
    assert dict(w.resolver.resolve(conn.ref))["status"] == STATUS_NEEDS_RECONNECT
    n_tok, n_crm = len(w.fake.token_requests), len(w.fake.crm_calls())
    res2 = search(a)                                                       # it does not even ask HubSpot again
    assert not res2.ok and len(w.fake.token_requests) == n_tok and len(w.fake.crm_calls()) == n_crm


def test_a_rate_limited_token_endpoint_is_retryable_and_does_not_kill_the_connection(w):
    conn = w.connect(w.user_client, "alice", "2")
    a = w.adapter(w.user_client, conn)
    w.fake.advance(ACCESS_TOKEN_TTL_S)
    real = w.fake.request

    class Limited:
        limit = True

        def request(self, method, url, **kw):
            if self.limit and "/oauth/v3/token" in url and "introspect" not in url:
                return Response(429, json={"status": "error", "message": "rate limit"})
            return real(method, url, **kw)
    lim = Limited()
    w.user_client._transport = lim
    res = search(a)
    assert not res.ok and res.retryable is True and res.data["authorization_denied"] == "authorization_unavailable"
    assert dict(w.resolver.resolve(conn.ref))["status"] == STATUS_ACTIVE                 # a 429 is not "the grant was rejected"
    lim.limit = False
    assert deal_ids(search(a)) == ["502"]
    assert w.fake.credentials_used() == {"user:2:user-level-app"}


def test_concurrent_calls_after_expiry_refresh_once_with_one_credential(w):
    import threading
    conn = w.connect(w.user_client, "alice", "1")
    w.fake.advance(ACCESS_TOKEN_TTL_S * 2)
    n0 = len(w.fake.token_requests)
    got, errs = [], []

    def go():
        try:
            got.append(w.user_client.access_token(conn.ref, "alice", "acme"))
        except Exception as e:  # noqa: BLE001
            errs.append(e)
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(set(got)) == 1
    assert [t["grant_type"] for t in w.fake.token_requests[n0:]] == ["refresh_token"]      # one refresh served all eight callers


def test_an_unreachable_token_endpoint_is_retryable_for_the_same_credential_only(w):
    conn = w.connect(w.user_client, "alice", "2")
    a = w.adapter(w.user_client, conn)
    w.fake.advance(ACCESS_TOKEN_TTL_S)
    w.fake.down.add("/oauth/v3/token")
    res = search(a)
    assert not res.ok and res.retryable is True and res.data["authorization_denied"] == "authorization_unavailable"
    assert dict(w.resolver.resolve(conn.ref))["status"] == STATUS_ACTIVE
    w.fake.down.clear()
    assert deal_ids(search(a)) == ["502"]


# ── per-principal storage ─────────────────────────────────────────────────────────────────────────────────────
def test_one_persons_connection_cannot_be_used_by_another_even_with_the_ref(w):
    conn = w.connect(w.user_client, "alice", "1")
    n = len(w.fake.calls)
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.access_token(conn.ref, "bob")
    assert e.value.code == "connection_not_yours"
    with pytest.raises(HubSpotAuthError):
        w.user_client.revoke(conn.ref, "bob")
    with pytest.raises(HubSpotAuthError):
        w.user_client.delete_credential(conn.ref, "bob")
    with pytest.raises(HubSpotAuthError) as e:                              # the account-level client will not serve a user-level connection either
        w.acct_client.access_token(conn.ref, "alice")
    assert e.value.code == "mode_mismatch"
    assert len(w.fake.calls) == n and w.resolver.resolve(conn.ref)


def test_one_tenants_connection_cannot_be_used_by_the_same_principal_id_in_another_tenant(w):
    conn = w.connect(w.user_client, "alice", "1", tenant="acme")
    n = len(w.fake.calls)
    with pytest.raises(HubSpotAuthError) as e:
        w.user_client.access_token(conn.ref, "alice", "globex")
    assert e.value.code == "connection_not_yours"
    for op in (w.user_client.revoke, w.user_client.delete_credential, w.user_client.connection):
        with pytest.raises(HubSpotAuthError):
            op(conn.ref, "alice", "globex")
    assert len(w.fake.calls) == n and w.resolver.resolve(conn.ref)["tenant"] == "acme"
    assert w.user_client.access_token(conn.ref, "alice", "acme")
    # the same person id and HubSpot user in another tenant is another connection and another stored record, not an overwrite of the first
    other = w.connect(w.user_client, "alice", "1", tenant="globex")
    assert other.ref != conn.ref and other.connection_id != conn.connection_id
    assert w.resolver.resolve(conn.ref)["tenant"] == "acme" and w.resolver.resolve(other.ref)["tenant"] == "globex"
    assert w.user_client.access_token(conn.ref, "alice", "acme") and w.user_client.access_token(other.ref, "alice", "globex")
    # the bound authorization carries the connection's tenant: a connection record claiming another tenant is refused at the token source
    forged = HubSpotAuth.oauth(w.user_client, type(conn)(conn.connection_id, conn.ref, conn.mode, conn.principal, "globex", conn.hub_id,
                                                         conn.hubspot_user_id, conn.scopes))
    with pytest.raises(HubSpotAuthError):
        forged.bearer()


def test_two_people_get_two_connections_and_two_refresh_tokens(w):
    c1, c2 = w.connect(w.user_client, "alice", "1"), w.connect(w.user_client, "bob", "2")
    assert c1.ref != c2.ref and c1.connection_id != c2.connection_id
    assert dict(w.resolver.resolve(c1.ref))["refresh_token"] != dict(w.resolver.resolve(c2.ref))["refresh_token"]


# ── revocation and deletion ───────────────────────────────────────────────────────────────────────────────────
def test_revoke_deletes_the_refresh_token_drops_the_access_token_locally_and_reports_the_residual_window(w):
    conn = w.connect(w.user_client, "alice", "2")
    a = w.adapter(w.user_client, conn)
    assert search(a).ok
    cached = w.user_client._access[conn.ref][0]                             # the issued access token (test-only peek)
    rt = dict(w.resolver.resolve(conn.ref))["refresh_token"]
    res = w.user_client.revoke(conn.ref, "alice")
    assert res.state == "revoked" and res.http_status == 204
    assert res.residual_access_until == pytest.approx(w.fake._now() + ACCESS_TOKEN_TTL_S, abs=5)
    assert w.fake.tokens[rt].revoked
    assert conn.ref not in w.user_client._access                             # dropped locally
    stored = dict(w.resolver.resolve(conn.ref))
    assert stored["status"] == STATUS_REVOKED and stored["refresh_token"] == ""
    # HubSpot's documented behaviour: the access token that was already issued still works until it expires (that is the residual window) ...
    assert w.fake.request("GET", "https://api.hubapi.com/crm/v3/objects/contacts", headers={"Authorization": f"Bearer {cached}"}).status == 200
    # ... but this platform no longer sends it, and cannot get another
    n = len(w.fake.crm_calls())
    assert not search(a).ok and len(w.fake.crm_calls()) == n
    w.fake.advance(ACCESS_TOKEN_TTL_S + 1)
    assert w.fake.request("GET", "https://api.hubapi.com/crm/v3/objects/contacts", headers={"Authorization": f"Bearer {cached}"}).status == 401


def test_revoke_is_idempotent_and_distinguishes_unreachable_from_done(w):
    conn = w.connect(w.user_client, "alice", "2")
    w.fake.down.add("/oauth/v1/refresh-tokens/")
    r0 = w.user_client.revoke(conn.ref, "alice")
    assert r0.state == "unavailable" and not r0.done
    assert dict(w.resolver.resolve(conn.ref))["status"] == STATUS_ACTIVE      # nothing is marked revoked on a guess
    w.fake.down.clear()
    assert w.user_client.revoke(conn.ref, "alice").state == "revoked"
    assert w.user_client.revoke(conn.ref, "alice").state == "already_invalid"
    assert w.user_client.delete_credential(conn.ref, "alice") is True
    assert w.user_client.delete_credential(conn.ref, "alice") is True         # deleting again is a no-op
    with pytest.raises(KeyError):
        w.resolver.resolve(conn.ref)


# ── identity on every call ────────────────────────────────────────────────────────────────────────────────────
def test_each_result_carries_the_effective_identity_the_call_was_made_as(w):
    conn = w.connect(w.user_client, "alice", "2", tenant="acme")
    a = w.adapter(w.user_client, conn, agent="agent:deal-to-cash")
    res = search(a)
    ident = res.data["_identity"]
    assert (ident["mode"], ident["principal"], ident["agent"], ident["hubspot_user_id"], ident["tenant"]) == ("USER_LEVEL_OAUTH", "alice", "agent:deal-to-cash", "2", "acme")
    assert a.identity.principal == "alice" and a.auth_mode is AuthMode.USER_LEVEL_OAUTH
    assert set(w.fake.who_made("/crm/")) == {"user:2:user-level-app"}


def test_a_service_key_is_its_own_mode_and_acts_as_no_user(w):
    auth = HubSpotAuth.service_key(w.resolver, "hubspot:service", principal="operator", hub_id="4242")
    a = HubSpotAdapter(transport=w.fake, resolver=w.resolver, auth=auth)
    res = search(a)
    assert deal_ids(res) == ["501", "502", "503"]
    assert res.data["_identity"]["mode"] == "SERVICE_KEY" and res.data["_identity"]["hubspot_user_id"] == ""
    assert w.fake.credentials_used() == {"service_key"}


def test_the_legacy_bearer_from_ref_path_is_unchanged_and_declares_no_mode(w):
    a = HubSpotAdapter(transport=w.fake, resolver=w.resolver, credential_ref="hubspot:service")
    res = search(a)
    assert res.ok and "_identity" not in res.data and a.identity is None


# ── what each mode can see: the reason user-level exists ──────────────────────────────────────────────────────
def test_user_level_tokens_see_what_their_user_sees_and_an_account_level_token_sees_everything(w):
    c1, c2 = w.connect(w.user_client, "alice", "1"), w.connect(w.user_client, "bob", "2")
    ca = w.connect(w.acct_client, "bob", "2")
    assert deal_ids(search(w.adapter(w.user_client, c1))) == ["501", "502", "503"]
    assert deal_ids(search(w.adapter(w.user_client, c2))) == ["502"]
    assert deal_ids(search(w.adapter(w.acct_client, ca))) == ["501", "502", "503"]     # bob's own account-level token shows him records he cannot open in HubSpot
    # the point: "read-only scopes alone" are the same for all three connections
    assert set(c1.scopes) == set(c2.scopes) == set(ca.scopes)


def test_a_record_the_user_cannot_see_is_a_forbidden_not_an_empty_success(w):
    c2 = w.connect(w.user_client, "bob", "2")
    a = w.adapter(w.user_client, c2)
    ok = a.execute("crm.deal.read", {"deal_id": "502"})
    assert ok.ok and ok.data["id"] == "502"
    hidden = a.execute("crm.deal.read", {"deal_id": "501"})
    assert not hidden.ok and hidden.data["authorization_denied"] == "forbidden" and hidden.data["http_status"] == 403
    assert hidden.retryable is False and hidden.data["credential_fallback"] == "none"
    assert "Deal one" not in repr(hidden)                                       # the refusal carries no record content


# ── NO FALLBACK: a refusal for this person is never retried with anything broader or anyone else's ─────────────
def test_no_fallback_when_user_level_access_is_denied(w):
    """The resolver holds, side by side: user 1's connection (sees everything), an account-level connection, the service key. User 2 asks for a deal
    they cannot see and is refused. Not one request is made with any other credential, and the refused one is not repeated."""
    c1 = w.connect(w.user_client, "alice", "1")
    ca = w.connect(w.acct_client, "bob", "2")
    c2 = w.connect(w.user_client, "bob", "2")
    a2 = w.adapter(w.user_client, c2)
    # a caller that WOULD like to fall back names the other refs: the adapter has one credential and ignores them
    state = a2.connect({}, c1.ref)                                              # connect(config, credential_ref) with someone else's ref
    assert state.connected and set(w.fake.credentials_used()) == {"user:2:user-level-app"}
    before = len(w.fake.crm_calls())
    denied = a2.execute("crm.deal.read", {"deal_id": "501"})
    assert not denied.ok and denied.data["authorization_denied"] == "forbidden"
    mine = w.fake.crm_calls()[before:]
    assert len(mine) == 1 and mine[0].status == 403                               # exactly one request, no retry
    assert w.fake.credentials_used() == {"user:2:user-level-app"}                  # never user 1, never the account-level token, never the service key
    assert "service_key" not in w.fake.credentials_used() and not any(x.startswith("account_token") for x in w.fake.credentials_used())
    # the same for a write the person may not make: the answer is final
    w.fake.users["2"].can_write = False
    cw = w.client(AuthMode.USER_LEVEL_OAUTH, "client-user-w", "hubspot:client:user-w", scopes=WRITE_SCOPES)
    c2w = w.connect(cw, "bob", "2")
    aw = w.adapter(cw, c2w)
    res = aw.execute("crm.deal.update", {"deal_id": "502", "properties": {"redevops_payment_status": "paid"}}, object())
    assert not res.ok and res.data["authorization_denied"] == "forbidden" and "outcome_unknown" not in res.data
    assert w.fake.write_log == []                                                  # nothing was written by anyone
    assert w.fake.credentials_used() <= {"user:2:user-level-app", "user:2:user-level-write"}


def test_no_fallback_on_insufficient_scope(w):
    c2 = w.connect(w.user_client, "bob", "2")                                       # read-only grant
    a = w.adapter(w.user_client, c2)
    res = a.execute("crm.deal.update", {"deal_id": "502", "properties": {"redevops_payment_status": "paid"}}, object())
    assert not res.ok and res.data["authorization_denied"] == "insufficient_scope"
    assert res.data["missing_scopes"] == ["crm.objects.deals.write"] and res.data["http_status"] == 403
    assert w.fake.write_log == []
    assert w.fake.credentials_used() == {"user:2:user-level-app"}                  # the service key above holds the write scope and was NOT used


def test_no_fallback_when_the_connection_needs_a_reconnect(w):
    c2 = w.connect(w.user_client, "bob", "2")
    w.connect(w.acct_client, "bob", "2")                                            # a perfectly good broader credential exists
    for t in w.fake.tokens.values():
        t.revoked = True
    w.fake.advance(ACCESS_TOKEN_TTL_S)
    a = w.adapter(w.user_client, c2)
    assert not search(a).ok
    assert not w.fake.crm_calls() or w.fake.credentials_used() <= {"user:2:user-level-app"}
    assert not any(c.who.startswith("account_token") or c.who == "service_key" for c in w.fake.crm_calls())


def test_the_adapter_has_no_code_path_that_swaps_the_credential():
    import inspect
    from redevops_connectors.providers import hubspot as mod
    src = inspect.getsource(mod.HubSpotAdapter._call)
    assert src.count("self._auth_header(") == 1                                      # one place builds the header, from the bound authorization
    assert "fallback" not in src.lower().replace("never with another credential", "")


# ── no credential in any output ───────────────────────────────────────────────────────────────────────────────
def test_no_token_code_secret_or_verifier_appears_in_any_result_error_or_record(w):
    c2 = w.connect(w.user_client, "bob", "2")
    a = w.adapter(w.user_client, c2)
    outputs = [repr(c2), repr(a.identity), repr(w.user_client.config)]
    outputs.append(repr(search(a)))
    outputs.append(repr(a.execute("crm.deal.read", {"deal_id": "501"})))
    outputs.append(repr(a.execute("crm.deal.update", {"deal_id": "502", "properties": {"redevops_payment_status": "x"}}, object())))
    for t in w.fake.tokens.values():
        t.revoked = True
    w.fake.advance(ACCESS_TOKEN_TTL_S)
    outputs.append(repr(search(a)))
    try:
        w.user_client.access_token(c2.ref, "mallory")
    except HubSpotAuthError as e:
        outputs.append(str(e))
    blob = "\n".join(outputs)
    secrets_ = list(w.fake.tokens) + ["secret-user", "secret-acct", SERVICE_KEY]
    secrets_ += [p.verifier for p in w.user_client._pending.values()]
    for s in secrets_:
        assert s not in blob
    assert all(c.who != "" for c in w.fake.calls)
    assert not any(s in repr(w.fake.calls) for s in w.fake.tokens)                   # the call log itself holds labels, not tokens
