# Status

| | |
|---|---|
| Maturity | alpha (reference SDK; fixture-tested) |
| Version | 0.1.2 (`pyproject.toml`); tags `v0.1.0`, `v0.1.1`, `v0.1.2` |
| Last git activity | 2026-10-13 (`git log -1 --format=%cs`; clone is shallow) |
| Activity | active: 37 commits between 2026-07-15 and 2026-10-15 (GitHub API) |
| Distribution | not on PyPI; install from git or a local clone |

## Supported

- The `IntegrationAdapter` contract, `BaseAdapter`, `FakeTransport` / `UrllibTransport`, `OAuthFlow`, `CredentialRef` / `SecretResolver`, and `run_conformance()`.
- 14 provider adapters, exercised against canned fixtures in `fixtures/`: Gmail, Google Calendar, HubSpot, Stripe, Polar, Slack, WhatsApp Cloud API, WhatsApp (WAHA), Klaviyo, Postiz, Ayrshare, Blotato, Apollo, Web.
- A 15th, **Shopify (read-only payouts)**, exercised against synthetic fixtures in `fixtures/shopify/` only. It has never run against Shopify, and its payout capabilities cannot be exercised on a development store; see agentic-os `docs/SHOPIFY_PAYOUTS_INTEGRATION.md`.
- HubSpot deal-to-cash surface (deals, line items, invoices + payments, pipelines, deal-property update, task, draft invoice; idempotent writes, read-back by typed reference, 429 backoff): FIXTURE-VERIFIED against synthetic fixtures (`fixtures/hubspot/manifest.json`); never run against a HubSpot account, developer test account included.
- HubSpot authorization (`providers/hubspot_auth.py`, `hubspot_fake.py`): user-level (default), account-level and service-key modes; authorization code + PKCE, one-shot state, refresh on TTL with rotation, revoke (v1 DELETE), per-person credential by reference, no fallback to another credential on a 401/403. TESTED ONLY against a stateful fake HubSpot (two users with different record visibility); never run against HubSpot. OAuth and minimum-scope qualification are NOT_QUALIFIED until the OAuth apps and two test users with different record access exist.

## Not supported / not established

- No live external call is made by this repo's tests; live behaviour against real providers is not validated here.
- No per-provider install extras: the core and all adapters use only the Python standard library (`dependencies = []`; the only extra is `dev`).
- No governance logic: authority, envelopes and verification live in the Runtime, not in this package.

## Known issues

- The GitHub description says "Providers install on demand"; packaging has no per-provider extras (see above).
- Licence: see `LICENSE.md`.

Related repositories and what each owns: see the OVERLAP section of [README.md](README.md#overlap).
