# Integration notes: integration/all-2026-12-12 (redevops-connectors)

Built 2026-12-12 from `feat/stripe-qbo-integrations` (96cf8e6; Stripe payout reads + QuickBooks Online), merging, in order,
`feat/shopify-connector` (1ba89d7), `feat/xero-connector` (6989021), `feat/hubspot-deal-to-cash` (358969d). Local only: nothing pushed, no PR.
The `feat/provider-policy` and `feat/governed-mcp-bridge` workstreams have no connectors-repo branch.

## Conflicts and resolutions

| Merge | File | Conflict | Resolution |
|---|---|---|---|
| shopify | `redevops_connectors/providers/__init__.py` | both branches add an import line and an `__all__` row after QuickBooks | keep both (QuickBooks, then Shopify) |
| shopify | `redevops_connectors/setup.py` | both add a `SETUP_GUIDES` entry at the same spot | keep both entries, `quickbooks` then `shopify`; the shared closing `),` is supplied once per guide |
| xero | `providers/__init__.py`, `setup.py` | same pattern | keep both (`xero` after `shopify`) |
| hubspot | `STATUS.md` | both extend the "Supported" list | keep both bullets |
| hubspot | `redevops_connectors/transport.py` | **both branches independently added `Response.headers`** and the code that fills it in `UrllibTransport` (Stripe/QBO branch inline `hdrs = {k.lower(): ...}`; HubSpot branch a `_lower_headers()` helper) | kept ONE field and the HubSpot `_lower_headers()` helper (it never raises on an odd header container); the field's doc comment is the Stripe/QBO one (names the `Retry-After` / `X-MinLimit-Remaining` consumers). Behaviour is identical for well-formed headers. |

## Duplicate or differently-defined things that did not conflict

- `STATUS.md` still says "14 provider adapters ... A 15th, Shopify"; with QuickBooks, Xero and the HubSpot deal-to-cash surface the count is stale. Not corrected here (a docs decision).
- Xero's `XeroAdapter` reads `resp.headers` itself (xero.py, in its request helper), written against the Stripe/QBO `Response.headers` field; it works with the merged field.
- `providers/__init__.py` exports differ in style per provider (Shopify exports `verify_shopify_callback`, an alias; Xero exports `list_tenants`, a generic name); not changed.

## Verification

`python -m pytest tests` (Python 3.12.16, stdlib-only package, run with the agentic-os test venv): 634 passed, 0 failed. No live provider was contacted.
Pinned core files (`quickbooks_core.py`, `stripe_balance_core.py`, `shopify_payments_core.py`, `xero_core.py`) are byte-identical to the agentic-os integration worktree and match its `CORE_SHA256` files.
