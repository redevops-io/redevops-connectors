"""Provider setup guides — the declarative "what to fetch, and where" contract.

The Integration Plane's setup experience should be a product surface, not a developer
checklist: for each provider a small **declarative descriptor** (never hardcoded prose)
that any surface — a Sidekick setup card, a Projects "Apps" screen, a killer-demo
readiness view — renders the same way. This module owns those descriptors and the setup
state machine, plus a generic ``verify_setup`` that runs an adapter's read-only smoke.

Descriptors are pure data (provider-id strings), so this module imports no provider code
and works whether or not a given adapter package is installed. ``verify_setup`` is generic
over the :class:`~redevops_connectors.adapter.IntegrationAdapter` contract.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Tuple


class AuthType(str, Enum):
    OAUTH2 = "oauth2"          # authorization-code flow → access token
    API_KEY = "api_key"        # a private API key / secret key
    TOKEN = "token"            # a long-lived bot/app/system token


class SetupState(str, Enum):
    """The visible lifecycle a provider moves through in the setup UI."""
    NOT_CONNECTED = "NOT_CONNECTED"
    AUTHORIZING = "AUTHORIZING"
    CONNECTED = "CONNECTED"          # credential accepted, account reachable
    VERIFIED_READ = "VERIFIED_READ"  # a read-only smoke succeeded
    VERIFIED_WRITE = "VERIFIED_WRITE"  # a governed safe-write succeeded
    MISSION_READY = "MISSION_READY"  # part of a wired, runnable Mission


@dataclass(frozen=True)
class CredentialField:
    """One secret the user pastes. ``secret`` fields are stored via the broker and never
    echoed; ``config`` (non-secret) fields like a phone-number id are plain."""
    name: str            # the material key the adapter reads (api_key / access_token / …)
    label: str
    secret: bool = True
    example: str = ""
    env_var: str = ""    # developer/runtime fallback env var


@dataclass(frozen=True)
class ProviderSetupGuide:
    """Everything a setup surface needs to guide one provider — declarative, render-anywhere."""
    provider: str
    display_name: str
    auth_type: AuthType
    used_for: str
    setup_url: str
    credential_fields: Tuple[CredentialField, ...] = ()
    required_scopes: Tuple[str, ...] = ()
    optional_scopes: Tuple[str, ...] = ()
    account_prerequisites: Tuple[str, ...] = ()
    test_mode_available: bool = False
    manual_steps: Tuple[str, ...] = ()
    smoke_capability: str = ""            # a read-only capability (or connect) to verify wiring
    safe_write_capability: str = ""       # a low-risk write to offer as the "safe test"
    expected_identity_fields: Tuple[str, ...] = ()  # what connect() should return (team, account…)
    common_errors: Tuple[Tuple[str, str], ...] = ()  # (symptom, fix)
    docs_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider, "display_name": self.display_name,
            "auth_type": self.auth_type.value, "used_for": self.used_for,
            "setup_url": self.setup_url,
            "credential_fields": [
                {"name": c.name, "label": c.label, "secret": c.secret,
                 "example": c.example, "env_var": c.env_var} for c in self.credential_fields],
            "required_scopes": list(self.required_scopes),
            "optional_scopes": list(self.optional_scopes),
            "account_prerequisites": list(self.account_prerequisites),
            "test_mode_available": self.test_mode_available,
            "manual_steps": list(self.manual_steps),
            "smoke_capability": self.smoke_capability,
            "safe_write_capability": self.safe_write_capability,
            "expected_identity_fields": list(self.expected_identity_fields),
            "common_errors": [{"symptom": s, "fix": f} for s, f in self.common_errors],
            "docs_url": self.docs_url,
        }


def _key(env_var: str, *, name: str = "api_key", label: str = "API key", example: str = "") -> CredentialField:
    return CredentialField(name=name, label=label, secret=True, example=example, env_var=env_var)


SETUP_GUIDES: Dict[str, ProviderSetupGuide] = {
    "slack": ProviderSetupGuide(
        provider="slack", display_name="Slack", auth_type=AuthType.OAUTH2,
        used_for="Team notifications, approval requests, and replies inside workflow threads.",
        setup_url="https://api.slack.com/apps",
        credential_fields=(_key("SLACK_BOT_TOKEN", name="access_token",
                                label="Bot User OAuth Token", example="xoxb-…"),),
        required_scopes=("chat:write", "channels:history", "users:read"),
        account_prerequisites=("Invite the bot to every channel it will post in.",),
        manual_steps=(
            "Open api.slack.com/apps → your app (or Create New App).",
            "OAuth & Permissions → Bot Token Scopes → add chat:write, channels:history, users:read.",
            "Install to Workspace → Allow.",
            "Copy the Bot User OAuth Token (xoxb-…). Keep token rotation OFF (avoid xoxe.).",
        ),
        smoke_capability="identity.read", safe_write_capability="chat.message.send",
        expected_identity_fields=("account_ref (team id)",),
        common_errors=(("invalid_auth", "Token is a rotation token (xoxe.) — use the static xoxb- bot token."),
                       ("not_in_channel", "Invite the bot to the target channel first.")),
    ),
    "klaviyo": ProviderSetupGuide(
        provider="klaviyo", display_name="Klaviyo", auth_type=AuthType.API_KEY,
        used_for="Email/SMS marketing — upsert profiles and fire flows.",
        setup_url="https://www.klaviyo.com/settings/account/api-keys",
        credential_fields=(_key("KLAVIYO_API_KEY", label="Private API Key", example="pk_…"),),
        required_scopes=("Profiles: Full", "Events: Full"),
        manual_steps=("Klaviyo → Settings → API Keys.", "Create Private API Key (Full scope).",
                      "Copy the pk_… key."),
        smoke_capability="", safe_write_capability="contact.upsert",
        expected_identity_fields=("account_ref (account id)",),
    ),
    "ayrshare": ProviderSetupGuide(
        provider="ayrshare", display_name="Ayrshare", auth_type=AuthType.API_KEY,
        used_for="Publish one piece of content to many social venues in a single call.",
        setup_url="https://www.ayrshare.com/",
        credential_fields=(_key("AYRSHARE_API_KEY", label="API Key"),),
        account_prerequisites=("Link the social accounts you want to post to in the Ayrshare dashboard.",),
        manual_steps=("Sign up at ayrshare.com.", "Link your social accounts.",
                      "API Key section → copy the key."),
        safe_write_capability="content.publish", expected_identity_fields=("scopes (linked venues)",),
    ),
    "blotato": ProviderSetupGuide(
        provider="blotato", display_name="Blotato", auth_type=AuthType.API_KEY,
        used_for="Multi-venue social publishing built for agents.",
        setup_url="https://www.blotato.com/",
        credential_fields=(_key("BLOTATO_API_KEY", label="API Key"),),
        account_prerequisites=("Connect your social accounts in Blotato.",),
        manual_steps=("Sign in at blotato.com.", "Connect social accounts.", "Settings/API → copy the API key."),
        safe_write_capability="content.publish",
    ),
    "postiz": ProviderSetupGuide(
        provider="postiz", display_name="Postiz", auth_type=AuthType.API_KEY,
        used_for="Open-source, self-hostable multi-venue publishing.",
        setup_url="https://app.postiz.com/",
        credential_fields=(_key("POSTIZ_API_KEY", label="Public API Key"),
                           CredentialField(name="base_url", label="Base URL (self-host only)",
                                           secret=False, env_var="POSTIZ_BASE_URL",
                                           example="https://<host>/public/v1")),
        account_prerequisites=("Connect your channels in Postiz.",),
        manual_steps=("Postiz → Settings → Public API → generate a key.",
                      "Self-hosted: also set the base URL to https://<host>/public/v1."),
        safe_write_capability="content.publish",
    ),
    "gmail": ProviderSetupGuide(
        provider="gmail", display_name="Gmail", auth_type=AuthType.OAUTH2,
        used_for="Send and read email.",
        setup_url="https://developers.google.com/oauthplayground",
        credential_fields=(_key("GOOGLE_ACCESS_TOKEN", name="access_token",
                                label="Google OAuth access token", example="ya29.…"),),
        required_scopes=("https://www.googleapis.com/auth/gmail.send",
                         "https://www.googleapis.com/auth/gmail.readonly"),
        test_mode_available=False,
        manual_steps=("For testing: OAuth Playground → select gmail.send + gmail.readonly → "
                      "Authorize → Exchange for tokens → copy the access token (~1h).",
                      "For production: create an OAuth client in Google Cloud Console + enable the Gmail API."),
        smoke_capability="email.message.read", safe_write_capability="email.message.send",
        common_errors=(("Token expired", "Google access tokens last ~1h — re-mint, or run the OAuth flow for refresh."),),
    ),
    "google_calendar": ProviderSetupGuide(
        provider="google_calendar", display_name="Google Calendar", auth_type=AuthType.OAUTH2,
        used_for="Check availability and create events.",
        setup_url="https://developers.google.com/oauthplayground",
        credential_fields=(_key("GOOGLE_ACCESS_TOKEN", name="access_token",
                                label="Google OAuth access token (same as Gmail)", example="ya29.…"),),
        required_scopes=("https://www.googleapis.com/auth/calendar.events",
                         "https://www.googleapis.com/auth/calendar.readonly"),
        manual_steps=("Same Google token as Gmail; include the calendar scopes.",
                      "Enable the Calendar API in Google Cloud Console for production."),
        smoke_capability="calendar.availability.read", safe_write_capability="calendar.event.create",
    ),
    "whatsapp_business": ProviderSetupGuide(
        provider="whatsapp_business", display_name="WhatsApp Business", auth_type=AuthType.TOKEN,
        used_for="Send WhatsApp messages via the official Meta Cloud API.",
        setup_url="https://developers.facebook.com/",
        credential_fields=(
            _key("WHATSAPP_ACCESS_TOKEN", name="access_token", label="Access token", example="EAAG…"),
            CredentialField(name="phone_number_id", label="Phone number ID", secret=False,
                            env_var="WHATSAPP_PHONE_NUMBER_ID", example="1234567890"),
        ),
        required_scopes=("whatsapp_business_messaging",),
        account_prerequisites=("Add a recipient test number until the app is live.",),
        test_mode_available=True,
        manual_steps=("developers.facebook.com → app → add the WhatsApp product.",
                      "WhatsApp → API Setup → copy the temporary access token (24h) + the Phone number ID.",
                      "For production: create a System User permanent token."),
        smoke_capability="", safe_write_capability="chat.message.send",
        common_errors=(("Recipient not in allowed list", "Add the number as a test recipient in API Setup."),),
    ),
    "whatsapp_waha": ProviderSetupGuide(
        provider="whatsapp_waha", display_name="WhatsApp (WAHA, self-hosted)", auth_type=AuthType.API_KEY,
        used_for="Send/receive WhatsApp on multiple numbers via a self-hosted WAHA gateway (no Meta approval).",
        setup_url="https://waha.devlike.pro/",
        credential_fields=(
            _key("WHATSAPP_API_KEY", label="WAHA API key (X-Api-Key)", example="…"),
            CredentialField(name="base_url", label="WAHA base URL", secret=False,
                            env_var="WAHA_BASE_URL", example="http://localhost:3000"),
            CredentialField(name="session", label="Session name", secret=False,
                            env_var="WAHA_SESSION", example="default"),
        ),
        account_prerequisites=("Run a WAHA instance and pair a number by scanning the QR (session → WORKING).",),
        manual_steps=("Deploy WAHA (docker run devlikeapro/waha); set WHATSAPP_API_KEY on it.",
                      "Start a session and scan the QR from the WhatsApp app to pair the number.",
                      "Point base_url at your WAHA instance; a session reaches status WORKING when connected."),
        smoke_capability="session.status", safe_write_capability="chat.message.send",
        common_errors=(("Session status SCAN_QR_CODE", "The number isn't paired yet — scan the QR in the WAHA dashboard."),),
    ),
    "web": ProviderSetupGuide(
        provider="web", display_name="Web research", auth_type=AuthType.API_KEY,
        used_for="Fetch a public page and run a web search (research for enrichment/outreach).",
        setup_url="https://brave.com/search/api/",
        credential_fields=(
            _key("BRAVE_SEARCH_API_KEY", label="Brave Search API key (web.search only)", example="BSA…"),
            CredentialField(name="search_base", label="Search API base (self-host/override)", secret=False,
                            env_var="WEB_SEARCH_BASE", example="https://api.search.brave.com/res/v1"),
        ),
        account_prerequisites=("web.fetch needs no key; web.search needs a search-API key (Brave by default).",),
        manual_steps=("For web.search: get a Brave Search API key at brave.com/search/api.",
                      "web.fetch works with no credential — it GETs a public URL through the governed capability."),
        smoke_capability="web.fetch", safe_write_capability="",
    ),
    "hubspot": ProviderSetupGuide(
        provider="hubspot", display_name="HubSpot", auth_type=AuthType.TOKEN,
        used_for="Deal-to-cash: read closed-won deals, invoices and payments; after approval, write payment status back to the deal.",
        setup_url="https://app.hubspot.com/",
        credential_fields=(_key("HUBSPOT_ACCESS_TOKEN", name="access_token",
                                label="Private-app token or OAuth access token", example="pat-…"),),
        # Minimum scopes, names from the official scopes reference (read 2026-12-12). Read-only by default; write-back is a
        # separate, later consent. crm.objects.invoices.write and the notes/tasks (engagement) scopes are NOT confirmed there.
        required_scopes=("crm.objects.deals.read", "crm.objects.contacts.read", "crm.objects.companies.read",
                         "crm.objects.line_items.read", "crm.objects.invoices.read"),
        optional_scopes=("crm.objects.commercepayments.read", "crm.schemas.deals.read",
                         "crm.objects.deals.write", "crm.objects.contacts.write"),
        account_prerequisites=("Invoices and commerce payments exist only on accounts that use HubSpot invoicing / HubSpot payments or Stripe processing.",
                               "Write-back needs three custom deal properties (redevops_payment_status, redevops_invoice_ref, redevops_exception)."),
        manual_steps=("HubSpot → Development → Legacy apps → Private apps → Create (or use OAuth Connect for a multi-account install).",
                      "Grant only the read scopes above; add crm.objects.deals.write only when write-back is switched on.",
                      "Create → copy the Access token (pat-…). Do not paste it anywhere but the credential field."),
        smoke_capability="", safe_write_capability="",   # no write is a "safe test": every write changes a customer's CRM record
        common_errors=(("403 MISSING_SCOPES", "The error names the missing scope: add it to the app and re-authorize."),
                       ("401 expired", "OAuth access tokens last 30 minutes: refresh with the refresh token."),
                       ("429 DAILY", "The daily limit is shared by every private app in the account; it resets at midnight account time.")),
        docs_url="https://developers.hubspot.com/docs/api/overview",
    ),
    "stripe": ProviderSetupGuide(
        provider="stripe", display_name="Stripe", auth_type=AuthType.API_KEY,
        used_for="Find charges and execute approved refunds.",
        setup_url="https://dashboard.stripe.com/apikeys",
        credential_fields=(_key("STRIPE_API_KEY", label="Secret key (test mode) — or, for payout reconciliation only, a "
                                                         "restricted read-only key", example="sk_test_… / rk_test_…"),),
        test_mode_available=True,
        account_prerequisites=("Make a test charge to refund (Stripe test cards).",),
        manual_steps=("Stripe → turn on Test mode.", "Developers → API keys → copy the Secret key (sk_test_…).",
                      "For payout reconciliation (billing.payout.read / billing.balance_transaction.list) create a "
                      "RESTRICTED key instead: Developers → API keys → Create restricted key → Payouts: Read, "
                      "Balance: Read, everything else None; use it as STRIPE_API_KEY."),
        smoke_capability="billing.charge.find", safe_write_capability="",  # refunds are Tier 4 — not a "safe" test
        common_errors=(("Key is live-mode", "Use a test-mode key (sk_test_…) for the demo."),),
    ),
    "quickbooks": ProviderSetupGuide(
        provider="quickbooks", display_name="QuickBooks Online", auth_type=AuthType.OAUTH2,
        used_for="Read invoices, payments, deposits and the ledger; post an approved, balanced payout clearing entry.",
        setup_url="https://developer.intuit.com/app/developer/dashboard",
        credential_fields=(
            _key("QUICKBOOKS_CLIENT_ID", name="client_id", label="Client ID", example="AB…"),
            _key("QUICKBOOKS_CLIENT_SECRET", name="client_secret", label="Client secret"),
            CredentialField(name="realm_id", label="Company (realm) id", secret=False, example="9130350000000000",
                            env_var="QUICKBOOKS_REALM_ID"),
        ),
        required_scopes=("com.intuit.quickbooks.accounting",),
        account_prerequisites=("An Intuit developer account and app; a sandbox company (created for you) for testing.",
                               "Production use needs Intuit's production-keys questionnaire and a public https redirect URI."),
        test_mode_available=True,
        manual_steps=("developer.intuit.com → Dashboard → Create an app → QuickBooks Online and Payments → scope Accounting.",
                      "Keys & credentials → add the redirect URI (sandbox accepts http://localhost; production needs https).",
                      "Copy the Development Client ID / Secret; set QUICKBOOKS_ENVIRONMENT=sandbox.",
                      "Run the Connect flow and approve on Intuit's consent screen; the realm id comes back on the redirect."),
        smoke_capability="accounting.account.read", safe_write_capability="",   # a ledger entry is never a "safe test"
        expected_identity_fields=("account_ref (realm id)",),
        common_errors=(("invalid_grant on refresh", "The refresh token was rotated or expired (100 days unused): re-run Connect."),
                       ("redirect_uri mismatch", "Add the exact redirect URI under Keys & credentials."),
                       ("401 after a long idle", "Access tokens last 1 hour; a refresh is automatic if the refresh token is valid.")),
        docs_url="https://developer.intuit.com/app/developer/qbo/docs/develop/authentication-and-authorization/oauth-2.0",
    ),
    "shopify": ProviderSetupGuide(
        provider="shopify", display_name="Shopify (Payments, read-only)", auth_type=AuthType.OAUTH2,
        used_for="Read payouts and their balance transactions (charges, fees, refunds, disputes) to reconcile a storefront payout "
                 "against the processor and the ledger. Read-only: nothing here can refund, cancel, edit or delete.",
        setup_url="https://shopify.dev/docs/apps/build/authentication-authorization",
        credential_fields=(_key("SHOPIFY_ACCESS_TOKEN", name="access_token", label="Admin API access token", example="shpat_…"),
                           CredentialField(name="shop", label="Shop domain", secret=False, env_var="SHOPIFY_SHOP",
                                           example="your-store.myshopify.com")),
        required_scopes=("read_shopify_payments_payouts", "read_shopify_payments_accounts"),
        optional_scopes=("read_shopify_payments_disputes",),
        account_prerequisites=(
            "The shop must have Shopify Payments activated with real, live transactions: payouts are generated only for live "
            "Shopify Payments transactions and cannot exist on a development store or in test mode.",
            "The staff member who authorises the app needs the view_payouts permission.",
            "Single-merchant use: a custom app for that merchant (created in the Dev Dashboard, custom distribution) needs no "
            "App Store review; serving several merchants needs a public app and Shopify's review.",
        ),
        test_mode_available=False,
        manual_steps=("Create the app in the Shopify Dev Dashboard and request ONLY the read scopes above (no orders, no customers).",
                      "Install it on the merchant's shop (authorization code grant, or custom distribution install link).",
                      "Store the Admin API access token and the shop domain; never paste them into a chat or a commit."),
        smoke_capability="billing.payout.read", safe_write_capability="",
        expected_identity_fields=("account_ref (shop domain)",),
        common_errors=(("ACCESS_DENIED on shopifyPaymentsAccount", "The payments scopes were not granted: re-authorise the app."),
                       ("no Shopify Payments account", "A development store (or a shop on another gateway) has none; use a merchant store."),
                       ("THROTTLED", "The GraphQL cost bucket is empty: the adapter waits and retries; reduce the polling rate.")),
        docs_url="https://shopify.dev/docs/api/admin-graphql/latest/objects/ShopifyPaymentsAccount",
    ),
    "xero": ProviderSetupGuide(
        provider="xero", display_name="Xero", auth_type=AuthType.OAUTH2,
        used_for="Read invoices, payments, bank transactions and the chart of accounts; post APPROVED reconciliation-ready entries "
                 "(a payout bank transaction, a payment, a manual journal, a credit note) that a person then confirms in Xero. "
                 "Xero's API cannot reconcile a bank statement line, so this never does.",
        setup_url="https://developer.xero.com/app/manage",
        credential_fields=(
            _key("XERO_CLIENT_ID", name="client_id", label="Client ID", example="…32 hex chars"),
            _key("XERO_CLIENT_SECRET", name="client_secret", label="Client secret"),
            CredentialField(name="tenant_id", label="Organisation (tenant) id", secret=False,
                            example="7c9d5b56-0c2e-4f6a-9d11-0a0a0a0a0a01", env_var="XERO_TENANT_ID"),
        ),
        required_scopes=("offline_access", "accounting.invoices.read", "accounting.payments.read", "accounting.banktransactions.read",
                         "accounting.manualjournals.read", "accounting.settings.read"),
        optional_scopes=("accounting.invoices", "accounting.payments", "accounting.banktransactions", "accounting.manualjournals"),
        account_prerequisites=("A Xero developer account and an app (authorization code flow).",
                               "Xero must approve the app's use case (Developer Terms cl. 8); do not mention Xero in promotion without "
                               "its written agreement (cl. 10).",
                               "Six ordinary (non-system, non-bank) accounts for the payout entry plus the bank account's AccountID.",
                               "The Demo Company is free with any Xero login and is the place to test."),
        test_mode_available=True,
        manual_steps=("developer.xero.com → My Apps → New app → Auth code flow; add the redirect URI (http://localhost:<port>/callback).",
                      "Copy the client id and secret into the secret broker (never into a file in a repository).",
                      "Run the Connect flow, tick the organisation(s) on Xero's consent screen; the tenant id comes from /connections.",
                      "Switch to the Demo Company before any write; every write needs an approval that covers its exact content.",
                      "Reconciliation itself is done by a person in Xero (Accounting > Bank accounts > Reconcile > Find & Match)."),
        smoke_capability="accounting.account.read", safe_write_capability="",   # a ledger entry is never a "safe test"
        expected_identity_fields=("account_ref (tenant id)",),
        common_errors=(("invalid_grant on refresh", "The refresh token was rotated away or unused too long: re-run Connect."),
                       ("403 on an API call", "The app lacks a scope, or the tenant id is not one the user authorised."),
                       ("429 rate limit", "60 calls/min and 1,000 (free) or 5,000 (paid) calls/day per organisation: wait Retry-After; a daily limit resets later."),
                       ("account mapping refused", "The role accounts must be ACTIVE, non-system, non-bank accounts (the bank account must be a BANK account).")),
        docs_url="https://developer.xero.com/documentation/guides/oauth2/auth-flow",
    ),
    "polar": ProviderSetupGuide(
        provider="polar", display_name="Polar", auth_type=AuthType.API_KEY,
        used_for="Billing / merchant-of-record — find orders and issue refunds.",
        setup_url="https://polar.sh/settings",
        credential_fields=(_key("POLAR_ACCESS_TOKEN", label="Organization Access Token", example="polar_oat_…"),
                           CredentialField(name="organization_id", label="Organization ID", secret=False,
                                           env_var="POLAR_ORG_ID")),
        required_scopes=("orders:read", "refunds:write"),
        test_mode_available=True,
        manual_steps=("Polar → Settings → create an Organization Access Token.",
                      "Copy the polar_oat_… token; note your Organization ID.",
                      "Use the sandbox (sandbox-api.polar.sh) for testing — refunds on production move real money."),
        smoke_capability="billing.order.find", safe_write_capability="",  # refunds are Tier 4
        common_errors=(("Production token", "Refunds hit real orders — use a sandbox token/env for testing."),),
    ),
    "apollo": ProviderSetupGuide(
        provider="apollo", display_name="Apollo", auth_type=AuthType.API_KEY,
        used_for="Cold outreach via Apollo sequences through a warmed, connected mailbox.",
        setup_url="https://app.apollo.io/",
        credential_fields=(_key("APOLLO_API_KEY", label="API Key"),
                           CredentialField(name="sequence_id", label="Sequence (campaign) ID",
                                           secret=False, env_var="APOLLO_SEQUENCE_ID"),
                           CredentialField(name="sender_account_id", label="Sender email account ID",
                                           secret=False, env_var="APOLLO_SENDER_ACCOUNT_ID")),
        account_prerequisites=("Connect and warm the sending mailbox in Apollo.",
                               "Create the sequence (campaign) you will enroll contacts into.",),
        manual_steps=("Apollo → Settings → API → create an API key.",
                      "Connect a mailbox (Settings → Mailboxes) and note the sender email account ID.",
                      "Create a sequence and note its campaign (sequence) ID.",
                      "Activating a sequence is done by a human toggle in the Apollo UI — the API cannot do it."),
        smoke_capability="outreach.observe", safe_write_capability="",
        common_errors=(("Wait mode must be valid",
                        "emailer step wait_mode must be day/minute/hour"),
                       ("Sequence inactive",
                        "activating a sequence is UI-only in Apollo — a human toggles it")),
    ),
}


def setup_guide(provider: str) -> Optional[ProviderSetupGuide]:
    return SETUP_GUIDES.get(provider)


def all_guides() -> Tuple[ProviderSetupGuide, ...]:
    return tuple(SETUP_GUIDES[p] for p in sorted(SETUP_GUIDES))


@dataclass(frozen=True)
class SetupResult:
    """The outcome of a verify pass — the state to show and why."""
    provider: str
    state: SetupState
    detail: str = ""
    account_ref: str = ""
    capabilities: Tuple[str, ...] = ()


def verify_setup(adapter: Any, *, credential_ref: str = "", config: Optional[Dict[str, Any]] = None) -> SetupResult:
    """Run a provider's read-only smoke: call ``connect`` and grade the result. Never
    writes. Returns ``VERIFIED_READ`` when the account is reachable, else
    ``NOT_CONNECTED`` with the provider's own detail — the safe first step before any
    write is offered."""
    provider = getattr(adapter, "provider", "")
    try:
        state = adapter.connect(dict(config or {}), credential_ref)
    except Exception as e:  # noqa: BLE001 — a bad key/timeout is a not-connected result, not a crash
        return SetupResult(provider=provider, state=SetupState.NOT_CONNECTED, detail=f"{type(e).__name__}: {e}")
    connected = bool(getattr(state, "connected", False))
    if not connected:
        return SetupResult(provider=provider, state=SetupState.NOT_CONNECTED,
                           detail=str(getattr(state, "detail", "not connected")))
    caps = tuple(getattr(c, "name", "") for c in adapter.capabilities())
    return SetupResult(
        provider=provider, state=SetupState.VERIFIED_READ,
        detail=str(getattr(state, "detail", "")),
        account_ref=str(getattr(state, "account_ref", "")), capabilities=caps)


# ── deployment auth profile: HOW a deployment provisions the OAuth *client* ──────
#
# The per-user connect flow (LoopbackConnect / embedded_signup_exchange) answers
# "how does *this user* get a token". That flow always needs an OAuth *client*
# (client_id/secret) registered on some provider app — and *who owns that app and
# where its secret lives* is a deployment decision, orthogonal to the user flow.
# ``ProviderAuthProfile`` names that decision; ``ProviderConnectDescriptor`` is the
# machine-readable thing a Projects "Connect <Provider>" button renders from it.
class ProviderAuthProfile(str, Enum):
    """How a given ReDevOps deployment obtains the OAuth *client* credentials for a
    provider — distinct from the per-user token flow, which is always the same OAuth
    authorization-code exchange regardless of profile."""

    HOSTED_REDEVOPS = "hosted_redevops"
    """Hosted ReDevOps service: a centrally-managed ReDevOps-owned OAuth client is
    used; the user only clicks Connect."""

    REDEVOPS_BROKERED = "redevops_brokered"
    """Self-hosted runtime delegates the OAuth authorization to a central ReDevOps
    authorization broker (no client secret on the self-hosted box)."""

    BYO_OAUTH_APP = "byo_oauth_app"
    """Enterprise operator supplies their own client_id/client_secret (registered in
    their own provider org)."""

    MANUAL_CREDENTIAL = "manual_credential"
    """Fallback: an operator pastes a long-lived API key / token directly; no OAuth
    client involved."""


# Providers whose credential is an OAuth token (a client app is involved) rather than
# a pasted API key. For these, app registration typically forces human-gated steps.
_OAUTH_CLIENT_AUTH_TYPES = (AuthType.OAUTH2, AuthType.TOKEN)

# Default human-in-the-loop steps that block a fully-unattended *app registration* for
# an OAuth-client provider (google/slack/hubspot/meta …). These document the one-time
# bootstrap of the OAuth app — they are NOT part of the per-user connect flow.
_DEFAULT_OAUTH_HUMAN_GATES: Tuple[str, ...] = ("MFA", "legal acceptance", "app review")


@dataclass(frozen=True)
class ProviderConnectDescriptor:
    """The machine-readable descriptor a Projects "Connect <Provider>" button renders.

    It carries *no secret*: ``client_id_ref`` is an opaque CredentialRef the deployment
    resolves the actual client_id/secret from at the moment of use — never an inline
    value. ``auth_profile`` records the deployment-level OAuth-client provisioning
    decision (hosted vs brokered vs BYO vs manual)."""

    provider: str
    display_name: str
    auth_profile: ProviderAuthProfile = ProviderAuthProfile.HOSTED_REDEVOPS
    auth_type: AuthType = AuthType.OAUTH2
    client_id_ref: str = ""       # opaque CredentialRef → client_id/secret; empty for manual
    redirect_uri: str = ""        # loopback/hosted callback registered on the ReDevOps OAuth app
    scopes: Tuple[str, ...] = ()
    embedded_signup: bool = False  # True only for whatsapp_business (Meta Embedded Signup)
    human_gates: Tuple[str, ...] = ()  # human steps blocking unattended *app registration*
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "display_name": self.display_name,
            "auth_profile": self.auth_profile.value,
            "auth_type": self.auth_type.value,
            "client_id_ref": self.client_id_ref,
            "redirect_uri": self.redirect_uri,
            "scopes": list(self.scopes),
            "embedded_signup": self.embedded_signup,
            "human_gates": list(self.human_gates),
            "notes": self.notes,
        }


def connect_descriptor(
    provider: str,
    *,
    auth_profile: ProviderAuthProfile = ProviderAuthProfile.HOSTED_REDEVOPS,
) -> ProviderConnectDescriptor:
    """Derive a :class:`ProviderConnectDescriptor` from the provider's setup guide.

    Pulls ``display_name``/``auth_type``/``scopes`` from ``SETUP_GUIDES[provider]``, marks
    ``embedded_signup`` for the WhatsApp provider, and carries default ``human_gates`` for
    OAuth-client providers (empty for pure API-key ones). Raises ``KeyError`` for an
    unknown provider."""
    guide = SETUP_GUIDES.get(provider)
    if guide is None:
        raise KeyError(f"unknown provider {provider!r}; known: {sorted(SETUP_GUIDES)}")

    is_oauth_client = guide.auth_type in _OAUTH_CLIENT_AUTH_TYPES
    embedded_signup = provider in ("whatsapp_business", "whatsapp")

    # Pure API-key providers have no OAuth client → no OAuth scopes, no app-registration
    # human gates. (A guide's ``required_scopes`` on an API-key provider are permission
    # labels on the pasted key, not OAuth scopes, so they do not belong on the descriptor.)
    scopes = tuple(guide.required_scopes) if is_oauth_client else ()
    human_gates = _DEFAULT_OAUTH_HUMAN_GATES if is_oauth_client else ()

    # The client secret's location depends on the deployment profile. Manual and
    # API-key providers resolve no OAuth client at all → empty ref.
    if auth_profile is ProviderAuthProfile.MANUAL_CREDENTIAL or not is_oauth_client:
        client_id_ref = ""
    else:
        client_id_ref = f"credref://oauth-client/{auth_profile.value}/{provider}"

    # Only an interactive loopback/hosted redirect provider needs a redirect_uri.
    redirect_uri = ""
    if is_oauth_client and not embedded_signup and auth_profile is not ProviderAuthProfile.MANUAL_CREDENTIAL:
        redirect_uri = (
            "https://connect.redevops.io/oauth/callback"
            if auth_profile is ProviderAuthProfile.HOSTED_REDEVOPS
            else "http://127.0.0.1:8765/callback"
        )

    return ProviderConnectDescriptor(
        provider=provider,
        display_name=guide.display_name,
        auth_profile=auth_profile,
        auth_type=guide.auth_type,
        client_id_ref=client_id_ref,
        redirect_uri=redirect_uri,
        scopes=scopes,
        embedded_signup=embedded_signup,
        human_gates=human_gates,
    )
