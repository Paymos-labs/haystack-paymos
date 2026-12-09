# paymos-haystack

[![PyPI version](https://img.shields.io/badge/version-1.0.0-FF6B35)](https://github.com/Paymos-labs/haystack-paymos)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/Paymos-labs/haystack-paymos)
[![Haystack 2.x / 3.x](https://img.shields.io/badge/haystack-%3E%3D2.12.0-070E10)](https://haystack.deepset.ai/integrations)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Paymos-labs/haystack-paymos/blob/main/LICENSE)

Official **Haystack 2.x / 3.x** integration for [Paymos](https://paymos.io) — a custodial crypto payment processor for stablecoins and tokenized gold.

Add hosted checkout invoicing, invoice status tracking, read-only balance monitoring, fail-closed webhook signature verification, and ready-to-wire `Agent` / `ToolInvoker` tools directly into your Haystack pipelines.

## Why Paymos with Haystack

- **4 stablecoins + 1 gold-backed asset:** Accept **USDT**, **USDC**, **USD1**, **DAI** (stablecoins) and **XAUT** (gold-backed asset) across **13 mainnet networks** for deposits (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 networks** for withdrawals (`NEAR` and `SUI` are deposit-only). Price invoices in any of those 5 crypto assets or **45 fiat currencies**.
- **Unified double-entry merchant ledger:** Balances are held per asset in the Paymos double-entry ledger with no reserves, no rolling reserves, and no settlement holding periods. Custodied balances are never lent out, staked, or used to generate yield.
- **Transparent pricing:** **1.0%** standard incoming processing fee per settled transfer (configurable `0–100%` pass-through to the payer via `customer_fee_percent`; **0.3%** Enterprise rate available on request), **0% Paymos withdrawal commission** (disclosed, subsidised network fee only), and **100% of `amount + fee` returned** on failed or cancelled payouts. See [Paymos Pricing](https://paymos.io/pricing).
- **Production-ready security:**
  - Canonical Paymos HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp`) over the single API origin `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
  - Native `haystack.utils.Secret` integration (`Secret.from_env_var(...)`) using `default_to_dict`, `default_from_dict`, and `deserialize_secrets_inplace` so `pipeline.dumps()` YAML never serializes raw credentials.
  - Strict public HTTPS-only SSRF validation on `base_url` and returned `payment_url`, redirect blocking, bounded response reads, constant-time dual-`v1` webhook verification, and secret redaction across logs and errors.
- **Compliance & self-serve onboarding:** Automated AML/KYT screening runs on incoming deposits and outgoing withdrawals in Production (Sandbox is not screened). Onboarding is self-serve (~10 minutes to first mainnet payment) with no KYC or KYB documents gating sign-up or Production access. Withdrawal address whitelisting is off by default (opt-in by the merchant Owner; live API payouts require a Payout key IP allowlist while the whitelist is off).

## Installation

```bash
pip install paymos-haystack
```

Requires **Python 3.10+**, **`haystack-ai>=2.12.0`**, and **`httpx>=0.27.0`**.

## Configuration

Export environment variables for the Paymos keys your components need:

```bash
# Payment scope (PaymosInvoiceCreator, PaymosInvoiceLookup) — pk_live_* or pk_test_*
export PAYMOS_API_KEY="pk_test_..."
export PAYMOS_API_SECRET="sk_test_..."

# Payout scope (PaymosBalanceChecker) — rk_live_* or rk_test_*
# PaymosBalanceChecker defaults to PAYMOS_PAYOUT_API_KEY / PAYMOS_PAYOUT_API_SECRET.
# The component itself only calls read-only GET /v1/balances (never initiates withdrawals),
# while rk_* is a Payout API key that must be isolated and IP-allowlisted in Production.
export PAYMOS_PAYOUT_API_KEY="rk_test_..."
export PAYMOS_PAYOUT_API_SECRET="sk_test_..."

# Webhook verification (PaymosWebhookVerifier) — whsec_*
export PAYMOS_WEBHOOK_SECRET="whsec_..."
```

> **Tip:** Never pass raw secrets with `Secret.from_token(...)` when serializing pipelines to YAML. Use `Secret.from_env_var(...)` so `pipeline.dumps()` stores only the environment variable reference. On Haystack 3.x, pass `allowed_modules=["paymos_haystack.*"]` when calling `Pipeline.loads(...)`.

## Components

| Component | API Endpoint | Key Scope | Outputs |
| --- | --- | --- | --- |
| `PaymosInvoiceCreator` | `POST /v1/invoices` | Payment (`pk_*`) | `invoice`, `payment_url`, `invoice_id` |
| `PaymosInvoiceLookup` | `GET /v1/invoices/{id}` | Payment (`pk_*`) | `invoice`, `status` |
| `PaymosBalanceChecker` | `GET /v1/balances` | Payout (`rk_*`) | `balances`, `raw` |
| `PaymosWebhookVerifier` | Local HMAC-SHA256 | Webhook (`whsec_*`) | `event`, `event_type`, `event_id`, `verified` |

> **Security note on `rk_*`:** `PaymosBalanceChecker` only calls the read-only `GET /v1/balances` endpoint and never triggers payouts, but `rk_*` itself is a Payout API key. Keep it separate from `pk_*` Payment keys and enforce an IP allowlist on live Payout keys in Production.

## Usage

### 1. Haystack Pipeline: Create & Inspect an Invoice

```python
from haystack import Pipeline
from haystack.utils import Secret
from paymos_haystack import PaymosInvoiceCreator, PaymosInvoiceLookup

pipeline = Pipeline()
pipeline.add_component(
    "create_invoice",
    PaymosInvoiceCreator(
        api_key=Secret.from_env_var("PAYMOS_API_KEY"),
        api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
        default_project_id="prj_01JEXAMPLE",
    ),
)
pipeline.add_component(
    "lookup_invoice",
    PaymosInvoiceLookup(
        api_key=Secret.from_env_var("PAYMOS_API_KEY"),
        api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
    ),
)
pipeline.connect("create_invoice.invoice_id", "lookup_invoice.invoice_id")

result = pipeline.run(
    {
        "create_invoice": {
            "amount": "49.00",
            "currency": "USD",  # Omit `network` for fiat-priced invoices
            "external_order_id": "order-2026-001",
        }
    }
)

print("Status:", result["lookup_invoice"]["status"])
print("Payment URL:", result["lookup_invoice"]["invoice"]["payment_url"])
```

### 2. Haystack Pipeline: Read-Only Merchant Balances & Webhook Verification

```python
from haystack import Pipeline
from haystack.utils import Secret
from paymos_haystack import PaymosBalanceChecker, PaymosWebhookVerifier

# Read-only merchant balance check using a Payout key (rk_*)
balance_pipeline = Pipeline()
balance_pipeline.add_component(
    "balances",
    PaymosBalanceChecker(
        api_key=Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
        api_secret=Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
    ),
)
balance_result = balance_pipeline.run({})
print("Balances:", balance_result["balances"]["balances"])

# Fail-closed webhook verification (supports dual-v1 secret rotation & 300s replay tolerance)
webhook_pipeline = Pipeline()
webhook_pipeline.add_component(
    "verify",
    PaymosWebhookVerifier(
        webhook_secret=Secret.from_env_var("PAYMOS_WEBHOOK_SECRET"),
        tolerance_seconds=300,
    ),
)
verified = webhook_pipeline.run(
    {
        "verify": {
            "raw_body": raw_request_body,
            "signature_header": request_headers["X-Webhook-Signature"],
        }
    }
)
print("Verified event:", verified["verify"]["event_type"], verified["verify"]["event_id"])
```

### 3. Haystack Agent & `ComponentTool` Wiring

`create_paymos_tools()` wraps Paymos components as Haystack `ComponentTool` instances ready to pass directly into `haystack.components.agents.Agent` (or Haystack 2.x `ToolInvoker`):

```python
from haystack.components.agents import Agent
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.utils import Secret
from paymos_haystack import create_paymos_tools

tools = create_paymos_tools(
    api_key=Secret.from_env_var("PAYMOS_API_KEY"),
    api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
    payout_api_key=Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
    payout_api_secret=Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
    default_project_id="prj_01JEXAMPLE",
)

# Plug directly into a Haystack Agent (works on Haystack 2.x and 3.x)
billing_agent = Agent(
    chat_generator=OpenAIChatGenerator(model="gpt-4o-mini"),
    tools=tools,
    system_prompt="Create Paymos checkout invoices, check invoice status, and report available balances.",
)
```

See [examples/pipeline_demo.py](https://github.com/Paymos-labs/haystack-paymos/blob/main/examples/pipeline_demo.py) for a complete runnable script demonstrating both `Pipeline` and `Agent` workflows without live credentials.

## Documentation & Links

- [Paymos Homepage](https://paymos.io)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Pricing](https://paymos.io/pricing)

## License

MIT — see [LICENSE](https://github.com/Paymos-labs/haystack-paymos/blob/main/LICENSE).
