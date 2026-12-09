"""Haystack ComponentTool factory for Paymos Agent and ToolInvoker workflows."""

from typing import List, Optional

import httpx
from haystack.tools import ComponentTool
from haystack.utils import Secret

from .components import (
    PaymosBalanceChecker,
    PaymosInvoiceCreator,
    PaymosInvoiceLookup,
    PaymosWebhookVerifier,
)
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
)


def create_paymos_tools(
    *,
    api_key: Optional[Secret] = None,
    api_secret: Optional[Secret] = None,
    payout_api_key: Optional[Secret] = None,
    payout_api_secret: Optional[Secret] = None,
    webhook_secret: Optional[Secret] = None,
    default_project_id: Optional[str] = None,
    base_url: str = DEFAULT_BASE_URL,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    webhook_tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    include_balance_tool: bool = True,
    include_webhook_tool: bool = False,
    transport: Optional[httpx.BaseTransport] = None,
) -> List[ComponentTool]:
    """Create ready-to-use Haystack :class:`ComponentTool` instances for Paymos.

    The returned tools plug directly into :class:`haystack.components.agents.Agent`
    (and Haystack 2.x ``ToolInvoker``).

    - ``paymos_create_invoice`` uses a Payment API key (``pk_*``) to create hosted checkout links.
    - ``paymos_lookup_invoice`` uses a Payment API key (``pk_*``) to check invoice status.
    - ``paymos_check_balances`` (enabled by default) uses a Payout API key (``rk_*``; defaults to
      ``PAYMOS_PAYOUT_API_KEY`` / ``PAYMOS_PAYOUT_API_SECRET``). The component only calls read-only
      ``GET /v1/balances`` and never initiates outbound payouts; isolate and IP-allowlist ``rk_*``
      in Production.
    - ``paymos_verify_webhook`` (opt-in via ``include_webhook_tool=True``) verifies Paymos
      ``X-Webhook-Signature`` headers fail-closed.
    """
    payment_key = api_key if api_key is not None else Secret.from_env_var("PAYMOS_API_KEY")
    payment_secret = api_secret if api_secret is not None else Secret.from_env_var("PAYMOS_API_SECRET")

    invoice_creator = PaymosInvoiceCreator(
        api_key=payment_key,
        api_secret=payment_secret,
        base_url=base_url,
        default_project_id=default_project_id,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        transport=transport,
    )
    invoice_lookup = PaymosInvoiceLookup(
        api_key=payment_key,
        api_secret=payment_secret,
        base_url=base_url,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        transport=transport,
    )

    tools: List[ComponentTool] = [
        ComponentTool(
            component=invoice_creator,
            name="paymos_create_invoice",
            description=(
                "Create a hosted Paymos crypto checkout invoice accepting 4 stablecoins "
                "(USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT) across 13 deposit networks, "
                "or priced in 45 fiat currencies (omit network when pricing in fiat). "
                "Returns the invoice object, invoice_id, and HTTPS payment_url."
            ),
        ),
        ComponentTool(
            component=invoice_lookup,
            name="paymos_lookup_invoice",
            description=(
                "Look up the current status and details of a Paymos invoice by invoice_id "
                "(for example awaiting_client, confirming, paid, paid_over, expired, or cancelled)."
            ),
        ),
    ]

    if include_balance_tool:
        resolved_payout_key = (
            payout_api_key
            if payout_api_key is not None
            else Secret.from_env_var("PAYMOS_PAYOUT_API_KEY")
        )
        resolved_payout_secret = (
            payout_api_secret
            if payout_api_secret is not None
            else Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET")
        )
        balance_checker = PaymosBalanceChecker(
            api_key=resolved_payout_key,
            api_secret=resolved_payout_secret,
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            transport=transport,
        )
        tools.append(
            ComponentTool(
                component=balance_checker,
                name="paymos_check_balances",
                description=(
                    "Read unified available Paymos merchant balances per asset "
                    "(USDT, USDC, USD1, DAI, XAUT). Read-only; never initiates withdrawals."
                ),
            )
        )

    if include_webhook_tool:
        resolved_wh_secret = (
            webhook_secret if webhook_secret is not None else Secret.from_env_var("PAYMOS_WEBHOOK_SECRET")
        )
        webhook_verifier = PaymosWebhookVerifier(
            webhook_secret=resolved_wh_secret,
            tolerance_seconds=webhook_tolerance_seconds,
        )
        tools.append(
            ComponentTool(
                component=webhook_verifier,
                name="paymos_verify_webhook",
                description=(
                    "Verify a Paymos X-Webhook-Signature header (t={unix},v1={hex}) against the raw "
                    "webhook body and return the validated event envelope."
                ),
            )
        )

    return tools
