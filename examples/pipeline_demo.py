"""Runnable proof-of-use demo for paymos-haystack: Haystack Pipeline + Agent ComponentTool wiring.

Runs offline out of the box using an ``httpx.MockTransport`` so anyone can verify the full
pipeline, YAML secret-safe serialization, webhook verification, and Haystack Agent tool-calling
flow without live credentials.

To run against the live Paymos Sandbox or Production API (https://api.paymos.io), export:
    PAYMOS_API_KEY=pk_test_...
    PAYMOS_API_SECRET=sk_test_...
    PAYMOS_PAYOUT_API_KEY=rk_test_...
    PAYMOS_PAYOUT_API_SECRET=sk_test_...
    PAYMOS_WEBHOOK_SECRET=whsec_...
and run with ``--live --project-id prj_...``.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List, Optional

import httpx
from haystack import Pipeline, component
from haystack.components.agents import Agent
from haystack.dataclasses import ChatMessage, ToolCall
from haystack.utils import Secret

from paymos_haystack import (
    PaymosBalanceChecker,
    PaymosInvoiceCreator,
    PaymosInvoiceLookup,
    PaymosWebhookVerifier,
    build_webhook_signature_header,
    create_paymos_tools,
)


def _build_mock_transport() -> httpx.MockTransport:
    """In-memory mock Paymos Merchant API transport for offline verification."""
    invoices: Dict[str, Dict[str, Any]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization", "").startswith("HMAC-SHA256 ")
        assert request.headers.get("X-Request-Timestamp")

        if request.method == "POST" and request.url.path == "/v1/invoices":
            payload = json.loads(request.content.decode("utf-8"))
            invoice_id = f"inv_demo_{len(invoices) + 1}"
            record = {
                "invoice_id": invoice_id,
                "project_id": payload["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": f"https://pay.paymos.io/i/{invoice_id}",
                "order": {
                    "external_id": payload["external_order_id"],
                    "amount": payload["amount"],
                    "currency": payload["currency"],
                },
                "created_at": 1700000000,
                "updated_at": 1700000000,
            }
            invoices[invoice_id] = record
            return httpx.Response(201, json=record)

        if request.method == "GET" and request.url.path.startswith("/v1/invoices/"):
            invoice_id = request.url.path.rsplit("/", 1)[-1]
            record = invoices.get(invoice_id)
            if record is None:
                return httpx.Response(
                    404,
                    json={
                        "type": "about:blank",
                        "title": "Not Found",
                        "status": 404,
                        "detail": "Invoice not found.",
                        "code": "not_found",
                    },
                )
            return httpx.Response(200, json=record)

        if request.method == "GET" and request.url.path == "/v1/balances":
            return httpx.Response(
                200,
                json=[
                    {"currency": "USDT", "available": "1250.50"},
                    {"currency": "USDC", "available": "480.00"},
                    {"currency": "XAUT", "available": "0.25"},
                ],
            )

        return httpx.Response(404, json={"detail": "Not found"})

    return httpx.MockTransport(handler)


@component
class _DemoScriptedChatGenerator:
    """Deterministic local ChatGenerator demonstrating real Haystack Agent tool-calling."""

    def __init__(self, project_id: str) -> None:
        self._project_id = project_id
        self._step = 0

    @component.output_types(replies=List[ChatMessage])
    def run(
        self,
        messages: List[ChatMessage],
        tools: Optional[Any] = None,
        **kwargs: Any,
    ) -> Dict[str, List[ChatMessage]]:
        self._step += 1
        if self._step == 1:
            return {
                "replies": [
                    ChatMessage.from_assistant(
                        tool_calls=[
                            ToolCall(
                                id="call_1",
                                tool_name="paymos_create_invoice",
                                arguments={
                                    "project_id": self._project_id,
                                    "amount": "49.00",
                                    "currency": "USD",
                                    "external_order_id": "agent-order-001",
                                },
                            ),
                            ToolCall(
                                id="call_2",
                                tool_name="paymos_check_balances",
                                arguments={"currency": "USDT"},
                            ),
                        ]
                    )
                ]
            }

        tool_outputs = [m.tool_call_result.result for m in messages if m.tool_call_result is not None]
        return {
            "replies": [
                ChatMessage.from_assistant(
                    f"Completed Paymos agent workflow with {len(tool_outputs)} tool results."
                )
            ]
        }


_OFFLINE_DEMO_ENV: Dict[str, str] = {
    "PAYMOS_API_KEY": "pk_test_demo_key",
    "PAYMOS_API_SECRET": "sk_test_demo_secret",
    "PAYMOS_PAYOUT_API_KEY": "rk_test_demo_key",
    "PAYMOS_PAYOUT_API_SECRET": "sk_test_demo_payout_secret",
    "PAYMOS_WEBHOOK_SECRET": "whsec_demo_secret",
}


def run_demo(*, live: bool = False, project_id: str = "prj_demo_001") -> None:
    transport: Optional[httpx.BaseTransport] = None
    saved_env: Dict[str, Optional[str]] = {}
    if not live:
        for key, demo_value in _OFFLINE_DEMO_ENV.items():
            saved_env[key] = os.environ.get(key)
            os.environ[key] = demo_value
        transport = _build_mock_transport()

    try:
        # 1. Haystack Pipeline: create invoice -> look up invoice status
        pipeline = Pipeline()
        pipeline.add_component(
            "create_invoice",
            PaymosInvoiceCreator(
                api_key=Secret.from_env_var("PAYMOS_API_KEY"),
                api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
                default_project_id=project_id,
                transport=transport,
            ),
        )
        pipeline.add_component(
            "lookup_invoice",
            PaymosInvoiceLookup(
                api_key=Secret.from_env_var("PAYMOS_API_KEY"),
                api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
                transport=transport,
            ),
        )
        pipeline.connect("create_invoice.invoice_id", "lookup_invoice.invoice_id")

        # Verify secret-safe YAML serialization
        yaml_snapshot = pipeline.dumps()
        assert "sk_test_demo_secret" not in yaml_snapshot
        assert "PAYMOS_API_SECRET" in yaml_snapshot

        pipeline_out = pipeline.run(
            {
                "create_invoice": {
                    "amount": "49.00",
                    "currency": "USD",
                    "external_order_id": "pipeline-order-001",
                }
            }
        )
        print("[Pipeline] Invoice status:", pipeline_out["lookup_invoice"]["status"])
        print("[Pipeline] Payment URL:", pipeline_out["lookup_invoice"]["invoice"]["payment_url"])

        # 2. Read-only merchant balance check
        balance_checker = PaymosBalanceChecker(
            api_key=Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
            api_secret=Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
            transport=transport,
        )
        balance_out = balance_checker.run()
        print("[Balances] Assets:", balance_out["balances"])

        # 3. Fail-closed webhook verification
        raw_webhook_body = json.dumps(
            {
                "event_id": "evt_demo_1",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": 1700000000,
                "data": {"invoice_id": pipeline_out["lookup_invoice"]["invoice"]["invoice_id"]},
            },
            separators=(",", ":"),
        )
        sig_header = build_webhook_signature_header(
            os.environ["PAYMOS_WEBHOOK_SECRET"],
            1700000000,
            raw_webhook_body,
        )
        verifier = PaymosWebhookVerifier(webhook_secret=Secret.from_env_var("PAYMOS_WEBHOOK_SECRET"))
        verified = verifier.run(
            raw_body=raw_webhook_body,
            signature_header=sig_header,
            now_seconds=1700000000,
        )
        print("[Webhook] Verified:", verified["verified"], verified["event_type"], verified["event_id"])

        # 4. Haystack Agent with create_paymos_tools()
        tools = create_paymos_tools(
            api_key=Secret.from_env_var("PAYMOS_API_KEY"),
            api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
            payout_api_key=Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
            payout_api_secret=Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
            default_project_id=project_id,
            transport=transport,
        )
        agent = Agent(
            chat_generator=_DemoScriptedChatGenerator(project_id=project_id),
            tools=tools,
            system_prompt="You manage Paymos invoices and read-only balances.",
        )
        agent_out = agent.run(messages=[ChatMessage.from_user("Create a $49 invoice and check USDT balance.")])
        print("[Agent] Final reply:", agent_out["last_message"].text)
    finally:
        for key, previous in saved_env.items():
            if previous is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = previous


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the paymos-haystack Pipeline and Agent demo.")
    parser.add_argument("--live", action="store_true", help="Call live https://api.paymos.io using env vars.")
    parser.add_argument("--project-id", default="prj_demo_001", help="Paymos project ID (e.g. prj_...).")
    args = parser.parse_args()
    run_demo(live=args.live, project_id=args.project_id)
