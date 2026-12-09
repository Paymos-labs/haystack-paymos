"""Real Haystack Pipeline serialization, Pipeline.run(), ComponentTool, and Agent integration tests."""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
import pytest
from haystack import Pipeline, component
from haystack.components.agents import Agent
from haystack.core.errors import PipelineRuntimeError
from haystack.dataclasses import ChatMessage, ToolCall
from haystack.tools import ComponentTool
from haystack.utils import Secret

from paymos_haystack import (
    PaymosBalanceChecker,
    PaymosConfigurationError,
    PaymosInvoiceCreator,
    PaymosInvoiceLookup,
    PaymosWebhookVerifier,
    SignatureMismatchError,
    TimestampSkewError,
    build_webhook_signature_header,
    create_paymos_tools,
)


def _make_mock_transport() -> tuple[httpx.MockTransport, list[httpx.Request]]:
    requests_log: list[httpx.Request] = []
    invoices: dict[str, dict[str, Any]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        requests_log.append(request)
        if request.method == "POST" and request.url.path == "/v1/invoices":
            payload = json.loads(request.content.decode("utf-8"))
            inv_id = f"inv_hs_{len(invoices) + 1}"
            record = {
                "invoice_id": inv_id,
                "project_id": payload["project_id"],
                "status": "awaiting_client",
                "is_final": False,
                "is_test": True,
                "payment_url": f"https://pay.paymos.io/i/{inv_id}",
                "order": {
                    "external_id": payload["external_order_id"],
                    "amount": payload["amount"],
                    "currency": payload["currency"],
                },
            }
            invoices[inv_id] = record
            return httpx.Response(201, json=record)

        if request.method == "GET" and request.url.path.startswith("/v1/invoices/"):
            inv_id = request.url.path.rsplit("/", 1)[-1]
            if inv_id in invoices:
                return httpx.Response(200, json=invoices[inv_id])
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

        if request.method == "GET" and request.url.path == "/v1/balances":
            return httpx.Response(
                200,
                json=[
                    {"currency": "USDT", "available": "512.25"},
                    {"currency": "USDC", "available": "200.00"},
                    {"currency": "XAUT", "available": "0.50"},
                ],
            )

        return httpx.Response(404, json={"detail": "Not found"})

    return httpx.MockTransport(handler), requests_log


def test_pipeline_yaml_serialization_round_trip_and_zero_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_payment_key = "pk_test_NEVER_APPEAR_IN_YAML_1"
    secret_payment_val = "sk_test_NEVER_APPEAR_IN_YAML_2"
    secret_payout_key = "rk_test_NEVER_APPEAR_IN_YAML_3"
    secret_payout_val = "sk_test_NEVER_APPEAR_IN_YAML_4"
    secret_webhook_val = "whsec_NEVER_APPEAR_IN_YAML_5"

    monkeypatch.setenv("PAYMOS_API_KEY", secret_payment_key)
    monkeypatch.setenv("PAYMOS_API_SECRET", secret_payment_val)
    monkeypatch.setenv("PAYMOS_PAYOUT_API_KEY", secret_payout_key)
    monkeypatch.setenv("PAYMOS_PAYOUT_API_SECRET", secret_payout_val)
    monkeypatch.setenv("PAYMOS_WEBHOOK_SECRET", secret_webhook_val)

    pipeline = Pipeline()
    pipeline.add_component(
        "creator",
        PaymosInvoiceCreator(
            api_key=Secret.from_env_var("PAYMOS_API_KEY"),
            api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
            default_project_id="prj_yaml_1",
        ),
    )
    pipeline.add_component(
        "lookup",
        PaymosInvoiceLookup(
            api_key=Secret.from_env_var("PAYMOS_API_KEY"),
            api_secret=Secret.from_env_var("PAYMOS_API_SECRET"),
        ),
    )
    pipeline.add_component(
        "balances",
        PaymosBalanceChecker(
            api_key=Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
            api_secret=Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
        ),
    )
    pipeline.add_component(
        "verifier",
        PaymosWebhookVerifier(
            webhook_secret=Secret.from_env_var("PAYMOS_WEBHOOK_SECRET"),
            tolerance_seconds=300,
        ),
    )
    pipeline.connect("creator.invoice_id", "lookup.invoice_id")

    yaml_text = pipeline.dumps()

    # Zero raw secret values may ever appear in serialized YAML
    for raw_secret in (
        secret_payment_key,
        secret_payment_val,
        secret_payout_key,
        secret_payout_val,
        secret_webhook_val,
    ):
        assert raw_secret not in yaml_text

    # Environment variable references MUST be preserved
    assert "PAYMOS_API_KEY" in yaml_text
    assert "PAYMOS_API_SECRET" in yaml_text
    assert "PAYMOS_PAYOUT_API_KEY" in yaml_text
    assert "PAYMOS_PAYOUT_API_SECRET" in yaml_text
    assert "PAYMOS_WEBHOOK_SECRET" in yaml_text

    # Round-trip Pipeline.loads() restores real components with working Secret objects
    if "allowed_modules" in inspect.signature(Pipeline.loads).parameters:
        restored = Pipeline.loads(yaml_text, allowed_modules=["paymos_haystack.*"])
    else:
        restored = Pipeline.loads(yaml_text)
    restored_creator = restored.get_component("creator")
    restored_lookup = restored.get_component("lookup")
    restored_balances = restored.get_component("balances")
    restored_verifier = restored.get_component("verifier")

    assert isinstance(restored_creator, PaymosInvoiceCreator)
    assert isinstance(restored_lookup, PaymosInvoiceLookup)
    assert isinstance(restored_balances, PaymosBalanceChecker)
    assert isinstance(restored_verifier, PaymosWebhookVerifier)
    assert restored_creator.default_project_id == "prj_yaml_1"
    assert restored_creator.api_key.resolve_value() == secret_payment_key
    assert restored_creator.api_secret.resolve_value() == secret_payment_val
    assert restored_balances.api_key.resolve_value() == secret_payout_key
    assert restored_verifier.webhook_secret.resolve_value() == secret_webhook_val


def test_token_based_secret_refuses_serialization() -> None:
    creator = PaymosInvoiceCreator(
        api_key=Secret.from_token("pk_test_raw"),
        api_secret=Secret.from_token("sk_test_raw"),
    )
    with pytest.raises(ValueError, match="Cannot serialize token-based secret"):
        creator.to_dict()


def test_component_repr_redacts_secrets() -> None:
    secret_tokens = (
        "pk_test_RAW_TOKEN_NEVER_IN_REPR",
        "sk_test_RAW_TOKEN_NEVER_IN_REPR",
        "rk_test_RAW_TOKEN_NEVER_IN_REPR",
        "whsec_RAW_TOKEN_NEVER_IN_REPR",
    )
    comps = (
        PaymosInvoiceCreator(
            api_key=Secret.from_token(secret_tokens[0]),
            api_secret=Secret.from_token(secret_tokens[1]),
        ),
        PaymosInvoiceLookup(
            api_key=Secret.from_token(secret_tokens[0]),
            api_secret=Secret.from_token(secret_tokens[1]),
        ),
        PaymosBalanceChecker(
            api_key=Secret.from_token(secret_tokens[2]),
            api_secret=Secret.from_token(secret_tokens[1]),
        ),
        PaymosWebhookVerifier(
            webhook_secret=Secret.from_token(secret_tokens[3]),
        ),
    )
    for comp in comps:
        rendered = f"{repr(comp)}\n{str(comp)}"
        for token in secret_tokens:
            assert token not in rendered


def test_pipeline_run_create_and_lookup_invoice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_pipe")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_pipe")
    transport, requests_log = _make_mock_transport()

    pipeline = Pipeline()
    pipeline.add_component(
        "create_invoice",
        PaymosInvoiceCreator(default_project_id="prj_pipe_1", transport=transport),
    )
    pipeline.add_component(
        "lookup_invoice",
        PaymosInvoiceLookup(transport=transport),
    )
    pipeline.connect("create_invoice.invoice_id", "lookup_invoice.invoice_id")

    output = pipeline.run(
        {
            "create_invoice": {
                "amount": "99.00",
                "currency": "USD",
                "external_order_id": "pipe-ord-1",
            }
        }
    )
    assert output["lookup_invoice"]["status"] == "awaiting_client"
    assert output["lookup_invoice"]["invoice"]["invoice_id"] == "inv_hs_1"
    assert output["lookup_invoice"]["invoice"]["payment_url"] == "https://pay.paymos.io/i/inv_hs_1"
    assert len(requests_log) == 2
    assert requests_log[0].method == "POST"
    assert requests_log[0].url.path == "/v1/invoices"
    assert "network" not in json.loads(requests_log[0].content.decode("utf-8"))
    assert requests_log[1].method == "GET"
    assert requests_log[1].url.path == "/v1/invoices/inv_hs_1"


def test_pipeline_run_balance_checker_and_key_scopes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYMOS_PAYOUT_API_KEY", "rk_test_balance")
    monkeypatch.setenv("PAYMOS_PAYOUT_API_SECRET", "sk_test_balance")
    transport, requests_log = _make_mock_transport()

    pipeline = Pipeline()
    pipeline.add_component("balances", PaymosBalanceChecker(transport=transport))

    all_out = pipeline.run({})
    assert len(all_out["balances"]["balances"]) == 3
    assert all_out["balances"]["raw"]["balances"][2]["currency"] == "XAUT"
    assert requests_log[-1].url.path == "/v1/balances"

    filtered_out = pipeline.run({"balances": {"currency": "XAUT"}})
    assert filtered_out["balances"]["balances"] == [{"currency": "XAUT", "available": "0.50"}]
    assert len(filtered_out["balances"]["raw"]["balances"]) == 3

    # PaymosBalanceChecker rejects pk_* key
    wrong_scope_balance = PaymosBalanceChecker(
        api_key=Secret.from_token("pk_test_wrong"),
        api_secret=Secret.from_token("sk_test_wrong"),
        transport=transport,
    )
    with pytest.raises(PaymosConfigurationError, match="rk_"):
        wrong_scope_balance.run()

    # PaymosInvoiceCreator rejects rk_* key
    wrong_scope_creator = PaymosInvoiceCreator(
        api_key=Secret.from_token("rk_test_wrong"),
        api_secret=Secret.from_token("sk_test_wrong"),
        transport=transport,
    )
    with pytest.raises(PaymosConfigurationError, match="pk_"):
        wrong_scope_creator.run(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-wrong",
        )

    # PaymosInvoiceLookup requires pk_* and rejects rk_* fail-closed
    lookup_with_rk = PaymosInvoiceLookup(
        api_key=Secret.from_token("rk_test_lookup"),
        api_secret=Secret.from_token("sk_test_lookup"),
        transport=transport,
    )
    with pytest.raises(PaymosConfigurationError, match="pk_"):
        lookup_with_rk.run(invoice_id="inv_rk_1")

    # PaymosBalanceChecker defaults strictly to PAYMOS_PAYOUT_API_KEY / PAYMOS_PAYOUT_API_SECRET
    # (never falls back to PAYMOS_API_KEY / PAYMOS_API_SECRET)
    default_checker = PaymosBalanceChecker()
    assert default_checker.api_key.to_dict()["env_vars"] == ["PAYMOS_PAYOUT_API_KEY"]
    assert default_checker.api_secret.to_dict()["env_vars"] == ["PAYMOS_PAYOUT_API_SECRET"]
    monkeypatch.delenv("PAYMOS_PAYOUT_API_KEY", raising=False)
    monkeypatch.delenv("PAYMOS_PAYOUT_API_SECRET", raising=False)
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_only")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_only")
    with pytest.raises(ValueError, match="PAYMOS_PAYOUT_API_KEY"):
        default_checker.run()


@pytest.mark.parametrize(
    "bad_project_id",
    [
        "prj_1\x00evil",
        "prj_1\r\nX-Injected: 1",
        "prj_1\x1f",
        "prj_1\x7f",
        "prj_1\x85",
    ],
)
def test_invoice_creator_rejects_control_chars_in_default_project_id_at_init(bad_project_id: str) -> None:
    with pytest.raises(PaymosConfigurationError, match="control characters"):
        PaymosInvoiceCreator(default_project_id=bad_project_id)


def test_shared_caller_transport_survives_multiple_component_and_tool_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_shared")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_shared")
    monkeypatch.setenv("PAYMOS_PAYOUT_API_KEY", "rk_test_shared")
    monkeypatch.setenv("PAYMOS_PAYOUT_API_SECRET", "sk_test_payout_shared")

    class _StatefulSharedTransport(httpx.BaseTransport):
        def __init__(self) -> None:
            self.closed = False
            self.calls = 0

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if self.closed:
                raise RuntimeError("Shared transport was closed by component run()!")
            self.calls += 1
            if request.method == "POST" and request.url.path == "/v1/invoices":
                return httpx.Response(
                    201,
                    json={
                        "invoice_id": f"inv_shared_{self.calls}",
                        "status": "awaiting_client",
                        "payment_url": f"https://pay.paymos.io/i/inv_shared_{self.calls}",
                    },
                )
            if request.method == "GET" and request.url.path.startswith("/v1/invoices/"):
                inv_id = request.url.path.rsplit("/", 1)[-1]
                return httpx.Response(
                    200,
                    json={
                        "invoice_id": inv_id,
                        "status": "paid",
                        "payment_url": f"https://pay.paymos.io/i/{inv_id}",
                    },
                )
            if request.method == "GET" and request.url.path == "/v1/balances":
                return httpx.Response(200, json=[{"currency": "USDT", "available": "100.00"}])
            return httpx.Response(404, json={"detail": "Not found"})

        def close(self) -> None:
            self.closed = True

    transport = _StatefulSharedTransport()

    creator = PaymosInvoiceCreator(default_project_id="prj_shared", transport=transport)
    lookup = PaymosInvoiceLookup(transport=transport)
    checker = PaymosBalanceChecker(transport=transport)

    first = creator.run(amount="10.00", currency="USD", external_order_id="shared-1")
    second = creator.run(amount="20.00", currency="USD", external_order_id="shared-2")
    assert lookup.run(invoice_id=first["invoice_id"])["status"] == "paid"
    assert lookup.run(invoice_id=second["invoice_id"])["status"] == "paid"
    assert checker.run()["balances"][0]["currency"] == "USDT"
    assert transport.closed is False

    tools = {t.name: t for t in create_paymos_tools(default_project_id="prj_shared", transport=transport)}
    inv_out = tools["paymos_create_invoice"].invoke(amount="30.00", currency="USD", external_order_id="shared-3")
    assert tools["paymos_lookup_invoice"].invoke(invoice_id=inv_out["invoice_id"])["status"] == "paid"
    assert tools["paymos_check_balances"].invoke()["balances"][0]["available"] == "100.00"
    assert transport.closed is False
    assert transport.calls == 8


def test_pipeline_run_webhook_verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYMOS_WEBHOOK_SECRET", "whsec_pipe_secret")
    raw_body = json.dumps(
        {
            "event_id": "evt_pipe_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"invoice_id": "inv_pipe_1", "status": "paid"},
        },
        separators=(",", ":"),
    )
    valid_header = build_webhook_signature_header("whsec_pipe_secret", 1700000000, raw_body)

    pipeline = Pipeline()
    pipeline.add_component("verify", PaymosWebhookVerifier())
    out = pipeline.run(
        {
            "verify": {
                "raw_body": raw_body,
                "signature_header": valid_header,
                "now_seconds": 1700000000,
            }
        }
    )
    assert out["verify"]["verified"] is True
    assert out["verify"]["event_type"] == "invoice.paid"
    assert out["verify"]["event_id"] == "evt_pipe_1"
    assert out["verify"]["event"]["data"]["invoice_id"] == "inv_pipe_1"

    # Fail-closed on tampered body (both direct component call and wrapped PipelineRuntimeError)
    verifier_comp = PaymosWebhookVerifier()
    with pytest.raises(SignatureMismatchError):
        verifier_comp.run(
            raw_body=raw_body.replace("inv_pipe_1", "inv_tampered"),
            signature_header=valid_header,
            now_seconds=1700000000,
        )
    with pytest.raises(PipelineRuntimeError) as tampered_exc:
        pipeline.run(
            {
                "verify": {
                    "raw_body": raw_body.replace("inv_pipe_1", "inv_tampered"),
                    "signature_header": valid_header,
                    "now_seconds": 1700000000,
                }
            }
        )
    assert isinstance(tampered_exc.value.__cause__, SignatureMismatchError)

    # Fail-closed on replay skew (both direct component call and wrapped PipelineRuntimeError)
    with pytest.raises(TimestampSkewError):
        verifier_comp.run(
            raw_body=raw_body,
            signature_header=valid_header,
            now_seconds=1700000500,
        )
    with pytest.raises(PipelineRuntimeError) as skew_exc:
        pipeline.run(
            {
                "verify": {
                    "raw_body": raw_body,
                    "signature_header": valid_header,
                    "now_seconds": 1700000500,
                }
            }
        )
    assert isinstance(skew_exc.value.__cause__, TimestampSkewError)

    # Soft-branch mode (raise_on_failure=False) returns verified=False and empty event
    soft = PaymosWebhookVerifier(raise_on_failure=False)
    soft_out = soft.run(
        raw_body=raw_body,
        signature_header="t=1700000000,t=1700000000,v1=" + "a" * 64,
        now_seconds=1700000000,
    )
    assert soft_out == {"event": {}, "event_type": "", "event_id": "", "verified": False}

    # Negative tolerance rejected at init
    with pytest.raises(PaymosConfigurationError):
        PaymosWebhookVerifier(tolerance_seconds=-10)


@component
class _ScriptedAgentChatGenerator:
    """Deterministic local ChatGenerator driving real Haystack Agent tool calls."""

    def __init__(self) -> None:
        self.turn = 0

    @component.output_types(replies=List[ChatMessage])
    def run(
        self,
        messages: List[ChatMessage],
        tools: Optional[Any] = None,
        **kwargs: Any,
    ) -> Dict[str, List[ChatMessage]]:
        self.turn += 1
        if self.turn == 1:
            return {
                "replies": [
                    ChatMessage.from_assistant(
                        tool_calls=[
                            ToolCall(
                                id="tc_1",
                                tool_name="paymos_create_invoice",
                                arguments={
                                    "amount": "75.00",
                                    "currency": "USD",
                                    "external_order_id": "agent-ord-1",
                                },
                            ),
                            ToolCall(
                                id="tc_2",
                                tool_name="paymos_check_balances",
                                arguments={"currency": "USDT"},
                            ),
                        ]
                    )
                ]
            }
        if self.turn == 2:
            return {
                "replies": [
                    ChatMessage.from_assistant(
                        tool_calls=[
                            ToolCall(
                                id="tc_3",
                                tool_name="paymos_lookup_invoice",
                                arguments={"invoice_id": "inv_hs_1"},
                            )
                        ]
                    )
                ]
            }
        return {
            "replies": [
                ChatMessage.from_assistant("Invoice inv_hs_1 is awaiting_client and USDT balance is 512.25.")
            ]
        }


def test_create_paymos_tools_direct_invoke_and_real_haystack_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_agent")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_agent_NEVER_LEAK")
    monkeypatch.setenv("PAYMOS_PAYOUT_API_KEY", "rk_test_agent")
    monkeypatch.setenv("PAYMOS_PAYOUT_API_SECRET", "sk_test_payout_NEVER_LEAK")
    monkeypatch.setenv("PAYMOS_WEBHOOK_SECRET", "whsec_agent_NEVER_LEAK")

    transport, _ = _make_mock_transport()
    tools = create_paymos_tools(
        default_project_id="prj_agent_1",
        include_balance_tool=True,
        include_webhook_tool=True,
        transport=transport,
    )
    assert len(tools) == 4
    assert all(isinstance(t, ComponentTool) for t in tools)
    tool_map = {t.name: t for t in tools}
    assert set(tool_map) == {
        "paymos_create_invoice",
        "paymos_lookup_invoice",
        "paymos_check_balances",
        "paymos_verify_webhook",
    }

    # Verify OpenAI JSON schema generation and secret-free ComponentTool serialization
    try:
        from haystack.core.serialization import allow_deserialization_module

        allow_deserialization_module("paymos_haystack.*")
    except ImportError:
        pass

    for t in tools:
        assert isinstance(t.parameters, dict)
        assert t.parameters.get("type") == "object"
        serialized = json.dumps(t.to_dict())
        assert "sk_test_agent_NEVER_LEAK" not in serialized
        assert "sk_test_payout_NEVER_LEAK" not in serialized
        assert "whsec_agent_NEVER_LEAK" not in serialized
        rebuilt = ComponentTool.from_dict(t.to_dict())
        assert rebuilt.name == t.name

    # Verify optional webhook tool works via ComponentTool.invoke
    raw_wh = json.dumps(
        {
            "event_id": "evt_tool_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {"invoice_id": "inv_hs_1"},
        },
        separators=(",", ":"),
    )
    wh_sig = build_webhook_signature_header("whsec_agent_NEVER_LEAK", 1700000000, raw_wh)
    wh_out = tool_map["paymos_verify_webhook"].invoke(
        raw_body=raw_wh,
        signature_header=wh_sig,
        now_seconds=1700000000,
    )
    assert wh_out["verified"] is True
    assert wh_out["event_id"] == "evt_tool_1"

    # Execute REAL Haystack Agent loop invoking paymos_create_invoice, paymos_check_balances, paymos_lookup_invoice
    agent_tools = create_paymos_tools(
        default_project_id="prj_agent_1",
        include_balance_tool=True,
        transport=transport,
    )
    agent = Agent(
        chat_generator=_ScriptedAgentChatGenerator(),
        tools=agent_tools,
        system_prompt="You are a Paymos billing assistant.",
        raise_on_tool_invocation_failure=True,
    )
    result = agent.run(
        messages=[ChatMessage.from_user("Create an invoice for $75, check USDT balance, and verify invoice status.")]
    )
    assert "inv_hs_1" in result["last_message"].text
    tool_result_msgs = [m for m in result["messages"] if m.tool_call_result is not None]
    assert len(tool_result_msgs) == 3
    assert all(not m.tool_call_result.error for m in tool_result_msgs)


def test_examples_pipeline_demo_runs_offline(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_live_SENTINEL_MUST_NOT_LEAK")
    monkeypatch.delenv("PAYMOS_WEBHOOK_SECRET", raising=False)

    demo_path = Path(__file__).resolve().parents[1] / "examples" / "pipeline_demo.py"
    spec = importlib.util.spec_from_file_location("paymos_haystack_pipeline_demo", demo_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    module.run_demo(live=False)
    captured = capsys.readouterr().out
    assert "[Pipeline] Invoice status: awaiting_client" in captured
    assert "[Pipeline] Payment URL: https://pay.paymos.io/i/inv_demo_1" in captured
    assert "[Webhook] Verified: True invoice.paid evt_demo_1" in captured
    assert "[Agent] Final reply: Completed Paymos agent workflow with 2 tool results." in captured

    # Verify offline demo restored environment state without mutating or leaking live vars
    assert os.environ.get("PAYMOS_API_KEY") == "pk_live_SENTINEL_MUST_NOT_LEAK"
    assert "PAYMOS_WEBHOOK_SECRET" not in os.environ
