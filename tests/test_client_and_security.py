"""Client SSRF hardening, amount/currency/network validation, payment_url checks, retries, and redaction tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from paymos_haystack import (
    CRYPTO_ASSETS,
    DEFAULT_BASE_URL,
    DEPOSIT_NETWORKS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WITHDRAWAL_NETWORKS,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    build_signed_headers,
    is_valid_base_url,
    is_valid_decimal_amount,
    normalize_base_url,
    validate_payment_url,
)
from paymos_haystack.constants import MAX_RESPONSE_BYTES

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
CONTRACT: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_canonical_paymos_constants() -> None:
    assert DEFAULT_BASE_URL == "https://api.paymos.io"
    assert USER_AGENT == "paymos-haystack/1.0.0"
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_ASSETS == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}
    assert len(FIAT_CURRENCIES) == 45
    assert len(set(FIAT_CURRENCIES)) == 45
    assert set(FIAT_CURRENCIES).isdisjoint(set(CRYPTO_ASSETS))
    assert len(SUPPORTED_CURRENCIES) == 50


@pytest.mark.parametrize(
    "valid_url,expected",
    [
        ("https://api.paymos.io", "https://api.paymos.io"),
        ("https://api.paymos.io/", "https://api.paymos.io"),
        ("https://API.PAYMOS.IO:443/", "https://api.paymos.io"),
        ("https://api.paymos.io:8443", "https://api.paymos.io:8443"),
        ("https://93.184.216.34", "https://93.184.216.34"),
        ("https://[2606:2800:220:1:248:1893:25c8:1946]", "https://[2606:2800:220:1:248:1893:25c8:1946]"),
    ],
)
def test_base_url_accepts_public_https_origins(valid_url: str, expected: str) -> None:
    assert is_valid_base_url(valid_url)
    assert normalize_base_url(valid_url) == expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.paymos.io",
        "ftp://api.paymos.io",
        "https://localhost",
        "https://localhost.",
        "https://sub.localhost",
        "https://service.local",
        "https://foo.local.",
        "https://metadata.google.internal",
        "https://metadata.google.internal.",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://0.0.0.0",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[fe80::1]",
        "https://[fe80::1%25eth0]",
        "https://[2606:2800:220:1:248:1893:25c8:1946%25eth0]",
        "https://[fc00::1]",
        "https://[2001:db8::1]",
        "https://[2002:c000:0204::1]",
        "https://0x7f000001",
        "https://2130706433",
        "https://0177.0.0.1",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?foo=bar",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\r\n",
        "https://api.paymos.io:0",
        "https://api.paymos.io:0443",
        "https://api.paymos.io:70000",
        "https://singlelabel",
    ],
)
def test_base_url_blocks_ssrf_and_malformed_urls(bad_url: str) -> None:
    assert not is_valid_base_url(bad_url)
    with pytest.raises(PaymosConfigurationError):
        PaymosClient("pk_test_key", "sk_test_secret", base_url=bad_url)


@pytest.mark.parametrize(
    "valid_amount",
    [
        "1",
        "0.01",
        "49.00",
        "0.000000000000000001",
        "12345678901234567890",
        "12345678901234567890.123456789012345678",
    ],
)
def test_decimal_amount_valid(valid_amount: str) -> None:
    assert is_valid_decimal_amount(valid_amount)


@pytest.mark.parametrize(
    "bad_amount",
    [
        "",
        "0",
        "0.00",
        "-10.00",
        "+10.00",
        "01.00",
        " 10.00",
        "10.00 ",
        "1e5",
        "NaN",
        "123456789012345678901",  # 21 int digits
        "1." + "1" * 19,  # 19 frac digits
        "10.",
        ".50",
    ],
)
def test_decimal_amount_rejected(bad_amount: str) -> None:
    assert not is_valid_decimal_amount(bad_amount)
    client = PaymosClient("pk_test_key", "sk_test_secret", transport=httpx.MockTransport(lambda _: httpx.Response(200)))
    with client:
        with pytest.raises(PaymosConfigurationError):
            client.create_invoice(
                project_id="prj_1",
                amount=bad_amount,
                currency="USD",
                external_order_id="ord-1",
            )


def test_fiat_invoice_omits_network_and_rejects_explicit_network() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(
            201,
            json={
                "invoice_id": "inv_fiat_1",
                "status": "awaiting_client",
                "payment_url": "https://pay.paymos.io/i/inv_fiat_1",
            },
        )

    with PaymosClient("pk_test_key", "sk_test_secret", transport=httpx.MockTransport(handler)) as client:
        inv = client.create_invoice(
            project_id="prj_1",
            amount="47.00",
            currency="usd",
            external_order_id="order-fiat-1",
        )
        assert inv["invoice_id"] == "inv_fiat_1"
        assert "network" not in captured[0]
        assert captured[0]["currency"] == "USD"

        with pytest.raises(PaymosConfigurationError, match="fiat"):
            client.create_invoice(
                project_id="prj_1",
                amount="47.00",
                currency="EUR",
                external_order_id="order-fiat-2",
                network="TRC20",
            )


def test_crypto_invoice_validates_currency_and_deposit_network() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            201,
            json={
                "invoice_id": "inv_crypto_1",
                "status": "awaiting_client",
                "payment_url": "https://pay.paymos.io/i/inv_crypto_1",
            },
        )

    with PaymosClient("pk_test_key", "sk_test_secret", transport=httpx.MockTransport(handler)) as client:
        # NEAR and SUI are valid deposit networks
        client.create_invoice(
            project_id="prj_1",
            amount="25.00",
            currency="USDT",
            network="near",
            external_order_id="order-near-1",
        )
        assert captured[-1]["network"] == "NEAR"

        # XAUT (gold-backed asset) is supported
        client.create_invoice(
            project_id="prj_1",
            amount="0.1",
            currency="XAUT",
            network="ERC20",
            external_order_id="order-xaut-1",
        )
        assert captured[-1]["currency"] == "XAUT"
        assert captured[-1]["network"] == "ERC20"

        # Unsupported currencies and networks fail closed
        for bad_currency in ("BTC", "ETH", "DOGE", "FAKE"):
            with pytest.raises(PaymosConfigurationError, match="Unsupported currency"):
                client.create_invoice(
                    project_id="prj_1",
                    amount="10.00",
                    currency=bad_currency,
                    external_order_id="order-bad-cur",
                )

        with pytest.raises(PaymosConfigurationError, match="Unsupported deposit network"):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USDT",
                network="BITCOIN",
                external_order_id="order-bad-net",
            )

        with pytest.raises(PaymosConfigurationError, match="wgt_"):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="wgt_reserved",
            )


@pytest.mark.parametrize(
    "bad_payment_url",
    [
        "http://pay.paymos.io/i/inv_1",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "https://127.0.0.1/i/inv_1",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pass@pay.paymos.io/i/inv_1",
        "https://pay.paymos.io/i/inv_1\r\nX-Injected: 1",
    ],
)
def test_strict_https_payment_url_enforcement(bad_payment_url: str) -> None:
    with pytest.raises(PaymosError):
        validate_payment_url(bad_payment_url)

    transport = httpx.MockTransport(
        lambda _: httpx.Response(
            201,
            json={"invoice_id": "inv_1", "status": "awaiting_client", "payment_url": bad_payment_url},
        )
    )
    with PaymosClient("pk_test_key", "sk_test_secret", transport=transport) as client:
        with pytest.raises(PaymosError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord-url-check",
            )


def test_secret_redaction_in_repr_and_errors() -> None:
    api_key = "rk_live_SENSITIVE_KEY_12345"
    api_secret = "sk_live_SUPER_SECRET_67890"

    def echoing_error_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            headers={"X-Echo": f"HMAC-SHA256 {api_key}:abc123"},
            json={
                "type": "about:blank",
                "title": "Unauthorized",
                "status": 401,
                "detail": f"Invalid secret {api_secret} for key {api_key} and whsec_leaked_999",
                "code": "invalid_signature",
            },
        )

    with PaymosClient(api_key, api_secret, transport=httpx.MockTransport(echoing_error_handler)) as client:
        rendered = repr(client)
        assert "rk_live_***" in rendered
        assert api_key not in rendered
        assert api_secret not in rendered
        assert "[REDACTED]" in rendered

        with pytest.raises(PaymosApiError) as exc_info:
            client.get_balances()

        err = exc_info.value
        assert err.status == 401
        assert err.code == "invalid_signature"
        msg = str(err)
        assert api_secret not in msg
        assert api_key not in msg
        assert "whsec_leaked_999" not in msg
        assert api_secret not in err.raw_body
        assert api_key not in err.headers["x-echo"]


def test_problem_details_flat_and_multi_from_contract() -> None:
    flat = CONTRACT["vectors"]["problem_details"]["flat"]
    multi = CONTRACT["vectors"]["problem_details"]["multi"]

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=0,
        transport=httpx.MockTransport(lambda _: httpx.Response(409, json=flat)),
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.get_invoice("inv_1")
        assert exc_info.value.code == "conflict"
        assert exc_info.value.field == "client_request_id"

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=0,
        transport=httpx.MockTransport(lambda _: httpx.Response(400, json=multi)),
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.get_invoice("inv_1")
        assert exc_info.value.code == "validation_failed"
        assert exc_info.value.errors[0]["field"] == "address"


def test_list_invoices_canonical_query_and_retry_rules() -> None:
    calls: list[httpx.Request] = []
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "1"}, json={"detail": "Slow down"})
        return httpx.Response(200, json={"items": [], "next_cursor": None})

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        clock=lambda: 1700000000,
        sleep=sleeps.append,
        transport=httpx.MockTransport(handler),
    ) as client:
        page = client.list_invoices(
            limit=50,
            project_id="prj/a",
            status=["paid_over", "paid"],
        )
        assert page == {"items": [], "next_cursor": None}
        assert len(calls) == 2
        assert sleeps == [1.0]
        assert (
            calls[0].headers["Authorization"]
            == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
        )


def test_redirect_not_followed_and_path_traversal_blocked() -> None:
    def redirect_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=0,
        transport=httpx.MockTransport(redirect_handler),
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.get_invoice("inv_1")
        assert exc_info.value.status == 302

        for bad_id in ("../etc", "inv/1", "inv\\1", "..", "inv_1\x00"):
            with pytest.raises(PaymosConfigurationError):
                client.get_invoice(bad_id)


@pytest.mark.parametrize(
    "bad_ua",
    [
        "",
        "   ",
        "paymos/1.0\r\nX-Injected: evil",
        "paymos/1.0\nX-Injected: evil",
        "paymos/1.0\rX-Injected: evil",
        "paymos/1.0\x00evil",
        "paymos/1.0\x85evil",
        "paymos/1.0 caf\u00e9",
        123,
    ],
)
def test_build_signed_headers_rejects_unsafe_user_agent(bad_ua: Any) -> None:
    with pytest.raises(ValueError, match="user_agent"):
        build_signed_headers(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp=1700000000,
            method="GET",
            path="/v1/invoices",
            user_agent=bad_ua,
        )


def test_post_does_not_retry_5xx_or_transport_errors_while_get_does() -> None:
    # 1. POST must NOT retry on 5xx
    post_5xx_calls = 0
    post_5xx_sleeps: list[float] = []

    def post_500_handler(_: httpx.Request) -> httpx.Response:
        nonlocal post_5xx_calls
        post_5xx_calls += 1
        return httpx.Response(503, json={"detail": "Service unavailable"})

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=2,
        sleep=post_5xx_sleeps.append,
        transport=httpx.MockTransport(post_500_handler),
    ) as client:
        with pytest.raises(PaymosApiError) as exc_info:
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord-no-retry-5xx",
            )
        assert exc_info.value.status == 503
        assert post_5xx_calls == 1
        assert post_5xx_sleeps == []

    # 2. POST must NOT retry on transport errors
    post_err_calls = 0
    post_err_sleeps: list[float] = []

    def post_connect_error(request: httpx.Request) -> httpx.Response:
        nonlocal post_err_calls
        post_err_calls += 1
        raise httpx.ConnectError("connection reset", request=request)

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=2,
        sleep=post_err_sleeps.append,
        transport=httpx.MockTransport(post_connect_error),
    ) as client:
        with pytest.raises(PaymosError, match="Paymos request failed"):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id="ord-no-retry-net",
            )
        assert post_err_calls == 1
        assert post_err_sleeps == []

    # 3. GET DOES retry on 5xx and transport errors
    get_calls = 0
    get_sleeps: list[float] = []

    def get_flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal get_calls
        get_calls += 1
        if get_calls == 1:
            raise httpx.ConnectError("transient network drop", request=request)
        if get_calls == 2:
            return httpx.Response(500, json={"detail": "transient server error"})
        return httpx.Response(
            200,
            json={"invoice_id": "inv_ok", "status": "paid", "payment_url": "https://pay.paymos.io/i/inv_ok"},
        )

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=2,
        sleep=get_sleeps.append,
        transport=httpx.MockTransport(get_flaky_handler),
    ) as client:
        inv = client.get_invoice("inv_ok")
        assert inv["status"] == "paid"
        assert get_calls == 3
        assert len(get_sleeps) == 2


def test_max_response_bytes_enforced_for_content_length_and_chunked_streams() -> None:
    # 1. Declared Content-Length exceeding MAX_RESPONSE_BYTES
    def huge_cl_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)},
            content=b"",
        )

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=0,
        transport=httpx.MockTransport(huge_cl_handler),
    ) as client:
        with pytest.raises(PaymosError, match="maximum allowed size"):
            client.get_invoice("inv_huge_cl")

    # 2. Headerless / chunked stream exceeding MAX_RESPONSE_BYTES
    class _OversizedStream(httpx.SyncByteStream):
        def __iter__(self):
            chunk = b"x" * 65_536
            total = 0
            while total <= MAX_RESPONSE_BYTES + 65_536:
                total += len(chunk)
                yield chunk

    def chunked_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_OversizedStream())

    with PaymosClient(
        "pk_test_key",
        "sk_test_secret",
        max_retries=0,
        transport=httpx.MockTransport(chunked_handler),
    ) as client:
        with pytest.raises(PaymosError, match="maximum allowed size"):
            client.get_invoice("inv_huge_stream")


def test_caller_owned_transport_is_never_closed_by_paymos_client() -> None:
    class _StatefulTransport(httpx.BaseTransport):
        def __init__(self) -> None:
            self.closed = False
            self.calls = 0

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if self.closed:
                raise RuntimeError("Caller transport was closed prematurely!")
            self.calls += 1
            return httpx.Response(
                200,
                json={"invoice_id": "inv_1", "status": "paid", "payment_url": "https://pay.paymos.io/i/inv_1"},
            )

        def close(self) -> None:
            self.closed = True

    transport = _StatefulTransport()
    with PaymosClient("pk_test_key", "sk_test_secret", transport=transport) as client1:
        assert client1.get_invoice("inv_1")["status"] == "paid"
    assert transport.closed is False

    with PaymosClient("pk_test_key", "sk_test_secret", transport=transport) as client2:
        assert client2.get_invoice("inv_1")["status"] == "paid"
    assert transport.closed is False
    assert transport.calls == 2

