"""Canonical Paymos signing and dual-v1 webhook conformance tests (all 20 contract.json vectors)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from paymos_haystack.signing import (
    PaymosWebhookVerificationError,
    SignatureMismatchError,
    TimestampSkewError,
    build_signed_headers,
    build_webhook_signature_header,
    canonicalize_query,
    construct_webhook_event,
    parse_webhook_signature_header,
    sha256_hex,
    sign_request,
    sign_webhook_payload,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
CONTRACT: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
VECTORS: dict[str, Any] = CONTRACT["vectors"]
TON_VECTORS: list[dict[str, Any]] = VECTORS["ton_webhooks"]["vectors"]


def _walk_path(obj: dict[str, Any], path: list[str]) -> Any:
    current: Any = obj
    for segment in path:
        current = current[segment]
    return current


def test_monorepo_contract_fixture_in_sync() -> None:
    """Ensure bundled contract.json matches monorepo sdk-conformance/contract.json when present."""
    monorepo_contract = Path(__file__).resolve().parents[2] / "sdk-conformance" / "contract.json"
    if monorepo_contract.is_file():
        assert json.loads(monorepo_contract.read_text(encoding="utf-8")) == CONTRACT


def test_vector_01_post_signing() -> None:
    vec = VECTORS["post_signing"]
    assert sha256_hex(vec["body"]) == vec["body_sha256"]

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == "1700000000"

    headers = build_signed_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert headers["Authorization"] == vec["authorization"]
    assert headers["X-Request-Timestamp"] == "1700000000"
    assert headers["Content-Type"] == "application/json"
    assert headers["User-Agent"] == "paymos-haystack/1.0.0"


def test_vector_02_post_empty_body_signing() -> None:
    vec = VECTORS["post_empty_body_signing"]
    assert sha256_hex("") == ""
    assert sha256_hex(b"") == ""
    assert sha256_hex(None) == ""

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="

    headers = build_signed_headers(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body="",
    )
    assert "Content-Type" not in headers


def test_vector_03_get_query_signing() -> None:
    vec = VECTORS["get_query_signing"]
    canonical_q = canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert canonical_q == vec["query"]

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=canonical_q,
        body=vec["body"],
    )
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert signed.signature == vec["signature"]


def test_vector_04_dual_v1_webhook_signature() -> None:
    vec = VECTORS["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert (
        sign_webhook_payload(vec["secret"], vec["timestamp"], vec["raw_body"])
        == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )

    result = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert result.valid is True
    assert result.matched_index == 1
    assert result.signature_count == 2
    assert result.skew_seconds == 0

    event = construct_webhook_event(
        vec["raw_body"].encode("utf-8"),
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"


def test_total_canonical_vector_count_is_20() -> None:
    """Confirm 3 request-signing + 1 dual-v1 webhook + 16 TON webhook vectors = 20 total."""
    assert len(TON_VECTORS) == 16
    assert 3 + 1 + len(TON_VECTORS) == 20


@pytest.mark.parametrize("vector", TON_VECTORS, ids=[v["name"] for v in TON_VECTORS])
def test_vectors_05_to_20_ton_webhooks(vector: dict[str, Any]) -> None:
    secret = VECTORS["ton_webhooks"]["secret"]
    now = VECTORS["ton_webhooks"]["now"]

    assert verify_webhook_signature(
        vector["raw_body"],
        vector["header"],
        secret,
        tolerance_seconds=300,
        now_seconds=now,
    )

    event = construct_webhook_event(
        vector["raw_body"].encode("utf-8"),
        vector["header"],
        secret,
        tolerance_seconds=300,
        now_seconds=now,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    for expectation in vector["expect"]:
        assert _walk_path(event["data"], expectation["path"]) == expectation["value"]


def test_webhook_rejects_tampered_body_and_wrong_secret() -> None:
    vec = VECTORS["webhook"]
    tampered = vec["raw_body"].replace("inv_123", "inv_999")

    assert not verify_webhook_signature(tampered, vec["header"], vec["secret"], now_seconds=vec["now"])
    with pytest.raises(SignatureMismatchError):
        construct_webhook_event(tampered, vec["header"], vec["secret"], now_seconds=vec["now"])

    assert not verify_webhook_signature(vec["raw_body"], vec["header"], "whsec_wrong", now_seconds=vec["now"])
    with pytest.raises(SignatureMismatchError):
        construct_webhook_event(vec["raw_body"], vec["header"], "whsec_wrong", now_seconds=vec["now"])


def test_webhook_replay_window_and_tolerance_boundaries() -> None:
    vec = VECTORS["webhook"]
    ts = vec["timestamp"]

    # Exact 300s boundaries succeed
    assert verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=ts + 300)
    assert verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=ts - 300)

    # 301s skew in either direction fails closed with TimestampSkewError
    assert not verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=ts + 301)
    assert not verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=ts - 301)
    with pytest.raises(TimestampSkewError):
        construct_webhook_event(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=300, now_seconds=ts + 301)

    # Negative and boolean tolerances fail closed
    assert not verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=-1, now_seconds=ts)
    assert not verify_webhook_signature(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=True, now_seconds=ts)  # type: ignore[arg-type]
    with pytest.raises(PaymosWebhookVerificationError):
        construct_webhook_event(vec["raw_body"], vec["header"], vec["secret"], tolerance_seconds=-5, now_seconds=ts)


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "   ",
        f"t=1700000000,t=1700000000,v1={VECTORS['webhook']['signature']}",  # duplicate t=
        f"t=0,v1={VECTORS['webhook']['signature']}",  # zero t=
        f"t=01700000000,v1={VECTORS['webhook']['signature']}",  # leading-zero t=
        "t=1700000000",  # missing v1
        f"v1={VECTORS['webhook']['signature']}",  # missing t
        "t=1700000000,v1=not-64-hex",  # invalid v1
        f"t=1700000000,v1={VECTORS['webhook']['signature']},",  # trailing comma
        f"t=1700000000,v1={VECTORS['webhook']['signature']}\r\n",  # CRLF
        f"t=1700000000,v1={VECTORS['webhook']['signature']}\u2028",  # Unicode line separator
        f"t=1700000000,v1={VECTORS['webhook']['signature']}\u00a0",  # NBSP
        f"\ufefft=1700000000,v1={VECTORS['webhook']['signature']}",  # UTF-8 BOM
        f"t=1700000000,v1={VECTORS['webhook']['signature']},x=caf\u00e9",  # non-ASCII extension
    ],
)
def test_webhook_rejects_malformed_and_duplicate_timestamp_headers(bad_header: str) -> None:
    vec = VECTORS["webhook"]
    assert parse_webhook_signature_header(bad_header) is None
    assert not verify_webhook_signature(vec["raw_body"], bad_header, vec["secret"], now_seconds=vec["now"])
    with pytest.raises(SignatureMismatchError):
        construct_webhook_event(vec["raw_body"], bad_header, vec["secret"], now_seconds=vec["now"])


def test_webhook_dual_v1_rotation_helper_and_utf8_bytes() -> None:
    raw = '{"event_id":"evt_utf8","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"café €"}}'.encode(
        "utf-8"
    )
    header = build_webhook_signature_header(
        "whsec_old_key",
        1700000000,
        raw,
        secondary_secret="whsec_new_key",
    )
    assert verify_webhook_signature(raw, header, "whsec_old_key", now_seconds=1700000000)
    assert verify_webhook_signature(raw, header, "whsec_new_key", now_seconds=1700000000)
    assert not verify_webhook_signature(raw, header, "whsec_other", now_seconds=1700000000)
