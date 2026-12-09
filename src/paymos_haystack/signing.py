"""Canonical Paymos HMAC-SHA256 request signing, dual-v1 webhook verification, and secret redaction."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, unquote

from .constants import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_RETRY_DELAY_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    REDACTED,
    TIMESTAMP_HEADER,
    USER_AGENT,
    WEBHOOK_SIGNATURE_HEADER,
)

# Printable ASCII (0x21..0x7E) excluding space (0x20) and colon (0x3A).
_VALID_API_KEY_RE = re.compile(r"^[!-9;-~]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_INVALID_PATH_RE = re.compile(r"[\x00-\x1f\x7f\s?#\\]")
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
# Strictly positive Unix timestamp (1..12 ASCII digits, no leading zeros).
_POSITIVE_UNIX_TS_RE = re.compile(r"^[1-9][0-9]{0,11}$", re.ASCII)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]+"),
    re.compile(r"\bwhsec_[A-Za-z0-9_-]+"),
    re.compile(r"HMAC-SHA256\s+[^\s,;\"']+", re.IGNORECASE),
    re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE),
)


class PaymosError(Exception):
    """Base exception for paymos-haystack errors."""


class PaymosConfigurationError(PaymosError, ValueError):
    """Raised when credentials, base URL, or input parameters are invalid."""


class PaymosWebhookVerificationError(PaymosError):
    """Base exception for failed Paymos webhook verification."""


class SignatureMismatchError(PaymosWebhookVerificationError):
    """Raised when X-Webhook-Signature is missing, malformed, or fails HMAC verification."""


class TimestampSkewError(PaymosWebhookVerificationError):
    """Raised when the webhook timestamp falls outside the configured replay tolerance window."""


def sanitize_error_message(message: str, secrets: Iterable[str] | None = None) -> str:
    """Redact explicit secrets and common Paymos credential patterns from text."""
    sanitized = str(message)
    if secrets is not None:
        unique_secrets = sorted(
            {secret for secret in secrets if isinstance(secret, str) and secret},
            key=len,
            reverse=True,
        )
        for secret in unique_secrets:
            sanitized = sanitized.replace(secret, REDACTED)

    for pattern in _SECRET_PATTERNS:
        sanitized = pattern.sub(REDACTED, sanitized)

    return sanitized


def mask_api_key(api_key: str | None) -> str:
    """Return a non-sensitive masked display form of a Paymos API key."""
    if not isinstance(api_key, str) or not api_key:
        return REDACTED
    for prefix in ("pk_live_", "pk_test_", "rk_live_", "rk_test_"):
        if api_key.startswith(prefix):
            return f"{prefix}***"
    return REDACTED


def _sanitize_value(value: Any, secrets: Iterable[str] | None) -> Any:
    if isinstance(value, str):
        return sanitize_error_message(value, secrets)
    if isinstance(value, list):
        return [_sanitize_value(item, secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item, secrets) for item in value)
    if isinstance(value, dict):
        return {
            sanitize_error_message(str(k), secrets): _sanitize_value(v, secrets)
            for k, v in value.items()
        }
    return value


def parse_problem_details(raw_body: str, status: int | None = None) -> dict[str, Any] | None:
    """Parse RFC 9457 / RFC 7807 Paymos Problem Details payloads."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if isinstance(parsed_status, bool) or not isinstance(parsed_status, int) or parsed_status != status:
            return None

    has_marker = any(
        isinstance(parsed.get(k), str) for k in ("type", "title", "detail", "code")
    ) or isinstance(parsed.get("errors"), list)
    if not has_marker:
        return None

    raw_errors = parsed.get("errors")
    errors: list[dict[str, Any]] = (
        [dict(item) for item in raw_errors if isinstance(item, dict)] if isinstance(raw_errors, list) else []
    )
    raw_field = parsed.get("field")
    result: dict[str, Any] = {
        "type": str(parsed["type"]) if isinstance(parsed.get("type"), str) else None,
        "title": str(parsed["title"]) if isinstance(parsed.get("title"), str) else None,
        "status": parsed_status if isinstance(parsed_status, int) and not isinstance(parsed_status, bool) else status,
        "detail": str(parsed["detail"]) if isinstance(parsed.get("detail"), str) else None,
        "code": str(parsed["code"]) if isinstance(parsed.get("code"), str) else None,
        "field": str(raw_field) if isinstance(raw_field, str) else None,
        "errors": errors,
    }
    if isinstance(parsed.get("trace_id"), str):
        result["trace_id"] = parsed["trace_id"]
    return result


def parse_retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    """Parse an HTTP ``Retry-After`` header as non-negative seconds."""
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_RETRY_DELAY_SECONDS
        try:
            return float(int(significant))
        except (ValueError, OverflowError):
            return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


class PaymosApiError(PaymosError):
    """Raised when the Paymos Merchant API returns a non-2xx HTTP response."""

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Iterable[str] | None = None,
    ) -> None:
        secrets_tuple = tuple(secrets) if secrets is not None else ()
        self.status = status
        self.raw_body = sanitize_error_message(raw_body, secrets_tuple)
        self.headers = {
            sanitize_error_message(str(k).lower(), secrets_tuple): sanitize_error_message(str(v), secrets_tuple)
            for k, v in (headers or {}).items()
        }
        raw_problem = parse_problem_details(raw_body, status=status)
        self.problem: dict[str, Any] | None = (
            _sanitize_value(raw_problem, secrets_tuple) if raw_problem is not None else None
        )
        self.code: str | None = self.problem.get("code") if self.problem else None
        self.field: str | None = self.problem.get("field") if self.problem else None
        self.title: str | None = self.problem.get("title") if self.problem else None
        self.detail: str | None = self.problem.get("detail") if self.problem else None
        self.trace_id: str | None = self.problem.get("trace_id") if self.problem else None
        self.errors: tuple[dict[str, Any], ...] = (
            tuple(self.problem.get("errors", [])) if self.problem else ()
        )

        raw_summary = self.detail or self.title or self.code or self.raw_body or f"HTTP {status}"
        safe_summary = sanitize_error_message(raw_summary, secrets_tuple)
        if len(safe_summary) > 500:
            safe_summary = safe_summary[:497] + "..."
        message = f"Paymos API {status}"
        if self.code:
            message += f" ({self.code})"
        message += f": {safe_summary}"
        super().__init__(message)

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


@dataclass(frozen=True)
class SignedRequest:
    """Result of canonical Paymos HMAC-SHA256 request signing."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


def utf16_len(value: str) -> int:
    """Return the exact UTF-16 code unit length of ``value``."""
    if not isinstance(value, str):
        raise TypeError("Expected a string for UTF-16 code unit measurement.")
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in value)


def _to_optional_request_bytes(body: bytes | bytearray | memoryview | str | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Request body string must be valid UTF-8.") from exc
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def _to_required_webhook_bytes(body: bytes | bytearray | memoryview | str) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def sha256_hex(body: bytes | bytearray | memoryview | str | None = None) -> str:
    """Return lowercase hex SHA-256 of body bytes, or ``""`` when body is empty.

    Paymos canonical request signing defines ``body_hash`` as the empty string for
    body-less requests (never ``sha256("")``).
    """
    raw = _to_optional_request_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def encode_path_segment(value: str) -> str:
    """RFC 3986 percent-encode a single URI path segment."""
    if not isinstance(value, str):
        raise TypeError("Path segment must be a string.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Path segment must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def validate_api_key(api_key: str) -> str:
    """Validate that a Paymos API key is printable ASCII without spaces, colons, or control chars."""
    if not isinstance(api_key, str) or not _VALID_API_KEY_RE.fullmatch(api_key):
        raise ValueError(
            "api_key must be a non-empty printable ASCII string without whitespace, colons, or control characters."
        )
    return api_key


def validate_api_secret(api_secret: str) -> str:
    """Validate that a Paymos API secret is a non-empty UTF-8 string without control chars."""
    if (
        not isinstance(api_secret, str)
        or not api_secret.strip()
        or _CONTROL_OR_C1_RE.search(api_secret)
    ):
        raise ValueError("api_secret must be a non-empty string without control characters.")
    try:
        api_secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("api_secret must be valid UTF-8.") from exc
    return api_secret


def validate_request_path(path: str) -> str:
    """Validate a Paymos API request path against traversal and control-character smuggling."""
    if (
        not isinstance(path, str)
        or not path.isascii()
        or not path.startswith("/")
        or path.startswith("//")
        or _INVALID_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must be ASCII, start with a single '/', and must not contain '?', '#', '\\', "
            "whitespace, or control characters."
        )
    if _BAD_PERCENT_ESCAPE_RE.search(path):
        raise ValueError("Request path contains malformed percent-encoding.")
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments ('.' or '..').")
        try:
            decoded = unquote(segment, errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Request path contains invalid UTF-8 percent-encoding.") from exc
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or "\x00" in decoded
            or _CONTROL_OR_C1_RE.search(decoded)
        ):
            raise ValueError(
                "Request path contains disallowed percent-encoded traversal, separator, or control characters."
            )
    return path


def canonicalize_query(params: Mapping[str, Any] | str | None) -> str:
    """Build a canonical RFC 3986 query string with sorted keys and sorted repeated values.

    Includes a leading ``?`` whenever at least one parameter is present.
    """
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError(
                "Query string must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        grouped: dict[str, list[str]] = {}
        for pair in raw_query.split("&"):
            if not pair:
                raise ValueError("Query string must not contain empty parameter segments.")
            if "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_value = pair.split("=", 1)
            if not raw_key or not raw_value:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_value):
                raise ValueError("Query string contains malformed percent-encoding.")
            try:
                decoded_key = unquote(raw_key, errors="strict")
                decoded_value = unquote(raw_value, errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError("Query string contains invalid UTF-8 percent-encoding.") from exc
            if (
                not decoded_key
                or not decoded_value
                or _CONTROL_OR_C1_RE.search(decoded_key)
                or _CONTROL_OR_C1_RE.search(decoded_value)
            ):
                raise ValueError("Query parameters must not contain empty values or control characters.")
            grouped.setdefault(decoded_key, []).append(decoded_value)
        parts: list[str] = []
        for key in sorted(grouped):
            encoded_key = quote(key, safe="-._~")
            for value in sorted(grouped[key]):
                parts.append(f"{encoded_key}={quote(value, safe='-._~')}")
        return "?" + "&".join(parts) if parts else ""

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    parts = []
    for key in sorted(params):
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without control characters.")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Query parameter keys must be valid UTF-8.") from exc
        raw = params[key]
        if raw is None:
            continue
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes, bytearray)):
            if len(raw) == 0:
                raise ValueError(f"Paymos query filter cannot be empty: {key}")
            str_values: list[str] = []
            for item in raw:
                if isinstance(item, bool) or not isinstance(item, (str, int)) or str(item) == "":
                    raise ValueError(f"Invalid Paymos query filter value for: {key}")
                item_str = str(item)
                if _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Query filter value contains control characters: {key}")
                try:
                    item_str.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
                str_values.append(item_str)
            values = sorted(str_values)
        else:
            if isinstance(raw, bool) or not isinstance(raw, (str, int)) or str(raw) == "":
                raise ValueError(f"Invalid Paymos query filter value for: {key}")
            raw_str = str(raw)
            if _CONTROL_OR_C1_RE.search(raw_str):
                raise ValueError(f"Query filter value contains control characters: {key}")
            try:
                raw_str.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"Query filter value must be valid UTF-8: {key}") from exc
            values = [raw_str]

        encoded_key = quote(key, safe="-._~")
        for value in values:
            parts.append(f"{encoded_key}={quote(value, safe='-._~')}")

    return "?" + "&".join(parts) if parts else ""


def _normalize_signing_timestamp(timestamp: int | str) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a positive integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp < 1 or timestamp > MAX_UNIX_TIMESTAMP:
            raise ValueError(
                f"Request timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
            )
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _POSITIVE_UNIX_TS_RE.fullmatch(timestamp):
            raise ValueError(
                "Request timestamp must be a canonical positive integer string (1 to 12 ASCII digits, no leading zeros)."
            )
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def sign_request(
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
) -> SignedRequest:
    """Compute canonical Paymos HMAC-SHA256 request signing headers.

    Canonical string-to-sign:
        ``"{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}"``
    Authorization header:
        ``"HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, string_to_sign))}"``
    """
    clean_key = validate_api_key(api_key)
    clean_secret = validate_api_secret(api_secret)
    ts_str = _normalize_signing_timestamp(timestamp)

    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()

    clean_path = validate_request_path(path)

    if query is None or query == "" or query == "?":
        query_str = ""
    elif isinstance(query, Mapping):
        query_str = canonicalize_query(query)
    elif isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError(
                "Request query must be ASCII and must not contain '#', whitespace, or control characters."
            )
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        query_str = f"?{raw_q}" if raw_q else ""
    else:
        raise TypeError("Request query must be a string, mapping, or None.")

    body_hash = sha256_hex(body)
    string_to_sign = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        clean_secret.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"HMAC-SHA256 {clean_key}:{signature}"
    headers = {
        "Authorization": authorization,
        TIMESTAMP_HEADER: ts_str,
    }
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=string_to_sign,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )


def validate_user_agent(user_agent: str) -> str:
    """Validate an HTTP ``User-Agent`` header value against CR/LF, NUL, control, and non-ASCII injection."""
    if (
        not isinstance(user_agent, str)
        or not user_agent.isascii()
        or _CONTROL_OR_C1_RE.search(user_agent)
        or not user_agent.strip()
    ):
        raise ValueError(
            "user_agent must be a non-empty ASCII string without control characters, CR/LF, or NUL bytes."
        )
    return user_agent.strip()


def build_signed_headers(
    *,
    api_key: str,
    api_secret: str,
    timestamp: int | str,
    method: str,
    path: str,
    query: str | Mapping[str, Any] | None = "",
    body: bytes | bytearray | memoryview | str | None = "",
    user_agent: str = USER_AGENT,
) -> dict[str, str]:
    """Build canonical signed HTTP headers for a Paymos Merchant API request."""
    clean_user_agent = validate_user_agent(user_agent)
    signed = sign_request(
        api_key=api_key,
        api_secret=api_secret,
        timestamp=timestamp,
        method=method,
        path=path,
        query=query,
        body=body,
    )
    headers: dict[str, str] = {
        "Authorization": signed.authorization,
        TIMESTAMP_HEADER: signed.timestamp,
        "Accept": "application/json",
        "User-Agent": clean_user_agent,
    }
    if len(_to_optional_request_bytes(body)) > 0:
        headers["Content-Type"] = "application/json"
    return headers


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse a Paymos ``X-Webhook-Signature`` header (``t={unix},v1={hex}``).

    Supports dual-``v1=`` secret rotation and fails closed (returning ``None``) on:
    - missing, empty, or control-character-containing headers
    - empty comma segments or segments missing ``=``
    - duplicate, zero, negative, non-ASCII, >12-digit, or leading-zero ``t=`` values
    - any ``v1=`` entry that is not exactly 64 hexadecimal characters
    - missing ``t=`` or missing ``v1=``
    """
    if (
        not isinstance(header, str)
        or not header.isascii()
        or not header.strip()
        or _CONTROL_OR_C1_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_count = 0
    signatures: list[str] = []

    for raw_part in header.split(","):
        part = raw_part.strip()
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep:
            return None
        key = key.strip()
        value = value.strip()
        if not key or not value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1:
                return None
            if not _POSITIVE_UNIX_TS_RE.fullmatch(value):
                return None
            try:
                parsed_ts = int(value)
            except ValueError:
                return None
            if parsed_ts < 1 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
        elif key == "v1":
            if not _HEX_64_RE.fullmatch(value):
                return None
            signatures.append(value)

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(timestamp=timestamp, signatures=tuple(signatures))


def sign_webhook_payload(
    secret: str,
    timestamp: int,
    raw_body: bytes | bytearray | memoryview | str,
) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{raw_body}``."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Webhook secret must be a non-empty string.")
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Webhook secret must be valid UTF-8.") from exc
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp < 1
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be a positive Unix timestamp between 1 and {MAX_UNIX_TIMESTAMP}."
        )
    if raw_body is None or not isinstance(raw_body, (bytes, bytearray, memoryview, str)):
        raise TypeError("raw_body must be bytes, bytearray, memoryview, or str.")
    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("raw_body string must be valid UTF-8.")

    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: bytes | bytearray | memoryview | str,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a Paymos ``X-Webhook-Signature`` header (with optional dual-``v1=`` rotation)."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret.strip():
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
) -> WebhookVerificationResult:
    """Verify a Paymos ``X-Webhook-Signature`` header fail-closed over exact raw body bytes.

    Never decodes ``raw_body`` bytes before computing HMAC-SHA256.
    Never exposes the signing secret or expected signature in result messages.
    """
    if not isinstance(secret, str) or not secret.strip():
        return WebhookVerificationResult(
            valid=False,
            reason="empty_secret",
            message="Webhook signing secret is not configured.",
        )
    try:
        secret_bytes = secret.encode("utf-8")
    except UnicodeEncodeError:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_secret",
            message="Webhook signing secret is invalid.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds < 1
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )

    if signature_header is None or (isinstance(signature_header, str) and not signature_header.strip()):
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    payload = f"{parsed.timestamp}.".encode("ascii") + raw_bytes
    expected_digest = hmac.new(secret_bytes, payload, hashlib.sha256).digest()

    matched_index: int | None = None
    for idx, candidate_hex in enumerate(parsed.signatures):
        try:
            candidate_bytes = bytes.fromhex(candidate_hex)
        except ValueError:
            continue
        if len(candidate_bytes) == len(expected_digest) and hmac.compare_digest(
            candidate_bytes, expected_digest
        ):
            if matched_index is None:
                matched_index = idx

    if matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature does not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
) -> bool:
    """Return ``True`` iff the Paymos ``X-Webhook-Signature`` header is valid."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def validate_webhook_envelope(event: dict[str, Any]) -> dict[str, Any]:
    """Validate required fields on a decoded Paymos webhook event envelope."""
    if not isinstance(event, dict):
        raise PaymosWebhookVerificationError("Webhook payload must be a JSON object.")
    if not isinstance(event.get("event_id"), str) or not event["event_id"].strip():
        raise PaymosWebhookVerificationError("Webhook event_id must be a non-empty string.")
    if not isinstance(event.get("event_type"), str) or not event["event_type"].strip():
        raise PaymosWebhookVerificationError("Webhook event_type must be a non-empty string.")
    version = event.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise PaymosWebhookVerificationError("Webhook version must be a positive integer.")
    occurred_at = event.get("occurred_at")
    if isinstance(occurred_at, bool) or not isinstance(occurred_at, int) or occurred_at < 0:
        raise PaymosWebhookVerificationError("Webhook occurred_at must be a non-negative Unix timestamp.")
    if not isinstance(event.get("data"), dict):
        raise PaymosWebhookVerificationError("Webhook data must be a JSON object.")
    return event


def construct_webhook_event(
    raw_body: bytes | bytearray | memoryview | str,
    signature_header: str | None,
    secret: str | None,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
) -> dict[str, Any]:
    """Verify a Paymos webhook signature and return the validated event dictionary.

    Raises:
        TimestampSkewError: When the webhook timestamp falls outside ``tolerance_seconds``.
        SignatureMismatchError: When the header or HMAC signature is invalid.
        PaymosWebhookVerificationError: When configuration, JSON decoding, or envelope validation fails.
    """
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not result.valid:
        if result.reason == "timestamp_skew":
            raise TimestampSkewError(result.message)
        if result.reason in {"missing_signature", "malformed_header", "signature_mismatch"}:
            raise SignatureMismatchError(result.message)
        raise PaymosWebhookVerificationError(result.message)

    raw_bytes = _to_required_webhook_bytes(raw_body)
    assert raw_bytes is not None  # Already verified above
    try:
        decoded = raw_bytes.decode("utf-8")
        event = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PaymosWebhookVerificationError("Webhook body is not valid UTF-8 JSON.") from exc

    return validate_webhook_envelope(event)
