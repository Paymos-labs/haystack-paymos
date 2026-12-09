"""SSRF-hardened httpx client for the Paymos Merchant API (/v1/*)."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

import httpx

from .constants import (
    CRYPTO_ASSET_SET,
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    DEPOSIT_NETWORK_SET,
    INVOICE_STATUS_SET,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    REDACTED,
    SUPPORTED_CURRENCY_SET,
    TIMESTAMP_HEADER,
    USER_AGENT,
)
from .signing import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    canonicalize_query,
    encode_path_segment,
    mask_api_key,
    parse_retry_after_seconds,
    sanitize_error_message,
    sign_request,
    utf16_len,
    validate_api_key,
    validate_api_secret,
    validate_request_path,
)

_MAX_INT32 = 2_147_483_647
_MAX_CLIENT_ID_UTF16 = 200
_MAX_PRODUCT_TITLE_SCALARS = 200
_MAX_PRODUCT_DESCRIPTION_SCALARS = 2000

_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_URL_FORBIDDEN_RAW_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s\\?#]")
_PAYMENT_URL_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\s\\]")
_HTTPS_PREFIX_RE = re.compile(r"^https://", re.IGNORECASE | re.ASCII)
_BRACKETED_AUTHORITY_RE = re.compile(r"^\[([^\[\]]+)\](?::(\d{1,5}))?$", re.ASCII)
_UNBRACKETED_AUTHORITY_RE = re.compile(r"^([^:\[\]]+)(?::(\d{1,5}))?$", re.ASCII)
_CANONICAL_PORT_RE = re.compile(r"^[1-9]\d{0,4}$", re.ASCII)
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9]\d{0,2})$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}$", re.ASCII)
_PUNYCODE_TLD_RE = re.compile(r"^xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)
_BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
    ".lan",
    ".arpa",
)

_RESTRICTED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # RFC 1122 "this network"
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),  # RFC 1122 loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # RFC 3927 link-local / cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),  # RFC 6890 IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),  # RFC 7526 6to4 relay anycast
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),  # RFC 2544 benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved + 255.255.255.255
)

_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_RESTRICTED_GLOBAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001::/23"),  # IETF protocol assignments (Teredo, benchmarking, ORCHID)
    ipaddress.IPv6Network("2001:db8::/32"),  # RFC 3849 documentation
    ipaddress.IPv6Network("2002::/16"),  # 6to4
    ipaddress.IPv6Network("3fff::/20"),  # RFC 9637 documentation
)


def is_accepted_crypto_asset(currency: str) -> bool:
    """Return ``True`` if ``currency`` is one of the 5 Paymos accepted crypto assets."""
    if not isinstance(currency, str):
        return False
    return currency.strip().upper() in CRYPTO_ASSET_SET


def is_valid_non_negative_decimal_amount(value: str) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    if not isinstance(value, str):
        return False
    return bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: str) -> bool:
    """Validate a strictly positive decimal string (1..20 integer digits, 0..18 fractional digits)."""
    if not is_valid_non_negative_decimal_amount(value):
        return False
    return bool(_POSITIVE_DIGIT_RE.search(value))


def _is_restricted_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in network for network in _RESTRICTED_IPV4_NETWORKS)


def _is_restricted_ipv6(addr: ipaddress.IPv6Address) -> bool:
    if addr not in _IPV6_GLOBAL_UNICAST:
        return True
    return any(addr in network for network in _RESTRICTED_GLOBAL_IPV6_NETWORKS)


def _is_valid_icann_tld(tld: str) -> bool:
    if _ALPHA_TLD_RE.fullmatch(tld):
        return True
    if _PUNYCODE_TLD_RE.fullmatch(tld):
        try:
            decoded = tld.encode("ascii").decode("idna")
            round_tripped = decoded.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        if not decoded or decoded == tld or round_tripped != tld:
            return False
        return all(ch.isalpha() for ch in decoded)
    return False


def _validate_public_https_authority(raw_authority: str, raw_url: str) -> tuple[str, int | None] | None:
    if not raw_authority or "@" in raw_authority:
        return None

    is_bracketed = False
    raw_port: str | None = None
    if raw_authority.startswith("["):
        match = _BRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            return None
        raw_host = match.group(1)
        raw_port = match.group(2)
        is_bracketed = True
        if "%" in raw_host:
            return None
    else:
        if "[" in raw_authority or "]" in raw_authority:
            return None
        match = _UNBRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            return None
        raw_host = match.group(1)
        raw_port = match.group(2)
        if raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
            return None

    expected_port: int | None = None
    if raw_port is not None:
        if not _CANONICAL_PORT_RE.fullmatch(raw_port):
            return None
        expected_port = int(raw_port)
        if expected_port < 1 or expected_port > 65535:
            return None

    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError:
        return None

    if parsed.scheme != "https":
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed_port != expected_port:
        return None

    parsed_host = (parsed.hostname or "").lower()
    if not parsed_host or "%" in parsed_host:
        return None

    if is_bracketed:
        try:
            ipv6_addr = ipaddress.IPv6Address(raw_host)
        except ValueError:
            return None
        if parsed_host != raw_host.lower():
            return None
        if _is_restricted_ipv6(ipv6_addr):
            return None
        return parsed_host, expected_port

    parts = raw_host.split(".")
    if len(parts) == 4 and all(_CANONICAL_OCTET_RE.fullmatch(p) for p in parts):
        nums = [int(p) for p in parts]
        if all(0 <= n <= 255 for n in nums):
            try:
                ipv4_addr = ipaddress.IPv4Address(raw_host)
            except ValueError:
                return None
            if str(ipv4_addr) != raw_host or parsed_host != raw_host:
                return None
            if _is_restricted_ipv4(ipv4_addr):
                return None
            return parsed_host, expected_port
        return None

    dns_host = raw_host.lower()
    if dns_host != parsed_host:
        return None
    if len(dns_host) > 253 or dns_host.startswith(".") or dns_host.endswith(".") or ".." in dns_host:
        return None

    labels = dns_host.split(".")
    if len(labels) < 2:
        return None
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return None
    if dns_host in _BLOCKED_HOSTNAMES or dns_host.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
        return None
    if not _is_valid_icann_tld(labels[-1]):
        return None
    return dns_host, expected_port


def is_valid_base_url(raw_url: str) -> bool:
    """Strict anti-SSRF validator for Paymos API ``base_url``.

    Accepts ONLY public root ``https://`` origins (default ``https://api.paymos.io``).
    Blocks cleartext HTTP, private/loopback/link-local/metadata/CGNAT/reserved IPv4 & IPv6,
    non-canonical IP encodings, localhost/internal domains, userinfo, non-root paths,
    query strings, fragments, backslashes, control chars, whitespace, and invalid ports.
    """
    if not isinstance(raw_url, str) or not raw_url:
        return False
    if not raw_url.isascii():
        return False
    if raw_url != raw_url.strip():
        return False
    if _URL_FORBIDDEN_RAW_RE.search(raw_url):
        return False
    if not _HTTPS_PREFIX_RE.match(raw_url):
        return False

    after_scheme = raw_url[len("https://") :]
    slash_index = after_scheme.find("/")
    raw_authority = after_scheme if slash_index == -1 else after_scheme[:slash_index]
    raw_path = "" if slash_index == -1 else after_scheme[slash_index:]
    if raw_path not in ("", "/"):
        return False

    validated = _validate_public_https_authority(raw_authority, raw_url)
    if validated is None:
        return False

    parsed = urlsplit(raw_url)
    return parsed.query == "" and parsed.fragment == "" and parsed.path in ("", "/")


def normalize_base_url(raw_url: str) -> str:
    """Validate and return the normalized public HTTPS root origin without trailing slash."""
    if not is_valid_base_url(raw_url):
        raise PaymosConfigurationError(
            "Invalid base_url: must be a public root https:// URL without userinfo, "
            "private/loopback/metadata host, query, fragment, or non-root path "
            "(defaults to https://api.paymos.io)."
        )
    parsed = urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    host_repr = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != 443:
        return f"https://{host_repr}:{parsed.port}"
    return f"https://{host_repr}"


def validate_payment_url(raw_url: Any) -> str:
    """Strictly verify that a returned ``payment_url`` uses a public ``https://`` origin."""
    if not isinstance(raw_url, str) or not raw_url:
        raise PaymosError("Paymos API returned an empty or non-string payment_url.")
    if not raw_url.isascii() or raw_url != raw_url.strip() or _PAYMENT_URL_FORBIDDEN_RE.search(raw_url):
        raise PaymosError("Paymos API returned an unsafe payment_url containing whitespace or control characters.")
    if not _HTTPS_PREFIX_RE.match(raw_url):
        raise PaymosError("Paymos API returned a non-HTTPS payment_url.")

    after_scheme = raw_url[len("https://") :]
    split_idx = len(after_scheme)
    for delim in ("/", "?", "#"):
        idx = after_scheme.find(delim)
        if idx != -1 and idx < split_idx:
            split_idx = idx
    raw_authority = after_scheme[:split_idx]

    if _validate_public_https_authority(raw_authority, raw_url) is None:
        raise PaymosError("Paymos API returned a payment_url with an invalid or non-public HTTPS authority.")
    return raw_url


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-empty string.")
    if "\x00" in value or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must not contain control characters.")
    return value.strip()


def _require_path_id(value: Any, field_name: str) -> str:
    clean = _require_non_empty_str(value, field_name)
    if clean in (".", "..") or "/" in clean or "\\" in clean:
        raise PaymosConfigurationError(f"Parameter '{field_name}' is invalid.")
    return clean


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a string.")
    if "\x00" in value or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must not contain control characters.")
    stripped = value.strip()
    if not stripped:
        raise PaymosConfigurationError(f"Parameter '{field_name}' cannot be empty.")
    return stripped


def _parse_status_filter(status: Any) -> str | list[str]:
    if isinstance(status, str):
        if "\x00" in status or _CONTROL_OR_C1_RE.search(status) or not status.strip():
            raise PaymosConfigurationError("Parameter 'status' must be a non-empty string.")
        statuses = [status.strip()]
    elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        if len(status) == 0:
            raise PaymosConfigurationError("Parameter 'status' cannot be empty.")
        statuses = []
        seen: set[str] = set()
        for item in status:
            if not isinstance(item, str) or "\x00" in item or _CONTROL_OR_C1_RE.search(item) or not item.strip():
                raise PaymosConfigurationError("Each item in 'status' must be a non-empty string.")
            clean_item = item.strip()
            if clean_item in seen:
                raise PaymosConfigurationError(f"Duplicate status filter: '{clean_item}'.")
            seen.add(clean_item)
            statuses.append(clean_item)
    else:
        raise PaymosConfigurationError("Parameter 'status' must be a string or sequence of strings.")

    invalid = [s for s in statuses if s not in INVOICE_STATUS_SET]
    if invalid:
        raise PaymosConfigurationError(f"Invalid invoice status filter(s): {', '.join(invalid)}.")
    return statuses[0] if len(statuses) == 1 else statuses


def _normalize_invoice_product(item: Any) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    raw_title = item.get("title")
    if not isinstance(raw_title, str) or "\x00" in raw_title or not raw_title.strip():
        raise PaymosConfigurationError("products[].title must be a non-empty string without NUL bytes.")
    if len(raw_title) > _MAX_PRODUCT_TITLE_SCALARS:
        raise PaymosConfigurationError(
            f"products[].title must be at most {_MAX_PRODUCT_TITLE_SCALARS} characters."
        )
    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1 or quantity > _MAX_INT32:
        raise PaymosConfigurationError(
            f"products[].quantity must be an integer between 1 and {_MAX_INT32}."
        )
    unit_amount = item.get("unit_amount")
    if not isinstance(unit_amount, str) or not is_valid_non_negative_decimal_amount(unit_amount):
        raise PaymosConfigurationError(
            "products[].unit_amount must be a non-negative decimal string without leading or trailing "
            "whitespace (1..20 integer digits, 0..18 fractional digits)."
        )
    serialized: dict[str, Any] = {
        "title": raw_title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount,
    }
    description = item.get("description")
    if description is not None:
        if not isinstance(description, str) or "\x00" in description:
            raise PaymosConfigurationError("products[].description must be a string without NUL bytes.")
        if len(description) > _MAX_PRODUCT_DESCRIPTION_SCALARS:
            raise PaymosConfigurationError(
                f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
            )
        serialized["description"] = description
    return serialized


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


class _NonClosingTransport(httpx.BaseTransport):
    """Proxy wrapping a caller-owned ``httpx.BaseTransport`` so ``PaymosClient.close()`` never closes it."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


class PaymosClient:
    """Canonical HMAC-SHA256 ``httpx`` client for the Paymos Merchant API (``/v1/*``).

    Uses the single Paymos API origin ``https://api.paymos.io`` for both Sandbox
    (``pk_test_*`` / ``rk_test_*``) and Production (``pk_live_*`` / ``rk_live_*``).
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        try:
            self._api_key = validate_api_key(api_key)
            self._api_secret = validate_api_secret(api_secret)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        self.base_url = normalize_base_url(base_url)

        if project_id is None:
            self.project_id: str | None = None
        else:
            self.project_id = _require_non_empty_str(project_id, "project_id")

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._base_origin = urlsplit(self.base_url)
        wrapped_transport = _NonClosingTransport(transport) if transport is not None else None
        self._http = httpx.Client(
            timeout=self.timeout_seconds,
            follow_redirects=False,
            transport=wrapped_transport,
        )

    def __repr__(self) -> str:
        return (
            f"PaymosClient("
            f"base_url={self.base_url!r}, "
            f"project_id={self.project_id!r}, "
            f"api_key={mask_api_key(self._api_key)!r}, "
            f"api_secret={REDACTED!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def __enter__(self) -> PaymosClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` connection pool."""
        self._http.close()

    def _secrets(self) -> tuple[str, ...]:
        secrets = [self._api_secret]
        if self._api_key:
            secrets.append(self._api_key)
        return tuple(secrets)

    def _read_bounded_response(self, response: httpx.Response) -> bytes:
        raw_cl = response.headers.get("content-length")
        if raw_cl is not None:
            try:
                declared = int(raw_cl.strip())
            except ValueError:
                declared = None
            if declared is not None and declared > MAX_RESPONSE_BYTES:
                raise PaymosError(
                    f"Paymos API response exceeded maximum allowed size of {MAX_RESPONSE_BYTES} bytes."
                )

        buf = bytearray()
        for chunk in response.iter_bytes(chunk_size=16_384):
            if not chunk:
                continue
            buf.extend(chunk)
            if len(buf) > MAX_RESPONSE_BYTES:
                raise PaymosError(
                    f"Paymos API response exceeded maximum allowed size of {MAX_RESPONSE_BYTES} bytes."
                )
        return bytes(buf)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a signed Paymos Merchant API request.

        Redirects are never followed so signed credentials never leave the validated origin.
        """
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        try:
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}"
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL does not match configured base_url origin.")

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        for attempt in range(retries + 1):
            timestamp = int(self._clock())
            try:
                signed = sign_request(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(str(exc)) from exc

            headers: dict[str, str] = {
                "Authorization": signed.authorization,
                TIMESTAMP_HEADER: signed.timestamp,
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            try:
                with self._http.stream(
                    method=upper_method,
                    url=url,
                    headers=headers,
                    content=body_bytes,
                ) as response:
                    status_code = int(response.status_code)
                    resp_headers = dict(response.headers.items())
                    raw_bytes = self._read_bounded_response(response)
            except PaymosError:
                raise
            except httpx.HTTPError as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if delay > 0:
                        self._sleep(delay)
                    continue
                safe_msg = sanitize_error_message(f"Paymos request failed: {exc}", self._secrets())
                raise PaymosError(safe_msg) from None

            should_retry = (
                status_code == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= status_code <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                retry_after = parse_retry_after_seconds(resp_headers)
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if delay > 0:
                    self._sleep(delay)
                continue

            if not (200 <= status_code < 300):
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                raise PaymosApiError(
                    status_code,
                    raw_text,
                    resp_headers,
                    secrets=self._secrets(),
                )

            try:
                response_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raise PaymosError("Paymos API returned invalid UTF-8 response.") from None

            if not response_text or not response_text.strip():
                return {}

            try:
                return json.loads(response_text)
            except (json.JSONDecodeError, ValueError, RecursionError):
                raise PaymosError("Paymos API returned invalid JSON.") from None

        raise AssertionError("unreachable")  # pragma: no cover

    def create_invoice(
        self,
        *,
        amount: str,
        currency: str,
        external_order_id: str,
        project_id: str | None = None,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create a hosted Paymos invoice via ``POST /v1/invoices`` (Payment key ``pk_*``).

        - Validates ``amount`` as a strictly positive decimal string (1..20 int, 0..18 frac digits).
        - Validates ``currency`` against Paymos's 5 accepted crypto assets + 45 canonical fiat currencies.
        - Omits ``network`` for fiat-priced invoices (passing ``network`` with fiat raises
          :class:`PaymosConfigurationError`).
        - Validates ``network`` against the 13 Paymos deposit networks when provided for crypto invoices.
        - Validates any returned ``payment_url`` is a public ``https://`` URL.
        """
        resolved_project = project_id if project_id is not None else self.project_id
        clean_project = _require_non_empty_str(resolved_project, "project_id")

        if not isinstance(amount, str) or not is_valid_decimal_amount(amount):
            raise PaymosConfigurationError(
                "Parameter 'amount' must be a strictly positive decimal string without leading or "
                "trailing whitespace (1..20 integer digits, 0..18 fractional digits, e.g. '49.00')."
            )

        clean_currency = _require_non_empty_str(currency, "currency").upper()
        if clean_currency not in SUPPORTED_CURRENCY_SET:
            raise PaymosConfigurationError(
                f"Unsupported currency '{clean_currency}'. Must be one of the 5 Paymos crypto assets "
                "(USDT, USDC, USD1, DAI, XAUT) or 45 supported fiat currencies."
            )

        if (
            not isinstance(external_order_id, str)
            or "\x00" in external_order_id
            or _CONTROL_OR_C1_RE.search(external_order_id)
            or not external_order_id.strip()
            or utf16_len(external_order_id.strip()) > 128
        ):
            raise PaymosConfigurationError(
                "Parameter 'external_order_id' must be a non-empty string without control characters "
                "of 1 to 128 UTF-16 code units."
            )
        clean_order_id = external_order_id.strip()
        if clean_order_id.startswith("wgt_"):
            raise PaymosConfigurationError(
                "Parameter 'external_order_id' must not start with the reserved prefix 'wgt_'."
            )

        body: dict[str, Any] = {
            "project_id": clean_project,
            "amount": amount,
            "currency": clean_currency,
            "external_order_id": clean_order_id,
        }

        if network is not None:
            if not isinstance(network, str) or "\x00" in network or _CONTROL_OR_C1_RE.search(network) or not network.strip():
                raise PaymosConfigurationError(
                    "Parameter 'network' must be a non-empty string without control characters when provided."
                )
            if not is_accepted_crypto_asset(clean_currency):
                raise PaymosConfigurationError(
                    "Parameter 'network' cannot be set for fiat-priced invoices; omit 'network' for fiat currencies."
                )
            clean_network = network.strip().upper()
            if clean_network not in DEPOSIT_NETWORK_SET:
                raise PaymosConfigurationError(
                    f"Unsupported deposit network '{clean_network}'. Must be one of the 13 Paymos deposit networks."
                )
            body["network"] = clean_network

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "Parameter 'customer_fee_percent' must be an integer between 0 and 100."
                )
            body["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            if not isinstance(client_id, str) or "\x00" in client_id or _CONTROL_OR_C1_RE.search(client_id):
                raise PaymosConfigurationError("Parameter 'client_id' must be a string without control characters.")
            if utf16_len(client_id) > _MAX_CLIENT_ID_UTF16:
                raise PaymosConfigurationError(
                    f"Parameter 'client_id' must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units."
                )
            if client_id.strip():
                body["client_id"] = client_id.strip()

        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("Parameter 'products' must be a sequence of product mappings.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("Parameter 'products' must contain between 1 and 50 items.")
            body["products"] = [_normalize_invoice_product(item) for item in products]

        invoice = self.request("POST", "/v1/invoices", payload=body)
        if not isinstance(invoice, dict):
            raise PaymosError("Paymos API returned a non-object response for create_invoice.")
        if invoice.get("payment_url") is not None:
            validate_payment_url(invoice["payment_url"])
        return invoice

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice by ID via ``GET /v1/invoices/{id}``."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        invoice = self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id)}")
        if not isinstance(invoice, dict):
            raise PaymosError("Paymos API returned a non-object response for get_invoice.")
        if invoice.get("payment_url") is not None:
            validate_payment_url(invoice["payment_url"])
        return invoice

    def list_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` with canonical RFC 3986 query sorting."""
        filters: dict[str, Any] = {}
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 100:
                raise PaymosConfigurationError("Parameter 'limit' must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if status is not None:
            filters["status"] = _parse_status_filter(status)
        clean_order = _optional_str_filter(external_order_id, "external_order_id")
        if clean_order is not None:
            filters["external_order_id"] = clean_order
        if created_from is not None:
            if isinstance(created_from, bool) or not isinstance(created_from, int) or created_from < 0:
                raise PaymosConfigurationError("Parameter 'created_from' must be a non-negative integer.")
            filters["created_from"] = created_from
        if created_to is not None:
            if isinstance(created_to, bool) or not isinstance(created_to, int) or created_to < 0:
                raise PaymosConfigurationError("Parameter 'created_to' must be a non-negative integer.")
            filters["created_to"] = created_to

        result = self.request("GET", "/v1/invoices", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos API returned a non-object response for list_invoices.")
        return result

    def get_balances(self) -> list[dict[str, Any]]:
        """Retrieve unified available merchant balances per asset via ``GET /v1/balances`` (Payout key ``rk_*``)."""
        raw = self.request("GET", "/v1/balances")
        if isinstance(raw, list):
            return [dict(item) for item in raw if isinstance(item, Mapping)]
        if isinstance(raw, Mapping) and isinstance(raw.get("balances"), list):
            return [dict(item) for item in raw["balances"] if isinstance(item, Mapping)]
        raise PaymosError("Paymos API returned an unexpected response shape for get_balances.")
