"""Haystack 2.x / 3.x components for the Paymos Merchant API."""

import math
import re
from typing import Any, Dict, List, Mapping, Optional, Union

import httpx
from haystack import component, default_from_dict, default_to_dict
from haystack.utils import Secret, deserialize_secrets_inplace

from .client import PaymosClient, normalize_base_url, validate_payment_url
from .constants import (
    CRYPTO_ASSET_SET,
    DEFAULT_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    REDACTED,
)
from .signing import (
    PaymosConfigurationError,
    PaymosError,
    PaymosWebhookVerificationError,
    construct_webhook_event,
)

_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _validate_secret_arg(secret: Any, field_name: str) -> Secret:
    if not isinstance(secret, Secret):
        raise PaymosConfigurationError(
            f"Parameter '{field_name}' must be a haystack.utils.Secret instance "
            f"(for example Secret.from_env_var('PAYMOS_API_KEY'))."
        )
    return secret


def _resolve_secret(secret: Secret, field_name: str) -> str:
    value = secret.resolve_value()
    if not isinstance(value, str) or not value.strip():
        raise PaymosConfigurationError(
            f"Secret '{field_name}' resolved to an empty value. Configure the backing environment variable."
        )
    return value.strip()


def _validate_timeout(timeout_seconds: Any) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
    return float(timeout_seconds)


def _validate_retries(max_retries: Any) -> int:
    if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
        raise PaymosConfigurationError("max_retries must be a non-negative integer.")
    return max_retries


def _validate_optional_project_id(project_id: Optional[str]) -> Optional[str]:
    if project_id is None:
        return None
    if not isinstance(project_id, str) or not project_id.strip():
        raise PaymosConfigurationError("default_project_id must be a non-empty string when provided.")
    if "\x00" in project_id or _CONTROL_OR_C1_RE.search(project_id):
        raise PaymosConfigurationError(
            "default_project_id must not contain control characters or NUL bytes."
        )
    return project_id.strip()


@component
class PaymosInvoiceCreator:
    """Haystack component that creates hosted Paymos payment links via ``POST /v1/invoices``.

    Requires a Paymos Payment API key (``pk_live_*`` or ``pk_test_*``) supplied via
    :class:`haystack.utils.Secret`. Raw secret values are never written by :meth:`to_dict`.
    """

    def __init__(
        self,
        api_key: Secret = Secret.from_env_var("PAYMOS_API_KEY"),
        api_secret: Secret = Secret.from_env_var("PAYMOS_API_SECRET"),
        base_url: str = DEFAULT_BASE_URL,
        default_project_id: Optional[str] = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.api_key = _validate_secret_arg(api_key, "api_key")
        self.api_secret = _validate_secret_arg(api_secret, "api_secret")
        self.base_url = normalize_base_url(base_url)
        self.default_project_id = _validate_optional_project_id(default_project_id)
        self.timeout_seconds = _validate_timeout(timeout_seconds)
        self.max_retries = _validate_retries(max_retries)
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"PaymosInvoiceCreator("
            f"base_url={self.base_url!r}, "
            f"default_project_id={self.default_project_id!r}, "
            f"api_key={REDACTED!r}, "
            f"api_secret={REDACTED!r})"
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize component configuration without exposing secret values."""
        return default_to_dict(
            self,
            api_key=self.api_key.to_dict(),
            api_secret=self.api_secret.to_dict(),
            base_url=self.base_url,
            default_project_id=self.default_project_id,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaymosInvoiceCreator":
        """Deserialize component configuration and restore :class:`Secret` references."""
        deserialize_secrets_inplace(data["init_parameters"], keys=["api_key", "api_secret"])
        return default_from_dict(cls, data)

    def _build_client(self) -> PaymosClient:
        key = _resolve_secret(self.api_key, "api_key")
        secret = _resolve_secret(self.api_secret, "api_secret")
        if key.startswith("rk_") or not key.startswith("pk_"):
            raise PaymosConfigurationError(
                "PaymosInvoiceCreator requires a Payment API key starting with 'pk_' "
                "(pk_live_* or pk_test_*), not a Payout key (rk_*)."
            )
        return PaymosClient(
            api_key=key,
            api_secret=secret,
            project_id=self.default_project_id,
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
            transport=self._transport,
        )

    @component.output_types(invoice=Dict[str, Any], payment_url=str, invoice_id=str)
    def run(
        self,
        amount: str,
        currency: str,
        external_order_id: str,
        project_id: Optional[str] = None,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Create a hosted Paymos checkout invoice.

        :param amount: Positive decimal amount string (e.g. ``"49.00"``).
        :param currency: Supported crypto asset (USDT, USDC, USD1, DAI, XAUT) or one of 45 fiat currencies (e.g. ``"USD"``).
        :param external_order_id: Merchant idempotent order ID (1-128 UTF-16 code units, cannot start with ``wgt_``).
        :param project_id: Paymos project ID (e.g. ``"prj_..."``); falls back to ``default_project_id``.
        :param network: Optional deposit network (one of 13 deposit networks) for crypto-priced invoices only; omit for fiat.
        :param customer_fee_percent: Optional percentage (0-100) of the Paymos processing fee passed to the payer.
        :param client_id: Optional merchant customer identifier (max 200 UTF-16 code units).
        :param products: Optional list of 1-50 checkout line items (each with ``title``, ``quantity``, ``unit_amount``).
        :returns: Dictionary with ``invoice``, ``payment_url``, and ``invoice_id``.
        """
        with self._build_client() as client:
            invoice = client.create_invoice(
                project_id=project_id,
                amount=amount,
                currency=currency,
                external_order_id=external_order_id,
                network=network,
                customer_fee_percent=customer_fee_percent,
                client_id=client_id,
                products=products,
            )

        invoice_id = str(invoice.get("invoice_id") or "")
        raw_payment_url = invoice.get("payment_url")
        payment_url = validate_payment_url(raw_payment_url) if raw_payment_url is not None else ""
        return {
            "invoice": invoice,
            "payment_url": payment_url,
            "invoice_id": invoice_id,
        }


@component
class PaymosInvoiceLookup:
    """Haystack component that retrieves a Paymos invoice by ID via ``GET /v1/invoices/{id}``.

    Requires a Paymos Payment API key (``pk_live_*`` or ``pk_test_*``) supplied via
    :class:`haystack.utils.Secret`; Payout keys (``rk_*``) are rejected fail-closed.
    Raw secret values are never written by :meth:`to_dict`.
    """

    def __init__(
        self,
        api_key: Secret = Secret.from_env_var("PAYMOS_API_KEY"),
        api_secret: Secret = Secret.from_env_var("PAYMOS_API_SECRET"),
        base_url: str = DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.api_key = _validate_secret_arg(api_key, "api_key")
        self.api_secret = _validate_secret_arg(api_secret, "api_secret")
        self.base_url = normalize_base_url(base_url)
        self.timeout_seconds = _validate_timeout(timeout_seconds)
        self.max_retries = _validate_retries(max_retries)
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"PaymosInvoiceLookup("
            f"base_url={self.base_url!r}, "
            f"api_key={REDACTED!r}, "
            f"api_secret={REDACTED!r})"
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize component configuration without exposing secret values."""
        return default_to_dict(
            self,
            api_key=self.api_key.to_dict(),
            api_secret=self.api_secret.to_dict(),
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaymosInvoiceLookup":
        """Deserialize component configuration and restore :class:`Secret` references."""
        deserialize_secrets_inplace(data["init_parameters"], keys=["api_key", "api_secret"])
        return default_from_dict(cls, data)

    def _build_client(self) -> PaymosClient:
        key = _resolve_secret(self.api_key, "api_key")
        secret = _resolve_secret(self.api_secret, "api_secret")
        if key.startswith("rk_") or not key.startswith("pk_"):
            raise PaymosConfigurationError(
                "PaymosInvoiceLookup requires a Payment API key starting with 'pk_' "
                "(pk_live_* or pk_test_*), not a Payout key (rk_*)."
            )
        return PaymosClient(
            api_key=key,
            api_secret=secret,
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
            transport=self._transport,
        )

    @component.output_types(invoice=Dict[str, Any], status=str)
    def run(self, invoice_id: str) -> Dict[str, Any]:
        """Fetch an invoice and its current status from Paymos.

        :param invoice_id: Paymos invoice identifier (e.g. ``"inv_..."``).
        :returns: Dictionary with ``invoice`` and ``status``.
        """
        with self._build_client() as client:
            invoice = client.get_invoice(invoice_id)

        status = str(invoice.get("status") or "")
        return {
            "invoice": invoice,
            "status": status,
        }


@component
class PaymosBalanceChecker:
    """Haystack component for read-only merchant balance checks via ``GET /v1/balances``.

    Requires a Paymos Payout API key (``rk_live_*`` or ``rk_test_*``) via
    :class:`haystack.utils.Secret`. Only reads balances; never initiates payouts.
    Raw secret values are never written by :meth:`to_dict`.
    """

    def __init__(
        self,
        api_key: Secret = Secret.from_env_var("PAYMOS_PAYOUT_API_KEY"),
        api_secret: Secret = Secret.from_env_var("PAYMOS_PAYOUT_API_SECRET"),
        base_url: str = DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.api_key = _validate_secret_arg(api_key, "api_key")
        self.api_secret = _validate_secret_arg(api_secret, "api_secret")
        self.base_url = normalize_base_url(base_url)
        self.timeout_seconds = _validate_timeout(timeout_seconds)
        self.max_retries = _validate_retries(max_retries)
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"PaymosBalanceChecker("
            f"base_url={self.base_url!r}, "
            f"api_key={REDACTED!r}, "
            f"api_secret={REDACTED!r})"
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize component configuration without exposing secret values."""
        return default_to_dict(
            self,
            api_key=self.api_key.to_dict(),
            api_secret=self.api_secret.to_dict(),
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaymosBalanceChecker":
        """Deserialize component configuration and restore :class:`Secret` references."""
        deserialize_secrets_inplace(data["init_parameters"], keys=["api_key", "api_secret"])
        return default_from_dict(cls, data)

    def _build_client(self) -> PaymosClient:
        key = _resolve_secret(self.api_key, "api_key")
        secret = _resolve_secret(self.api_secret, "api_secret")
        if key.startswith("pk_") or not key.startswith("rk_"):
            raise PaymosConfigurationError(
                "PaymosBalanceChecker requires a Payout API key starting with 'rk_' "
                "(rk_live_* or rk_test_*), not a Payment key (pk_*)."
            )
        return PaymosClient(
            api_key=key,
            api_secret=secret,
            base_url=self.base_url,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
            transport=self._transport,
        )

    @component.output_types(balances=List[Dict[str, Any]], raw=Dict[str, Any])
    def run(self, currency: Optional[str] = None) -> Dict[str, Any]:
        """Fetch unified available merchant balances per asset.

        :param currency: Optional Paymos crypto asset filter (``USDT``, ``USDC``, ``USD1``, ``DAI``, or ``XAUT``).
        :returns: Dictionary with ``balances`` (list of asset balance objects) and ``raw`` (response dict).
        """
        filter_currency: Optional[str] = None
        if currency is not None:
            if not isinstance(currency, str) or not currency.strip():
                raise PaymosConfigurationError("Parameter 'currency' must be a non-empty string when provided.")
            filter_currency = currency.strip().upper()
            if filter_currency not in CRYPTO_ASSET_SET:
                raise PaymosConfigurationError(
                    f"Unsupported balance asset '{filter_currency}'. "
                    "Must be one of USDT, USDC, USD1, DAI, or XAUT."
                )

        with self._build_client() as client:
            payload = client.request("GET", "/v1/balances")

        if isinstance(payload, list):
            balances = [dict(item) for item in payload if isinstance(item, Mapping)]
            raw: Dict[str, Any] = {"balances": balances}
        elif isinstance(payload, Mapping) and isinstance(payload.get("balances"), list):
            balances = [dict(item) for item in payload["balances"] if isinstance(item, Mapping)]
            raw = dict(payload)
        else:
            raise PaymosError("Paymos API returned an unexpected response shape for GET /v1/balances.")

        if filter_currency is not None:
            balances = [
                item for item in balances if str(item.get("currency", "")).strip().upper() == filter_currency
            ]

        return {
            "balances": balances,
            "raw": raw,
        }


@component
class PaymosWebhookVerifier:
    """Haystack component that verifies Paymos ``X-Webhook-Signature`` headers fail-closed.

    Supports dual-``v1`` secret rotation, enforces replay-window tolerance (default ``300`` seconds),
    rejects duplicate ``t=`` headers and negative tolerances, and uses constant-time HMAC comparison.
    Raw secret values are never written by :meth:`to_dict`.
    """

    def __init__(
        self,
        webhook_secret: Secret = Secret.from_env_var("PAYMOS_WEBHOOK_SECRET"),
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        raise_on_failure: bool = True,
    ) -> None:
        self.webhook_secret = _validate_secret_arg(webhook_secret, "webhook_secret")
        if (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
            or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            raise PaymosConfigurationError(
                f"tolerance_seconds must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
            )
        if not isinstance(raise_on_failure, bool):
            raise PaymosConfigurationError("raise_on_failure must be a boolean.")
        self.tolerance_seconds = tolerance_seconds
        self.raise_on_failure = raise_on_failure

    def __repr__(self) -> str:
        return (
            f"PaymosWebhookVerifier("
            f"webhook_secret={REDACTED!r}, "
            f"tolerance_seconds={self.tolerance_seconds!r}, "
            f"raise_on_failure={self.raise_on_failure!r})"
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize component configuration without exposing secret values."""
        return default_to_dict(
            self,
            webhook_secret=self.webhook_secret.to_dict(),
            tolerance_seconds=self.tolerance_seconds,
            raise_on_failure=self.raise_on_failure,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaymosWebhookVerifier":
        """Deserialize component configuration and restore :class:`Secret` references."""
        deserialize_secrets_inplace(data["init_parameters"], keys=["webhook_secret"])
        return default_from_dict(cls, data)

    @component.output_types(event=Dict[str, Any], event_type=str, event_id=str, verified=bool)
    def run(
        self,
        raw_body: Union[str, bytes],
        signature_header: str,
        now_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Verify a Paymos webhook payload and signature header.

        :param raw_body: Exact raw HTTP request body bytes or UTF-8 string before JSON re-serialization.
        :param signature_header: Raw ``X-Webhook-Signature`` header value (``t={unix},v1={hex}``).
        :param now_seconds: Optional reference Unix timestamp in seconds (defaults to current wall-clock time).
        :returns: Dictionary with ``event``, ``event_type``, ``event_id``, and ``verified``.
        """
        secret = _resolve_secret(self.webhook_secret, "webhook_secret")
        try:
            event = construct_webhook_event(
                raw_body=raw_body,
                signature_header=signature_header,
                secret=secret,
                tolerance_seconds=self.tolerance_seconds,
                now_seconds=now_seconds,
            )
        except PaymosWebhookVerificationError:
            if self.raise_on_failure:
                raise
            return {
                "event": {},
                "event_type": "",
                "event_id": "",
                "verified": False,
            }

        return {
            "event": event,
            "event_type": str(event["event_type"]),
            "event_id": str(event["event_id"]),
            "verified": True,
        }
