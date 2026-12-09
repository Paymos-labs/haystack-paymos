"""Canonical Paymos Merchant API constants for paymos-haystack."""

from __future__ import annotations

VERSION: str = "1.0.0"
DEFAULT_BASE_URL: str = "https://api.paymos.io"
USER_AGENT: str = f"paymos-haystack/{VERSION}"

TIMESTAMP_HEADER: str = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER: str = "X-Webhook-Signature"

DEFAULT_TIMEOUT_SECONDS: float = 30.0
DEFAULT_MAX_RETRIES: int = 2
DEFAULT_BASE_DELAY_SECONDS: float = 0.150
MAX_RETRY_DELAY_SECONDS: float = 30.0
MAX_RESPONSE_BYTES: int = 10 * 1024 * 1024  # 10 MiB

DEFAULT_WEBHOOK_TOLERANCE_SECONDS: int = 300
MIN_WEBHOOK_TOLERANCE_SECONDS: int = 0
MAX_WEBHOOK_TOLERANCE_SECONDS: int = 86_400
MAX_UNIX_TIMESTAMP: int = 999_999_999_999

REDACTED: str = "[REDACTED]"

# Accepted stablecoins (4). XAUT is gold-backed and listed separately.
STABLECOINS: tuple[str, ...] = (
    "USDT",
    "USDC",
    "USD1",
    "DAI",
)

# Accepted gold-backed asset (1).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 accepted Paymos crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_ASSETS: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

# All 13 mainnet networks supported for incoming deposits.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
    "SUI",
)

# All 11 mainnet networks supported for merchant withdrawals (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

# All 45 canonical Paymos fiat invoicing currencies.
FIAT_CURRENCIES: tuple[str, ...] = (
    # Major (8)
    "USD",
    "EUR",
    "GBP",
    "CHF",
    "CAD",
    "AUD",
    "NZD",
    "JPY",
    # Europe (6)
    "PLN",
    "CZK",
    "DKK",
    "SEK",
    "NOK",
    "HUF",
    # CIS / Eastern Europe (3)
    "RUB",
    "UAH",
    "GEL",
    # Asia (11)
    "CNY",
    "HKD",
    "KRW",
    "INR",
    "IDR",
    "MYR",
    "PHP",
    "THB",
    "VND",
    "PKR",
    "SGD",
    # Americas (4)
    "BRL",
    "MXN",
    "ARS",
    "CLP",
    # Middle East / Africa (5)
    "TRY",
    "AED",
    "ILS",
    "NGN",
    "ZAR",
    # Additional supported fiat currencies (8)
    "BDT",
    "BHD",
    "BMD",
    "KWD",
    "LKR",
    "MMK",
    "SAR",
    "TWD",
)

# All 50 supported invoice pricing currencies (5 crypto assets + 45 fiat currencies).
SUPPORTED_CURRENCIES: tuple[str, ...] = CRYPTO_ASSETS + FIAT_CURRENCIES

INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

CRYPTO_ASSET_SET: frozenset[str] = frozenset(CRYPTO_ASSETS)
DEPOSIT_NETWORK_SET: frozenset[str] = frozenset(DEPOSIT_NETWORKS)
WITHDRAWAL_NETWORK_SET: frozenset[str] = frozenset(WITHDRAWAL_NETWORKS)
FIAT_CURRENCY_SET: frozenset[str] = frozenset(FIAT_CURRENCIES)
SUPPORTED_CURRENCY_SET: frozenset[str] = frozenset(SUPPORTED_CURRENCIES)
INVOICE_STATUS_SET: frozenset[str] = frozenset(INVOICE_STATUSES)
