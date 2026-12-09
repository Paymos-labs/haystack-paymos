# Changelog

All notable changes to `paymos-haystack` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added

- Canonical Paymos Merchant API HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp`), RFC 3986 query canonicalization, and dual-`v1` webhook signature verification passing all 20 conformance vectors.
- SSRF-hardened `PaymosClient` built on `httpx.Client` with strict public HTTPS `base_url` validation, decimal amount validation, 5 crypto asset + 45 fiat currency allowlist enforcement, fiat `network` omission, public HTTPS `payment_url` verification, redirect disabling, bounded response reads, and secret redaction.
- Four Haystack 2.x / 3.x `@component` classes using `haystack.utils.Secret` (`default_to_dict`, `default_from_dict`, `deserialize_secrets_inplace`) with zero secret serialization leakage:
  - `PaymosInvoiceCreator`
  - `PaymosInvoiceLookup`
  - `PaymosBalanceChecker`
  - `PaymosWebhookVerifier`
- `create_paymos_tools()` helper returning Haystack `ComponentTool` instances ready for `Agent` and `ToolInvoker` workflows.
- Runnable pipeline and agent tool example in `examples/pipeline_demo.py`.
