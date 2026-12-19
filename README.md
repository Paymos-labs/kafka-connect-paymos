# Paymos Connector for Apache Kafka Connect

Apache-2.0 Java 17 Apache Kafka Connect **source** and **sink** connectors (`io.paymos:kafka-connect-paymos:1.0.0`) packaged for Confluent Hub and standard Apache Kafka Connect 3.x workers — built with **zero third-party runtime dependencies** to eliminate plugin classloader conflicts.

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up. It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and **1 gold-backed asset** (`XAUT`; 6 invoice decimal places, strictly separate from stablecoins) across **13 mainnet deposit networks** (11 Payment Channel and withdrawal networks; `NEAR` and `SUI` are deposit-only), supports **45 ISO 4217 fiat invoicing currencies**, charges a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), and charges **0%** Paymos withdrawal commission (disclosed subsidised network fee only).

## Components

### 1. `PaymosWebhookSourceConnector` (Source)
- Hosts an embedded HTTP listener (`com.sun.net.httpserver.HttpServer`, default `127.0.0.1:8088/webhooks/paymos`) for real-time Paymos webhook ingestion.
- Enforces strict `POST`-only requests (`405 Method Not Allowed` + `Allow: POST`), exact path matching (`404`), and a configurable body size cap (default `262144` bytes / 256 KiB; rejects larger payloads with `413 Payload Too Large`).
- Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) in constant time (`MessageDigest.isEqual`) across all `(secret, v1)` pairs with primary (`whsec_*`) and optional rotated previous (`whsec_*`) secrets, `0..86400s` replay protection (default `300s`, `t > 0`), and strict header-alias rejection.
- Validates every event against all **18 canonical Paymos webhook event types** (`PaymosCanon.WebhookEventType`) and orders drained batches by verified signature timestamp `t`.
- Uses a bounded `ArrayBlockingQueue` (default capacity `1024`) that returns HTTP `503 Service Unavailable` with RFC 9457 `ProblemDetails` on backpressure instead of unbounded memory growth.
- Returns RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with fail-closed O(N) secret redaction on every error.
- Publishes strongly typed Kafka Connect `SourceRecord` structs (`io.paymos.connect.WebhookEvent`) to `paymos.webhooks` with fields: `event_id`, `event_type`, `occurred_at`, `invoice_id`, `status`, `currency`, `amount`, `network`, and `raw_payload` (non-secret payload only).

### 2. `PaymosInvoiceSinkConnector` (Sink)
- Consumes invoice command records (`Struct`, `Map<String, Object>`, or JSON `String`) matching the exact Paymos Merchant API v1 wire contract:
  - `action: "create_invoice"` -> `POST /v1/invoices` requiring `project_id` (`prj_...`, from record or `paymos.project.id`), `amount`, `currency`, and `external_order_id` (`external_order_id` or `order_id`, up to 128 chars), plus optional `network` (13 deposit networks), `customer_fee_percent` (`0..100`), `client_id` (up to 200 chars), and `products` (1..50 line items).
  - `action: "cancel_invoice"` -> `POST /v1/invoices/{id}/cancel` with JSON body `{"reason": "..."}` requiring `invoice_id` and non-empty `reason` (from record or `paymos.cancel.default.reason`).
- Signs every authenticated request to **`https://api.paymos.io`** (shared by both Production and Sandbox; selected solely by API key prefix) with canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}` (empty request bodies hash to `""`, never `sha256("")`), enforcing centralized route-vs-key-role and route-vs-environment rules.
- Supports optional startup connectivity and clock check via strictly unsigned `GET /v1/time` (zero `Authorization` or `X-Request-Timestamp` headers, strictly validating `{"server_time": <int64>}`).
- Strictly allowlists returned Hosted Checkout URLs to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- Stores `paymos.api.secret`, `paymos.webhook.secret`, and `paymos.webhook.previous.secret` using Kafka Connect `ConfigDef.Type.PASSWORD` so plaintext secrets are never logged.

## Installation

### Confluent Hub Archive
Build the official Confluent Hub component archive:

```bash
mvn clean verify
```

This produces `target/paymoslabs-kafka-connect-paymos-1.0.0.zip` containing `manifest.json`, `assets/paymos-logo.png`, `doc/`, `etc/`, and `lib/kafka-connect-paymos-1.0.0.jar` (`connect-api` is `provided` and never bundled).

Install into a local Confluent Platform or Apache Kafka Connect worker:

```bash
confluent-hub install target/paymoslabs-kafka-connect-paymos-1.0.0.zip
```

Or extract `paymoslabs-kafka-connect-paymos-1.0.0/` into your worker's `plugin.path` directory and restart Kafka Connect.

## Configuration

### Source Connector (`etc/paymos-webhook-source.properties`)

```properties
name=paymos-webhook-source
connector.class=io.paymos.connect.PaymosWebhookSourceConnector
tasks.max=1
paymos.webhook.topic=paymos.webhooks
paymos.webhook.bind.host=127.0.0.1
paymos.webhook.bind.port=8088
paymos.webhook.path=/webhooks/paymos
paymos.webhook.secret=REPLACE_WITH_YOUR_WEBHOOK_SECRET
paymos.webhook.tolerance.seconds=300
paymos.webhook.max.body.bytes=262144
paymos.webhook.queue.capacity=1024
```

### Sink Connector (`etc/paymos-invoice-sink.properties`)

```properties
name=paymos-invoice-sink
connector.class=io.paymos.connect.PaymosInvoiceSinkConnector
tasks.max=1
topics=paymos.invoice.commands
paymos.api.key=REPLACE_WITH_YOUR_API_KEY
paymos.api.secret=REPLACE_WITH_YOUR_API_SECRET
paymos.api.base.url=https://api.paymos.io
paymos.project.id=REPLACE_WITH_YOUR_PROJECT_ID
```

Example `create_invoice` sink command JSON record:

```json
{
  "action": "create_invoice",
  "project_id": "prj_1",
  "amount": "47.00",
  "currency": "USD",
  "external_order_id": "order-1042",
  "client_id": "cust-8841",
  "customer_fee_percent": 50,
  "products": [
    {
      "title": "Studio Pro",
      "description": "One-month access",
      "quantity": 2,
      "unit_amount": "24.50"
    }
  ]
}
```

Cancel an existing invoice (`reason` is required by Paymos or via `paymos.cancel.default.reason`):

```json
{
  "action": "cancel_invoice",
  "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
  "reason": "Customer requested cancellation"
}
```

## Supported Assets, Networks & Currencies

- **4 Stablecoins (2 decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
- **1 Gold-Backed Asset (6 decimal places):** `XAUT` (strictly separate from stablecoins)
- **13 Mainnet Deposit Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` (deposit-only), `SUI` (deposit-only), `PLASMA`
- **11 Payment Channel & Withdrawal Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA`
- **45 ISO 4217 Fiat Invoicing Currencies:** 0dp (`JPY`, `KRW`, `VND`, `CLP`), 3dp (`BHD`, `KWD`), and 39 2dp currencies
- **9 Invoice Lifecycle Statuses & 18 Webhook Event Types:** enforced in `PaymosCanon`

## Documentation & Support

- Paymos Overview & API Reference: [https://paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhooks & Signature Verification: [https://paymos.io/docs/webhooks](https://paymos.io/docs/webhooks) · [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Supported Assets & Currencies: [https://paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Sandbox Testing Guide: [https://paymos.io/docs/testing](https://paymos.io/docs/testing)
- RFC 9457 Error Codes: [https://paymos.io/docs/errors/codes](https://paymos.io/docs/errors/codes)
- Pricing: [https://paymos.io/pricing](https://paymos.io/pricing)
- Merchant Dashboard: [https://app.paymos.io](https://app.paymos.io)
- Support: [support@paymos.io](mailto:support@paymos.io)

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0).
