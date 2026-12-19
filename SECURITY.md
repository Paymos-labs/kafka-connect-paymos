# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include as much detail as possible (affected connector/class, reproduction steps, and expected vs. observed behavior). We acknowledge security reports promptly and coordinate disclosure once a fix is verified.

## Security Architecture Notes

- **Secret handling in Kafka Connect:** `paymos.api.secret`, `paymos.webhook.secret`, and `paymos.webhook.previous.secret` are declared with `ConfigDef.Type.PASSWORD` so Kafka Connect masks them in worker logs and REST API responses. Use a Kafka Connect `ConfigProvider` (Vault, AWS Secrets Manager, Kubernetes Secrets) in production rather than plaintext properties files.
- **Single locked API origin:** Production and Sandbox share `https://api.paymos.io` (selected purely by API key prefix). `PaymosApiClient` enforces `HttpClient.Redirect.NEVER`, TLS 1.2+ with HTTPS hostname verification, bounded response body streaming, unsigned `GET /v1/time`, and strict role checks (`pk_*` for invoices, `rk_*` for balances).
- **Hosted Checkout URL allowlist:** Returned checkout URLs are strictly allowlisted to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` with zero query parameters, fragments, percent-encoding, traversal segments, explicit ports, trailing host dots, or userinfo.
- **Constant-time webhook verification & DoS bounds:** `PaymosWebhookSourceTask` enforces `POST`-only delivery, bounded payload reads (`413 Payload Too Large`), constant-time `MessageDigest.isEqual` across all `(secret, v1)` pairs, `0..86400s` replay protection, canonical 18-event validation, and bounded `ArrayBlockingQueue` backpressure (`503 Service Unavailable`). Always deploy the embedded webhook listener behind a TLS-terminating reverse proxy bound to loopback (`127.0.0.1`) or an internal network interface.
- **RFC 9457 Problem Details & fail-closed redaction:** Every HTTP error response emits `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store` without echoing raw exception messages or secrets.
