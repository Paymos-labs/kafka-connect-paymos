/**
 * Apache Kafka Connect source and sink connectors for Paymos custodial crypto payments.
 *
 * <p>Provides:
 * <ul>
 *   <li>{@link io.paymos.connect.PaymosWebhookSourceConnector} and
 *       {@link io.paymos.connect.PaymosWebhookSourceTask} — embedded HTTP webhook receiver with
 *       constant-time {@code X-Webhook-Signature} verification, RFC 9457 Problem Details error
 *       responses, bounded {@code ArrayBlockingQueue} backpressure, and strongly typed Kafka
 *       Connect {@code SourceRecord} emission.</li>
 *   <li>{@link io.paymos.connect.PaymosInvoiceSinkConnector} and
 *       {@link io.paymos.connect.PaymosInvoiceSinkTask} — HMAC-SHA256 signed Merchant API v1
 *       invoice creation and cancellation sink targeting strictly {@code https://api.paymos.io}
 *       with Hosted Checkout URL allowlisting and unsigned {@code GET /v1/time} support.</li>
 *   <li>{@link io.paymos.connect.PaymosCanon}, {@link io.paymos.connect.PaymosSigner},
 *       {@link io.paymos.connect.PaymosWebhookVerifier}, {@link io.paymos.connect.PaymosRedactor},
 *       {@link io.paymos.connect.PaymosCheckoutUrl}, {@link io.paymos.connect.PaymosProblemDetails},
 *       and {@link io.paymos.connect.PaymosApiClient}.</li>
 * </ul>
 */
package io.paymos.connect;
