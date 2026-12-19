package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.common.config.Config;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.common.config.ConfigValue;
import org.apache.kafka.connect.data.Schema;
import org.apache.kafka.connect.data.SchemaBuilder;
import org.apache.kafka.connect.data.Struct;
import org.apache.kafka.connect.errors.DataException;
import org.apache.kafka.connect.errors.RetriableException;
import org.apache.kafka.connect.sink.SinkRecord;
import org.junit.jupiter.api.Test;

/**
 * Integration tests for {@link PaymosInvoiceSinkConnector}, {@link PaymosInvoiceSinkTask},
 * {@link PaymosInvoiceSinkConfig}, and {@link PaymosApiClient} against a local loopback mock HTTP
 * server: real Paymos Merchant API v1 invoice create/cancel contracts, unsigned {@code GET /v1/time},
 * {@code pk_*} refusal on {@code /v1/balances}, Hosted Checkout URL allowlist & non-String fail-closed,
 * {@code BigDecimal} extreme-exponent OOM DoS blocking, Retry-After overflow clamping, and connectTimeout.
 */
final class PaymosInvoiceSinkTaskTest {

    private static final long FIXED_EPOCH = 1_700_000_000L;
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(FIXED_EPOCH), ZoneOffset.UTC);
    private static final String PK_KEY = "pk_test_key";
    private static final String RK_KEY = "rk_test_key";
    private static final String SK_SECRET = "sk_test_secret";

    private record CapturedRequest(
            String method,
            String path,
            String authorization,
            String timestamp,
            String contentType,
            String userAgent,
            String body
    ) {
    }

    @Test
    void sinkConfigMasksSecretEnforcesApiOriginProjectIdAndConnectorThrowsConfigException() {
        Map<String, String> valid = sinkProps(PK_KEY, SK_SECRET);
        PaymosInvoiceSinkConfig cfg = new PaymosInvoiceSinkConfig(valid);
        assertEquals(PaymosCanon.API_BASE_URL, cfg.apiBaseUrl());
        assertEquals("prj_default_1", cfg.defaultProjectId());
        assertEquals("[hidden]", cfg.getPassword(PaymosInvoiceSinkConfig.API_SECRET_CONFIG).toString());

        // Production API client honors configured timeout for TCP connectTimeout
        PaymosApiClient customTimeoutClient = new PaymosApiClient(PK_KEY, SK_SECRET, Duration.ofSeconds(3), 1);
        assertEquals(Duration.ofSeconds(3), customTimeoutClient.connectTimeout());

        // Rejects non-canonical API origin
        Map<String, String> badOrigin = new HashMap<>(valid);
        badOrigin.put(PaymosInvoiceSinkConfig.API_BASE_URL_CONFIG, "https://api.example.com");
        assertThrows(ConfigException.class, () -> new PaymosInvoiceSinkConfig(badOrigin));

        // Rejects non-prefixed project_id (must start with prj_)
        Map<String, String> badProject = new HashMap<>(valid);
        badProject.put(PaymosInvoiceSinkConfig.PROJECT_ID_CONFIG, "bare_project_1");
        assertThrows(ConfigException.class, () -> new PaymosInvoiceSinkConfig(badProject));

        // Rejects mismatched Live/Sandbox credential environments
        Map<String, String> mismatch = new HashMap<>(valid);
        mismatch.put(PaymosInvoiceSinkConfig.API_KEY_CONFIG, "pk_live_demo1");
        mismatch.put(PaymosInvoiceSinkConfig.API_SECRET_CONFIG, "sk_test_demo1");
        assertThrows(ConfigException.class, () -> new PaymosInvoiceSinkConfig(mismatch));

        // Connector.start throws ConfigException (not IllegalArgumentException) on rk_* and handles null optional entry
        PaymosInvoiceSinkConnector connector = new PaymosInvoiceSinkConnector();
        assertEquals(PaymosCanon.CONNECTOR_VERSION, connector.version());
        assertEquals(PaymosInvoiceSinkTask.class, connector.taskClass());
        assertThrows(ConfigException.class, () -> connector.start(sinkProps(RK_KEY, SK_SECRET)));

        Map<String, String> withNullOptional = new HashMap<>(valid);
        withNullOptional.put("optional.custom.null", null);
        connector.start(withNullOptional);
        assertEquals(2, connector.taskConfigs(2).size());
        connector.stop();

        Config payoutValidation = connector.validate(sinkProps(RK_KEY, SK_SECRET));
        assertTrue(hasError(payoutValidation, PaymosInvoiceSinkConfig.API_KEY_CONFIG));

        Config mismatchValidation = connector.validate(mismatch);
        assertTrue(hasError(mismatchValidation, PaymosInvoiceSinkConfig.API_SECRET_CONFIG));
    }

    @Test
    void sinkTaskCreatesAndCancelsInvoicesMatchingExactPaymosMerchantApiWireContract() throws Exception {
        List<CapturedRequest> captured = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/time", ex -> {
                captured.add(new CapturedRequest(
                        ex.getRequestMethod(),
                        ex.getRequestURI().getRawPath(),
                        ex.getRequestHeaders().getFirst("Authorization"),
                        ex.getRequestHeaders().getFirst("X-Request-Timestamp"),
                        ex.getRequestHeaders().getFirst("Content-Type"),
                        ex.getRequestHeaders().getFirst("User-Agent"),
                        new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)
                ));
                sendJson(ex, 200, "{\"server_time\":1700000000}");
            });
            server.createContext("/v1/invoices", ex -> {
                String path = ex.getRequestURI().getRawPath();
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                captured.add(new CapturedRequest(
                        ex.getRequestMethod(),
                        path,
                        ex.getRequestHeaders().getFirst("Authorization"),
                        ex.getRequestHeaders().getFirst("X-Request-Timestamp"),
                        ex.getRequestHeaders().getFirst("Content-Type"),
                        ex.getRequestHeaders().getFirst("User-Agent"),
                        body
                ));
                if (path.endsWith("/cancel")) {
                    sendJson(ex, 200, "{\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"status\":\"cancelled\"}");
                } else {
                    sendJson(ex, 201, "{\"invoice_id\":\"inv_created_1\",\"status\":\"awaiting_client\",\"payment_url\":\"https://checkout.paymos.io/invoice/inv_created_1\"}");
                }
            });
            server.start();

            String loopbackUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            PaymosApiClient client = new PaymosApiClient(
                    loopbackUrl,
                    true,
                    PK_KEY,
                    SK_SECRET,
                    Duration.ofSeconds(5),
                    0,
                    0L,
                    PaymosApiClient.DEFAULT_MAX_RESPONSE_BYTES,
                    FIXED_CLOCK,
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
            );

            PaymosInvoiceSinkTask task = new PaymosInvoiceSinkTask(client);
            Map<String, String> props = sinkProps(PK_KEY, SK_SECRET);
            props.put(PaymosInvoiceSinkConfig.VERIFY_SERVER_TIME_ON_START_CONFIG, "true");
            props.put(PaymosInvoiceSinkConfig.CANCEL_DEFAULT_REASON_CONFIG, "Default workflow timeout");
            task.start(props);

            try {
                // 1. Struct record (create_invoice with explicit project_id, network, customer_fee_percent, client_id)
                Schema cmdSchema = SchemaBuilder.struct()
                        .field("action", Schema.STRING_SCHEMA)
                        .field("project_id", Schema.STRING_SCHEMA)
                        .field("amount", Schema.STRING_SCHEMA)
                        .field("currency", Schema.STRING_SCHEMA)
                        .field("external_order_id", Schema.STRING_SCHEMA)
                        .field("network", Schema.OPTIONAL_STRING_SCHEMA)
                        .field("customer_fee_percent", Schema.OPTIONAL_INT32_SCHEMA)
                        .field("client_id", Schema.OPTIONAL_STRING_SCHEMA)
                        .build();
                Struct createStruct = new Struct(cmdSchema)
                        .put("action", "create_invoice")
                        .put("project_id", "prj_explicit_1")
                        .put("amount", "47.00")
                        .put("currency", "USDT")
                        .put("external_order_id", "ord-struct-1")
                        .put("network", "TON")
                        .put("customer_fee_percent", 50)
                        .put("client_id", "cust-42");

                // 2. Map record (uses paymos.project.id default + products with omitted null description)
                Map<String, Object> createMap = Map.of(
                        "action", "create_invoice",
                        "amount", "1000",
                        "currency", "JPY",
                        "order_id", "ord-map-2",
                        "products", List.of(
                                Map.of("title", "Studio Pro", "description", "Monthly", "quantity", 2, "unit_amount", "500"),
                                Map.of("title", "Support", "quantity", 1, "unit_amount", "0")
                        )
                );

                // 3. JSON string record (cancel_invoice with explicit reason -> JSON body {"reason":"..."})
                String cancelJson = "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\",\"reason\":\"Customer cancelled\"}";

                // 4. JSON string record (cancel_invoice falling back to paymos.cancel.default.reason)
                String cancelDefaultReasonJson = "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_74BPZFhr9qy9Uz2fbRkdJX\"}";

                task.put(List.of(
                        new SinkRecord("paymos.invoice.commands", 0, null, "k1", cmdSchema, createStruct, 0),
                        new SinkRecord("paymos.invoice.commands", 0, null, "k2", null, createMap, 1),
                        new SinkRecord("paymos.invoice.commands", 0, null, "k3", Schema.STRING_SCHEMA, cancelJson, 2),
                        new SinkRecord("paymos.invoice.commands", 0, null, "k4", Schema.STRING_SCHEMA, cancelDefaultReasonJson, 3)
                ));
            } finally {
                task.stop();
            }

            assertEquals(5, captured.size());

            // Verify startup GET /v1/time was strictly UNSIGNED
            CapturedRequest timeReq = captured.get(0);
            assertEquals("GET", timeReq.method());
            assertEquals("/v1/time", timeReq.path());
            assertNull(timeReq.authorization(), "GET /v1/time MUST NOT send Authorization header");
            assertNull(timeReq.timestamp(), "GET /v1/time MUST NOT send X-Request-Timestamp header");
            assertEquals(PaymosCanon.USER_AGENT, timeReq.userAgent());

            // Verify first POST /v1/invoices real wire fields & HMAC signature
            CapturedRequest createReq1 = captured.get(1);
            assertEquals("POST", createReq1.method());
            assertEquals("/v1/invoices", createReq1.path());
            assertEquals("1700000000", createReq1.timestamp());
            String expectedAuth1 = PaymosSigner.authorizationHeader(
                    PK_KEY, SK_SECRET, "1700000000", "POST", "/v1/invoices", "", createReq1.body());
            assertEquals(expectedAuth1, createReq1.authorization());
            assertTrue(createReq1.body().contains("\"project_id\":\"prj_explicit_1\""));
            assertTrue(createReq1.body().contains("\"external_order_id\":\"ord-struct-1\""));
            assertTrue(createReq1.body().contains("\"network\":\"TON\""));
            assertTrue(createReq1.body().contains("\"customer_fee_percent\":50"));
            assertTrue(createReq1.body().contains("\"client_id\":\"cust-42\""));
            assertFalse(createReq1.body().contains("callback_url"));

            // Verify second POST /v1/invoices uses default project_id & omits null product description
            CapturedRequest createReq2 = captured.get(2);
            assertTrue(createReq2.body().contains("\"project_id\":\"prj_default_1\""));
            assertTrue(createReq2.body().contains("\"amount\":\"1000\""));
            assertTrue(createReq2.body().contains("\"currency\":\"JPY\""));
            assertTrue(createReq2.body().contains("\"title\":\"Support\",\"quantity\":1,\"unit_amount\":\"0\""));

            // Verify cancel_invoice sends Content-Type: application/json and {"reason":"..."} signed properly
            CapturedRequest cancelReq = captured.get(3);
            assertEquals("POST", cancelReq.method());
            assertEquals("/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", cancelReq.path());
            assertEquals("application/json; charset=utf-8", cancelReq.contentType());
            assertEquals("{\"reason\":\"Customer cancelled\"}", cancelReq.body());
            String expectedCancelAuth = PaymosSigner.authorizationHeader(
                    PK_KEY, SK_SECRET, "1700000000", "POST", cancelReq.path(), "", cancelReq.body());
            assertEquals(expectedCancelAuth, cancelReq.authorization());

            // Verify default cancel reason fallback
            CapturedRequest cancelReqDefault = captured.get(4);
            assertEquals("{\"reason\":\"Default workflow timeout\"}", cancelReqDefault.body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void defeatsBigDecimalOomDosBombsMissingRequiredFieldsWgtOrderIdAndRetryAfterOverflow() {
        // HIGH-1: BigDecimal extreme exponent OOM bombs blocked BEFORE toPlainString()
        assertThrows(DataException.class, () -> PaymosInvoiceSinkTask.readDecimalString(
                Map.of("amount", new BigDecimal("1e999999999")), "amount", false));
        assertThrows(DataException.class, () -> PaymosInvoiceSinkTask.readDecimalString(
                Map.of("amount", new BigDecimal("1e-999999999")), "amount", false));
        assertThrows(DataException.class, () -> PaymosInvoiceSinkTask.readDecimalString(
                Map.of("amount", Double.POSITIVE_INFINITY), "amount", false));
        assertThrows(DataException.class, () -> PaymosInvoiceSinkTask.readDecimalString(
                Map.of("amount", 1e300), "amount", false));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject(
                "{\"action\":\"create_invoice\",\"project_id\":\"prj_1\",\"external_order_id\":\"o1\",\"amount\":1e999999999,\"currency\":\"USD\"}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject(
                "{\"action\":\"create_invoice\",\"project_id\":\"prj_1\",\"external_order_id\":\"o1\",\"amount\":1e-999999999,\"currency\":\"USD\"}"));

        // CRITICAL-1: missing project_id, missing external_order_id, wgt_ external_order_id, missing cancel reason
        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                null, "10.00", "USD", "ord-1", null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                "not_prefixed", "10.00", "USD", "ord-1", null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                "prj_1", "10.00", "USD", null, null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new PaymosApiClient.CreateInvoiceRequest(
                "prj_1", "10.00", "USD", "wgt_public_key_1", null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> PaymosApiClient.validateCancelReason("   "));

        // MEDIUM-3: Retry-After signed long overflow clamped safely before multiplying by 1000L
        assertEquals(5_000L, PaymosApiClient.computeRetryDelayMs(150L, 1, "9223372036854775807"));
        assertEquals(2_000L, PaymosApiClient.computeRetryDelayMs(150L, 1, "2"));
        assertEquals(0L, PaymosApiClient.computeRetryDelayMs(150L, 1, "0"));
    }

    @Test
    void refusesPkKeyOnBalancesAllowsRkKeyAndFailsClosedOnBadCheckoutUrlOrBadCancelId() throws Exception {
        AtomicInteger balancesHits = new AtomicInteger(0);
        AtomicInteger invoiceMode = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/balances", ex -> {
                balancesHits.incrementAndGet();
                sendJson(ex, 200, "{\"balances\":[{\"currency\":\"USDT\",\"available\":\"100.00\"}]}");
            });
            server.createContext("/v1/invoices", ex -> {
                String path = ex.getRequestURI().getRawPath();
                if (path.endsWith("/cancel")) {
                    sendJson(ex, 200, "{\"invoice_id\":\"../bad_id\",\"status\":\"cancelled\"}");
                    return;
                }
                if (invoiceMode.getAndIncrement() == 0) {
                    sendJson(ex, 201, "{\"invoice_id\":\"inv_evil\",\"status\":\"awaiting_client\",\"payment_url\":\"https://evil.example/invoice/inv_evil\"}");
                } else {
                    sendJson(ex, 201, "{\"invoice_id\":\"inv_nonstring\",\"status\":\"awaiting_client\",\"payment_url\":12345}");
                }
            });
            server.createContext("/v1/time", ex ->
                    sendJson(ex, 200, "{\"server_time\":\"not-an-integer\"}"));
            server.start();

            String loopbackUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            HttpClient rawHttp = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

            PaymosApiClient pkClient = new PaymosApiClient(
                    loopbackUrl, true, PK_KEY, SK_SECRET, Duration.ofSeconds(5), 0, 0L,
                    PaymosApiClient.DEFAULT_MAX_RESPONSE_BYTES, FIXED_CLOCK, rawHttp);
            assertThrows(IllegalArgumentException.class, pkClient::getBalances);
            assertEquals(0, balancesHits.get(), "pk_* must be rejected before calling /v1/balances");

            PaymosApiClient rkClient = new PaymosApiClient(
                    loopbackUrl, true, RK_KEY, SK_SECRET, Duration.ofSeconds(5), 0, 0L,
                    PaymosApiClient.DEFAULT_MAX_RESPONSE_BYTES, FIXED_CLOCK, rawHttp);
            Map<String, Object> balances = rkClient.getBalances();
            assertEquals(1, balancesHits.get());
            assertNotNull(balances.get("balances"));

            // Non-allowlisted Hosted Checkout URL rejected
            PaymosApiClient.CreateInvoiceRequest req = new PaymosApiClient.CreateInvoiceRequest(
                    "prj_1", "10.00", "USD", "ord-1", null, null, null, null);
            assertThrows(PaymosApiClient.PaymosApiException.class, () -> pkClient.createInvoice(req));

            // MEDIUM-4: non-String payment_url fails closed
            assertThrows(PaymosApiClient.PaymosApiException.class, () -> pkClient.createInvoice(req));

            // MEDIUM-4: invalid returned invoice_id on cancel fails closed
            assertThrows(PaymosApiClient.PaymosApiException.class, () -> pkClient.cancelInvoice("inv_1", "reason"));

            // Non-int64 server_time from /v1/time is rejected
            assertThrows(PaymosApiClient.PaymosApiException.class, pkClient::fetchServerTime);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rateLimitRaisesRetriableExceptionWithSecretsRedactedAndMissingCancelReasonRaisesDataException() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/v1/invoices", ex -> sendJson(
                    ex,
                    429,
                    "{\"type\":\"about:blank\",\"title\":\"Rate Limit Exceeded\",\"status\":429,\"detail\":\"Too many requests for "
                            + SK_SECRET + "\",\"code\":\"rate_limit\"}"
            ));
            server.start();

            String loopbackUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            PaymosApiClient client = new PaymosApiClient(
                    loopbackUrl, true, PK_KEY, SK_SECRET, Duration.ofSeconds(5), 0, 0L,
                    PaymosApiClient.DEFAULT_MAX_RESPONSE_BYTES, FIXED_CLOCK,
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build());

            PaymosInvoiceSinkTask task = new PaymosInvoiceSinkTask(client);
            task.start(sinkProps(PK_KEY, SK_SECRET));
            try {
                RetriableException thrown = assertThrows(
                        RetriableException.class,
                        () -> task.put(List.of(new SinkRecord(
                                "paymos.invoice.commands",
                                0,
                                null,
                                "k1",
                                Schema.STRING_SCHEMA,
                                "{\"action\":\"create_invoice\",\"amount\":\"10.00\",\"currency\":\"USD\",\"external_order_id\":\"ord-429\"}",
                                0
                        )))
                );
                assertFalse(thrown.getMessage().contains(SK_SECRET), "Secret must never leak in RetriableException");
                assertTrue(thrown.getMessage().contains("[REDACTED]"));

                // cancel_invoice without reason (and no default configured) raises DataException without HTTP call
                assertThrows(
                        DataException.class,
                        () -> task.put(List.of(new SinkRecord(
                                "paymos.invoice.commands",
                                0,
                                null,
                                "k2",
                                Schema.STRING_SCHEMA,
                                "{\"action\":\"cancel_invoice\",\"invoice_id\":\"inv_1\"}",
                                1
                        )))
                );
            } finally {
                task.stop();
            }
        } finally {
            server.stop(0);
        }
    }

    private static boolean hasError(Config config, String key) {
        for (ConfigValue cv : config.configValues()) {
            if (key.equals(cv.name())) {
                return !cv.errorMessages().isEmpty();
            }
        }
        return false;
    }

    private static Map<String, String> sinkProps(String apiKey, String apiSecret) {
        Map<String, String> props = new HashMap<>();
        props.put(PaymosInvoiceSinkConfig.API_KEY_CONFIG, apiKey);
        props.put(PaymosInvoiceSinkConfig.API_SECRET_CONFIG, apiSecret);
        props.put(PaymosInvoiceSinkConfig.API_BASE_URL_CONFIG, PaymosCanon.API_BASE_URL);
        props.put(PaymosInvoiceSinkConfig.PROJECT_ID_CONFIG, "prj_default_1");
        props.put(PaymosInvoiceSinkConfig.HTTP_TIMEOUT_MS_CONFIG, "5000");
        props.put(PaymosInvoiceSinkConfig.HTTP_MAX_RETRIES_CONFIG, "0");
        return props;
    }

    private static void sendJson(com.sun.net.httpserver.HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
