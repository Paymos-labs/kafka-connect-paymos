package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.connect.data.Struct;
import org.apache.kafka.connect.source.SourceRecord;
import org.junit.jupiter.api.Test;

/**
 * Live loopback integration tests for {@link PaymosWebhookSourceConnector},
 * {@link PaymosWebhookSourceTask}, and {@link PaymosWebhookSourceConfig}: HTTP POST delivery ->
 * {@code poll()} -> strongly-typed {@link SourceRecord}, {@code t}-based ordering, secret rotation,
 * idempotent {@code event_id} deduplication, replay/bad-sig/HEAD 405/413/431/Slowloris 408/503
 * backpressure, and null-safe connector config copy.
 */
final class PaymosWebhookSourceTaskTest {

    private static final long FIXED_EPOCH = 1_700_000_000L;
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(FIXED_EPOCH), ZoneOffset.UTC);
    private static final String PRIMARY_SECRET = "whsec_source_primary_fixture";
    private static final String PREVIOUS_SECRET = "whsec_source_previous_fixture";

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    void configDefMasksSecretsValidatesBoundsAndConnectorHandlesNullOptionalEntry() {
        Map<String, String> valid = baseProps(10, 4096);
        PaymosWebhookSourceConfig cfg = new PaymosWebhookSourceConfig(valid);
        assertEquals("paymos.webhooks", cfg.topic());
        assertEquals(PRIMARY_SECRET, cfg.primarySecret());
        assertEquals(PREVIOUS_SECRET, cfg.previousSecret());
        assertEquals("[hidden]", cfg.getPassword(PaymosWebhookSourceConfig.WEBHOOK_SECRET_CONFIG).toString());
        assertEquals("[hidden]", cfg.getPassword(PaymosWebhookSourceConfig.WEBHOOK_PREVIOUS_SECRET_CONFIG).toString());

        Map<String, String> withNullOptional = new HashMap<>(valid);
        withNullOptional.put("optional.custom.null", null);

        PaymosWebhookSourceConnector connector = new PaymosWebhookSourceConnector();
        assertEquals(PaymosCanon.CONNECTOR_VERSION, connector.version());
        assertEquals(PaymosWebhookSourceTask.class, connector.taskClass());
        assertNotNull(connector.config());
        connector.start(withNullOptional);
        assertEquals(1, connector.taskConfigs(4).size(), "Single listener task must own bind port");
        connector.stop();

        Map<String, String> badSecret = new HashMap<>(valid);
        badSecret.put(PaymosWebhookSourceConfig.WEBHOOK_SECRET_CONFIG, "not_whsec_secret");
        assertThrows(ConfigException.class, () -> new PaymosWebhookSourceConfig(badSecret));

        Map<String, String> badTolerance = new HashMap<>(valid);
        badTolerance.put(PaymosWebhookSourceConfig.TOLERANCE_SECONDS_CONFIG, "86401");
        assertThrows(ConfigException.class, () -> new PaymosWebhookSourceConfig(badTolerance));
    }

    @Test
    void liveLoopbackHttpPostDeliversTypedSourceRecordsOrderedBySignatureTimestampAndDedupesEventIds() throws Exception {
        PaymosWebhookSourceTask task = new PaymosWebhookSourceTask(FIXED_CLOCK);
        task.start(baseProps(16, 4096));
        try {
            URI endpoint = URI.create("http://127.0.0.1:" + task.listeningPort() + "/webhooks/paymos");

            // Deliver newer timestamp first (t = FIXED_EPOCH + 20) using primary secret
            String bodyLater = "{\"event_id\":\"evt_later\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000020,\"data\":{\"invoice_id\":\"inv_20\",\"status\":\"paid\",\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\",\"expected\":\"25.00\"}}}";
            byte[] bytesLater = bodyLater.getBytes(StandardCharsets.UTF_8);
            String sigLater = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, bytesLater, FIXED_EPOCH + 20);

            HttpResponse<String> r1 = postWebhook(endpoint, sigLater, bytesLater);
            assertEquals(200, r1.statusCode());
            assertEquals("nosniff", r1.headers().firstValue("X-Content-Type-Options").orElse(""));
            assertEquals("no-store", r1.headers().firstValue("Cache-Control").orElse(""));
            assertTrue(r1.body().contains("\"evt_later\""));
            assertFalse(r1.body().contains("\"duplicate\":true"));

            // Replay exact same event_id -> idempotent 200 OK {"received":true,"duplicate":true} without re-enqueueing
            HttpResponse<String> rDup = postWebhook(endpoint, sigLater, bytesLater);
            assertEquals(200, rDup.statusCode());
            assertTrue(rDup.body().contains("\"duplicate\":true"));
            assertTrue(rDup.body().contains("\"evt_later\""));

            // Deliver earlier timestamp second (t = FIXED_EPOCH + 5) signed by rotated PREVIOUS_SECRET
            String bodyEarlier = "{\"event_id\":\"evt_earlier\",\"event_type\":\"withdrawal.completed\",\"version\":1,\"occurred_at\":1700000005,\"data\":{\"withdrawal_id\":\"wdr_5\",\"invoice_id\":\"inv_5\",\"status\":\"completed\",\"network\":\"TRC20\",\"currency\":\"USDC\",\"amount\":\"12.50\"}}";
            byte[] bytesEarlier = bodyEarlier.getBytes(StandardCharsets.UTF_8);
            String sigEarlier = PaymosWebhookVerifier.generateRotatedHeader(
                    "whsec_unrelated_rotation_key", PREVIOUS_SECRET, bytesEarlier, FIXED_EPOCH + 5);

            HttpResponse<String> r2 = postWebhook(endpoint, sigEarlier, bytesEarlier);
            assertEquals(200, r2.statusCode());

            List<SourceRecord> polled = task.poll();
            assertEquals(2, polled.size(), "Duplicate event_id must not produce a second SourceRecord");

            SourceRecord first = polled.get(0);
            Struct s1 = (Struct) first.value();
            assertEquals("paymos.webhooks", first.topic());
            assertEquals("evt_earlier", first.key());
            assertEquals(PaymosWebhookSourceTask.WEBHOOK_EVENT_SCHEMA, first.valueSchema());
            assertEquals("evt_earlier", s1.getString("event_id"));
            assertEquals("withdrawal.completed", s1.getString("event_type"));
            assertEquals(1700000005L, s1.getInt64("occurred_at"));
            assertEquals("inv_5", s1.getString("invoice_id"));
            assertEquals("completed", s1.getString("status"));
            assertEquals("USDC", s1.getString("currency"));
            assertEquals("12.50", s1.getString("amount"));
            assertEquals("TRC20", s1.getString("network"));
            assertEquals(bodyEarlier, s1.getString("raw_payload"));

            SourceRecord second = polled.get(1);
            Struct s2 = (Struct) second.value();
            assertEquals("evt_later", s2.getString("event_id"));
            assertEquals("invoice.paid", s2.getString("event_type"));
            assertEquals(1700000020L, s2.getInt64("occurred_at"));
            assertEquals("inv_20", s2.getString("invoice_id"));
            assertEquals("paid", s2.getString("status"));
            assertEquals("USDT", s2.getString("currency"));
            assertEquals("25.00", s2.getString("amount"));
            assertEquals("TON", s2.getString("network"));
            assertEquals(bodyLater, s2.getString("raw_payload"));
        } finally {
            task.stop();
        }
    }

    @Test
    void rejectsReplayBadSignatureNonPostHead405WrongPathUnknownEvent413HeaderFlood431Slowloris408AndQueueFull503() throws Exception {
        PaymosWebhookSourceTask task = new PaymosWebhookSourceTask(FIXED_CLOCK);
        Map<String, String> props = baseProps(1, 2048);
        props.put(PaymosWebhookSourceConfig.READ_TIMEOUT_MS_CONFIG, "250");
        task.start(props);
        try {
            // Verify bounded executor throws RejectedExecutionException on saturation so OpenJDK HttpServer closes sockets
            ThreadPoolExecutor exec = task.httpExecutor();
            assertNotNull(exec);
            assertEquals(PaymosWebhookSourceTask.HTTP_CORE_THREADS, exec.getCorePoolSize());
            assertEquals(PaymosWebhookSourceTask.HTTP_MAX_THREADS, exec.getMaximumPoolSize());
            assertThrows(
                    RejectedExecutionException.class,
                    () -> exec.getRejectedExecutionHandler().rejectedExecution(() -> {}, exec)
            );

            int port = task.listeningPort();
            URI endpoint = URI.create("http://127.0.0.1:" + port + "/webhooks/paymos");

            // 1. Wrong path -> 404 ProblemDetails
            HttpResponse<String> wrongPath = HTTP.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/wrong"))
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertProblemResponse(wrongPath, 404, "not_found");

            // 2. Non-POST GET & HEAD -> 405 ProblemDetails + Allow: POST (HEAD returns empty body cleanly)
            HttpResponse<String> getResp = HTTP.send(
                    HttpRequest.newBuilder(endpoint).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertProblemResponse(getResp, 405, "method_not_allowed");
            assertEquals("POST", getResp.headers().firstValue("Allow").orElse(""));

            HttpResponse<String> headResp = HTTP.send(
                    HttpRequest.newBuilder(endpoint).method("HEAD", HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, headResp.statusCode());
            assertEquals("POST", headResp.headers().firstValue("Allow").orElse(""));
            assertEquals("", headResp.body());

            // 3. Header flood (> 64 headers) -> 431 ProblemDetails + Connection: close
            HttpRequest.Builder floodReq = HttpRequest.newBuilder(endpoint).POST(HttpRequest.BodyPublishers.ofString("{}"));
            for (int i = 0; i < 70; i++) {
                floodReq.header("X-Flood-" + i, "val");
            }
            HttpResponse<String> floodResp = HTTP.send(floodReq.build(), HttpResponse.BodyHandlers.ofString());
            assertProblemResponse(floodResp, 431, "request_header_fields_too_large");
            assertEquals("close", floodResp.headers().firstValue("Connection").orElse("").toLowerCase());

            // 4. Oversized body (> 2048 bytes) -> 413 Payload Too Large + Connection: close
            byte[] huge = ("{\"pad\":\"" + "a".repeat(2500) + "\"}").getBytes(StandardCharsets.UTF_8);
            String hugeSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, huge, FIXED_EPOCH);
            HttpResponse<String> tooLarge = postWebhook(endpoint, hugeSig, huge);
            assertProblemResponse(tooLarge, 413, "payload_too_large");
            assertEquals("close", tooLarge.headers().firstValue("Connection").orElse("").toLowerCase());

            // 5. Slowloris stalled body read -> 408 Request Timeout + Connection: close
            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setSoTimeout(3_000);
                OutputStream out = sock.getOutputStream();
                out.write(("POST /webhooks/paymos HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + port + "\r\n"
                        + "Content-Length: 100\r\n"
                        + "Content-Type: application/json\r\n\r\n"
                        + "{\"par").getBytes(StandardCharsets.US_ASCII));
                out.flush();
                InputStream in = sock.getInputStream();
                String rawResp = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                assertTrue(rawResp.startsWith("HTTP/1.1 408"), "Expected HTTP 408 on Slowloris stall, got: " + rawResp);
                assertTrue(rawResp.contains("application/problem+json; charset=utf-8"));
                assertTrue(rawResp.contains("\"request_timeout\""));
            }

            // 6. Stale timestamp & bad signature -> 401 ProblemDetails
            byte[] validBytes1 = "{\"event_id\":\"evt_bp_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\"}}"
                    .getBytes(StandardCharsets.UTF_8);
            String staleSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, validBytes1, FIXED_EPOCH - 500);
            assertProblemResponse(postWebhook(endpoint, staleSig, validBytes1), 401, "timestamp_out_of_range");

            String wrongSig = PaymosWebhookVerifier.generateHeader("whsec_wrong_secret_fixture", validBytes1, FIXED_EPOCH);
            assertProblemResponse(postWebhook(endpoint, wrongSig, validBytes1), 401, "invalid_signature");

            // 7. Non-canonical event_type -> 400 ProblemDetails + Connection: close
            byte[] unknownEvent = "{\"event_id\":\"evt_bad\",\"event_type\":\"invoice.made_up\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}"
                    .getBytes(StandardCharsets.UTF_8);
            String unknownSig = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, unknownEvent, FIXED_EPOCH);
            HttpResponse<String> unknownResp = postWebhook(endpoint, unknownSig, unknownEvent);
            assertProblemResponse(unknownResp, 400, "unsupported_event_type");
            assertEquals("close", unknownResp.headers().firstValue("Connection").orElse("").toLowerCase());

            // 8. Bounded ArrayBlockingQueue backpressure with DISTINCT event_ids (capacity = 1)
            String goodSig1 = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, validBytes1, FIXED_EPOCH);
            assertEquals(200, postWebhook(endpoint, goodSig1, validBytes1).statusCode());

            byte[] validBytes2 = "{\"event_id\":\"evt_bp_2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000001,\"data\":{\"invoice_id\":\"inv_2\",\"status\":\"paid\"}}"
                    .getBytes(StandardCharsets.UTF_8);
            String goodSig2 = PaymosWebhookVerifier.generateHeader(PRIMARY_SECRET, validBytes2, FIXED_EPOCH + 1);
            HttpResponse<String> backpressure = postWebhook(endpoint, goodSig2, validBytes2);
            assertProblemResponse(backpressure, 503, "unavailable");
            assertEquals("5", backpressure.headers().firstValue("Retry-After").orElse(""));
            assertEquals("close", backpressure.headers().firstValue("Connection").orElse("").toLowerCase());

            // Drain queue via poll() and retry evt_bp_2 -> must succeed (503 must NOT poison dedup cache!)
            assertEquals(1, task.poll().size());
            HttpResponse<String> retrySuccess = postWebhook(endpoint, goodSig2, validBytes2);
            assertEquals(200, retrySuccess.statusCode());
            assertFalse(retrySuccess.body().contains("\"duplicate\":true"));
            assertEquals(1, task.poll().size());
        } finally {
            task.stop();
        }
    }

    private static HttpResponse<String> postWebhook(URI endpoint, String signatureHeader, byte[] body) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(endpoint)
                .timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json")
                .header(PaymosCanon.WEBHOOK_SIGNATURE_HEADER, signatureHeader)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
        return HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static void assertProblemResponse(HttpResponse<String> response, int expectedStatus, String expectedCode) {
        assertEquals(expectedStatus, response.statusCode());
        assertEquals(
                PaymosProblemDetails.PROBLEM_JSON_MEDIA_TYPE,
                response.headers().firstValue("Content-Type").orElse("")
        );
        assertEquals("nosniff", response.headers().firstValue("X-Content-Type-Options").orElse(""));
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(""));
        assertFalse(response.body().contains(PRIMARY_SECRET));
        assertFalse(response.body().contains(PREVIOUS_SECRET));

        PaymosProblemDetails pd = PaymosProblemDetails.parseStrict(response.body(), expectedStatus)
                .orElseThrow(() -> new AssertionError("Expected valid RFC 9457 ProblemDetails: " + response.body()));
        assertEquals(expectedStatus, pd.status());
        assertEquals(expectedCode, pd.code());
        assertTrue(pd.type().startsWith("https://paymos.io/docs/errors/codes#"));
    }

    private static Map<String, String> baseProps(int queueCapacity, int maxBodyBytes) {
        Map<String, String> props = new HashMap<>();
        props.put(PaymosWebhookSourceConfig.TOPIC_CONFIG, "paymos.webhooks");
        props.put(PaymosWebhookSourceConfig.BIND_HOST_CONFIG, "127.0.0.1");
        props.put(PaymosWebhookSourceConfig.BIND_PORT_CONFIG, "0");
        props.put(PaymosWebhookSourceConfig.PATH_CONFIG, "/webhooks/paymos");
        props.put(PaymosWebhookSourceConfig.WEBHOOK_SECRET_CONFIG, PRIMARY_SECRET);
        props.put(PaymosWebhookSourceConfig.WEBHOOK_PREVIOUS_SECRET_CONFIG, PREVIOUS_SECRET);
        props.put(PaymosWebhookSourceConfig.TOLERANCE_SECONDS_CONFIG, "300");
        props.put(PaymosWebhookSourceConfig.MAX_BODY_BYTES_CONFIG, Integer.toString(maxBodyBytes));
        props.put(PaymosWebhookSourceConfig.QUEUE_CAPACITY_CONFIG, Integer.toString(queueCapacity));
        props.put(PaymosWebhookSourceConfig.POLL_BATCH_SIZE_CONFIG, "10");
        props.put(PaymosWebhookSourceConfig.POLL_TIMEOUT_MS_CONFIG, "100");
        props.put(PaymosWebhookSourceConfig.READ_TIMEOUT_MS_CONFIG, "5000");
        return props;
    }
}
