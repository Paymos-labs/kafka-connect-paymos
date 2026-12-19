package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Self-contained conformance test suite pinning and executing ALL 20/20 signing and webhook
 * vectors plus RFC 9457 Problem Details vectors from {@code contract.json}.
 */
final class ConformanceVectorsTest {

    private static Map<String, Object> contract;
    private static Map<String, Object> vectors;

    @BeforeAll
    static void loadContract() throws IOException {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "Self-contained /contract.json test resource is required");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            contract = PaymosJson.parseObject(json);
            vectors = PaymosJson.getObject(contract, "vectors");
            assertNotNull(vectors, "contract.json must contain vectors");
        }
    }

    @Test
    void contractBaseUrlAndUserAgentPrefixMatchCanon() {
        assertEquals("https://api.paymos.io", PaymosJson.getString(contract, "base_url"));
        assertEquals(PaymosCanon.API_BASE_URL, PaymosJson.getString(contract, "base_url"));
        String uaPrefix = PaymosJson.getString(contract, "user_agent_prefix");
        assertEquals("paymos-", uaPrefix);
        assertTrue(PaymosCanon.USER_AGENT.startsWith(uaPrefix));
    }

    @Test
    void vector01PostSigningMatchesPinnedContract() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "post_signing");
        assertNotNull(v);

        String apiKey = PaymosJson.getString(v, "api_key");
        String apiSecret = PaymosJson.getString(v, "api_secret");
        String timestamp = PaymosJson.getString(v, "timestamp");
        String method = PaymosJson.getString(v, "method");
        String path = PaymosJson.getString(v, "path");
        String query = PaymosJson.getString(v, "query");
        String body = PaymosJson.getString(v, "body");

        String expectedBodyHash = "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53";
        String expectedSignature = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
        String expectedAuth = "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";

        assertEquals(expectedBodyHash, PaymosJson.getString(v, "body_sha256"));
        assertEquals(expectedSignature, PaymosJson.getString(v, "signature"));
        assertEquals(expectedAuth, PaymosJson.getString(v, "authorization"));

        assertEquals(expectedBodyHash, PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8)));
        String canonical = PaymosSigner.stringToSign(timestamp, method, path, query, body);
        assertEquals(expectedSignature, PaymosSigner.sign(apiSecret, canonical));
        assertEquals(expectedAuth, PaymosSigner.authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, body));

        PaymosSigner.SignedRequest signed = PaymosSigner.signRequest(
                apiKey, apiSecret, method, path, Map.of(), body, Long.parseLong(timestamp));
        assertEquals(expectedBodyHash, signed.bodyHash());
        assertEquals(expectedSignature, signed.signature());
        assertEquals(expectedAuth, signed.authorization());
        assertEquals(expectedAuth, signed.headers().get("Authorization"));
        assertEquals(timestamp, signed.headers().get("X-Request-Timestamp"));
    }

    @Test
    void vector02PostEmptyBodySigningUsesEmptyBodyHash() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "post_empty_body_signing");
        assertNotNull(v);

        String apiKey = PaymosJson.getString(v, "api_key");
        String apiSecret = PaymosJson.getString(v, "api_secret");
        String timestamp = PaymosJson.getString(v, "timestamp");
        String method = PaymosJson.getString(v, "method");
        String path = PaymosJson.getString(v, "path");
        String query = PaymosJson.getString(v, "query");
        String body = PaymosJson.getString(v, "body");

        String expectedSignature = "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=";
        String expectedAuth = "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=";

        assertEquals("", PaymosJson.getString(v, "body_sha256"));
        assertEquals(expectedSignature, PaymosJson.getString(v, "signature"));
        assertEquals(expectedAuth, PaymosJson.getString(v, "authorization"));

        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosSigner.bodyHash(null));
        String canonical = PaymosSigner.stringToSign(timestamp, method, path, query, body);
        assertTrue(canonical.endsWith("\n"), "Empty-body canonical string must end with trailing newline");
        assertEquals(expectedSignature, PaymosSigner.sign(apiSecret, canonical));
        assertEquals(expectedAuth, PaymosSigner.authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, body));

        PaymosSigner.SignedRequest signed = PaymosSigner.signRequest(
                apiKey, apiSecret, method, path, Map.of(), (byte[]) null, Long.parseLong(timestamp));
        assertEquals("", signed.bodyHash());
        assertEquals(expectedSignature, signed.signature());
        assertEquals(expectedAuth, signed.authorization());
    }

    @Test
    void vector03GetQuerySigningCanonicalizesRfc3986AndSorts() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "get_query_signing");
        assertNotNull(v);

        String apiKey = PaymosJson.getString(v, "api_key");
        String apiSecret = PaymosJson.getString(v, "api_secret");
        String timestamp = PaymosJson.getString(v, "timestamp");
        String method = PaymosJson.getString(v, "method");
        String path = PaymosJson.getString(v, "path");
        String expectedQuery = PaymosJson.getString(v, "query");
        String expectedSignature = "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=";

        assertEquals(expectedSignature, PaymosJson.getString(v, "signature"));

        Map<String, Object> unsortedParams = Map.of(
                "status", List.of("paid_over", "paid"),
                "project_id", "prj/a",
                "limit", 50
        );
        String builtQuery = PaymosSigner.buildQuery(unsortedParams);
        assertEquals(expectedQuery, builtQuery);

        PaymosSigner.SignedRequest signed = PaymosSigner.signRequest(
                apiKey, apiSecret, method, path, unsortedParams, "", Long.parseLong(timestamp));
        assertEquals(expectedSignature, signed.signature());
        assertEquals("HMAC-SHA256 " + apiKey + ":" + expectedSignature, signed.authorization());
    }

    @Test
    void vector04WebhookPrimaryVectorMatchesPinnedHex() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "webhook");
        assertNotNull(v);

        String secret = PaymosJson.getString(v, "secret");
        long now = PaymosJson.getLong(v, "now");
        long tolerance = PaymosJson.getLong(v, "tolerance_seconds");
        String rawBody = PaymosJson.getString(v, "raw_body");
        String header = PaymosJson.getString(v, "header");
        String expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

        assertEquals(expectedSig, PaymosJson.getString(v, "signature"));
        assertTrue(header.contains("v1=" + expectedSig));

        PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verifyAndParseEnvelope(
                secret, null, header, rawBody, now, tolerance);
        assertTrue(res.valid(), "Primary webhook vector must verify: " + res.message());
        assertEquals(1700000000L, res.timestamp());
        assertEquals(0, res.matchedSecretIndex());
        assertEquals(1, res.matchedSignatureIndex(), "Second v1 entry must match after dummy first v1");
        assertNotNull(res.event());
        assertEquals("evt_123", res.event().eventId());
        assertEquals("invoice.paid", res.event().eventType());
        assertTrue(PaymosCanon.isWebhookEventType(res.event().eventType()));
        assertEquals(1, res.event().version());
        assertEquals("inv_123", res.event().data().get("invoice_id"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void vectors05Through20AllSixteenTonWebhooksVerifyAndMatchExpectations() {
        Map<String, Object> ton = PaymosJson.getObject(vectors, "ton_webhooks");
        assertNotNull(ton);
        String secret = PaymosJson.getString(ton, "secret");
        long now = PaymosJson.getLong(ton, "now");
        List<Object> tonVectors = PaymosJson.getArray(ton, "vectors");
        assertNotNull(tonVectors);
        assertEquals(16, tonVectors.size(), "Expected exactly 16 TON webhook conformance vectors");

        int verifiedCount = 0;
        for (Object item : tonVectors) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String name = PaymosJson.getString(vec, "name");
            String expectedEventId = PaymosJson.getString(vec, "event_id");
            String expectedEventType = PaymosJson.getString(vec, "event_type");
            long expectedVersion = PaymosJson.getLong(vec, "version");
            String header = PaymosJson.getString(vec, "header");
            String rawBody = PaymosJson.getString(vec, "raw_body");

            PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verifyAndParseEnvelope(
                    secret, null, header, rawBody, now, PaymosCanon.DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
            assertTrue(res.valid(), "TON vector " + name + " failed: " + res.message());
            assertNotNull(res.event(), "TON vector " + name + " missing parsed envelope");
            assertEquals(expectedEventId, res.event().eventId(), name);
            assertEquals(expectedEventType, res.event().eventType(), name);
            assertTrue(PaymosCanon.isWebhookEventType(res.event().eventType()), name);
            assertEquals((int) expectedVersion, res.event().version(), name);

            List<Object> expectations = PaymosJson.getArray(vec, "expect");
            assertNotNull(expectations, name);
            for (Object expObj : expectations) {
                Map<String, Object> exp = (Map<String, Object>) expObj;
                List<Object> pathList = PaymosJson.getArray(exp, "path");
                String[] segments = pathList.stream().map(String::valueOf).toArray(String[]::new);
                Object expectedVal = exp.get("value");
                Object actualVal = PaymosJson.getPath(res.event().data(), segments);
                assertEquals(expectedVal, actualVal, "Mismatch in " + name + " at " + pathList);
            }
            verifiedCount++;
        }
        assertEquals(16, verifiedCount);
    }

    @Test
    void contractProblemDetailsFlatAndMultiPreserveTopLevelFields() {
        Map<String, Object> pd = PaymosJson.getObject(vectors, "problem_details");
        assertNotNull(pd);

        String flatJson = PaymosJson.stringify(PaymosJson.getObject(pd, "flat"));
        Optional<PaymosProblemDetails> flatOpt = PaymosProblemDetails.parseStrict(flatJson, 409);
        assertTrue(flatOpt.isPresent());
        PaymosProblemDetails flat = flatOpt.get();
        assertEquals("about:blank", flat.type());
        assertEquals("Conflict", flat.title());
        assertEquals(409, flat.status());
        assertEquals("Conflict.", flat.detail());
        assertEquals("conflict", flat.code());
        assertEquals("client_request_id", flat.field());
        assertTrue(flat.errors().isEmpty());

        String multiJson = PaymosJson.stringify(PaymosJson.getObject(pd, "multi"));
        Optional<PaymosProblemDetails> multiOpt = PaymosProblemDetails.parseStrict(multiJson, 400);
        assertTrue(multiOpt.isPresent());
        PaymosProblemDetails multi = multiOpt.get();
        assertEquals("about:blank", multi.type());
        assertEquals("Bad Request", multi.title());
        assertEquals(400, multi.status());
        assertEquals("Validation failed.", multi.detail());
        assertEquals("validation_failed", multi.code());
        assertNull(multi.field());
        assertEquals(1, multi.errors().size());

        Iterator<PaymosProblemDetails.FieldError> it = multi.errors().iterator();
        assertTrue(it.hasNext());
        PaymosProblemDetails.FieldError fieldError = it.next();
        assertEquals("field_required", fieldError.code());
        assertEquals("address", fieldError.field());
        assertEquals("Required.", fieldError.message());
    }
}
