package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifies constant-time {@code X-Webhook-Signature} verification, secret rotation, replay window
 * bounds, forbidden header alias rejection, and payload size limits.
 */
final class PaymosWebhookVerifierTest {

    private static final String PRIMARY = "whsec_primary_fixture_key";
    private static final String PREVIOUS = "whsec_previous_fixture_key";
    private static final byte[] BODY =
            "{\"event_id\":\"evt_rot_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\"}}"
                    .getBytes(StandardCharsets.UTF_8);

    @Test
    void primaryAndRotatedPreviousSecretVerifyAndMultiV1Matches() {
        long ts = 1700000000L;
        String primaryHeader = PaymosWebhookVerifier.generateHeader(PRIMARY, BODY, ts);
        String previousHeader = PaymosWebhookVerifier.generateHeader(PREVIOUS, BODY, ts);
        String rotatedHeader = PaymosWebhookVerifier.generateRotatedHeader(PRIMARY, PREVIOUS, BODY, ts);

        PaymosWebhookVerifier.VerificationResult r1 =
                PaymosWebhookVerifier.verify(PRIMARY, PREVIOUS, primaryHeader, BODY, ts, 300L);
        assertTrue(r1.valid());
        assertEquals(0, r1.matchedSecretIndex());

        PaymosWebhookVerifier.VerificationResult r2 =
                PaymosWebhookVerifier.verify(PRIMARY, PREVIOUS, previousHeader, BODY, ts, 300L);
        assertTrue(r2.valid());
        assertEquals(1, r2.matchedSecretIndex());

        PaymosWebhookVerifier.VerificationResult r3 =
                PaymosWebhookVerifier.verify(PREVIOUS, null, rotatedHeader, BODY, ts, 300L);
        assertTrue(r3.valid());
        assertEquals(1, r3.matchedSignatureIndex());
    }

    @Test
    void replayWindowAndTimestampBoundsEnforced() {
        long ts = 1700000000L;
        String header = PaymosWebhookVerifier.generateHeader(PRIMARY, BODY, ts);

        assertTrue(PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts + 300L, 300L).valid());
        assertTrue(PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts - 300L, 300L).valid());
        assertTrue(PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts, 0L).valid());
        assertTrue(PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts + 86400L, 86400L).valid());

        PaymosWebhookVerifier.VerificationResult stale =
                PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts + 301L, 300L);
        assertFalse(stale.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, stale.reason());

        PaymosWebhookVerifier.VerificationResult invalidTolerance =
                PaymosWebhookVerifier.verify(PRIMARY, null, header, BODY, ts, 86401L);
        assertFalse(invalidTolerance.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_TOLERANCE, invalidTolerance.reason());

        PaymosWebhookVerifier.VerificationResult zeroTs = PaymosWebhookVerifier.verify(
                PRIMARY,
                null,
                "t=0,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
                BODY,
                ts,
                300L
        );
        assertFalse(zeroTs.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, zeroTs.reason());
    }

    @Test
    void forbiddenHeaderAliasesAndDuplicateSignatureHeadersRejected() {
        long ts = 1700000000L;
        String validHeader = PaymosWebhookVerifier.generateHeader(PRIMARY, BODY, ts);

        PaymosWebhookVerifier.VerificationResult alias = PaymosWebhookVerifier.verifyHeaders(
                PRIMARY, null, Map.of("X-Signature", validHeader), BODY, ts, 300L);
        assertFalse(alias.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS, alias.reason());

        PaymosWebhookVerifier.VerificationResult duplicate = PaymosWebhookVerifier.verifyMultiHeaders(
                PRIMARY,
                null,
                Map.of("X-Webhook-Signature", List.of(validHeader, validHeader)),
                BODY,
                ts,
                300L,
                PaymosCanon.DEFAULT_WEBHOOK_MAX_BODY_BYTES
        );
        assertFalse(duplicate.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, duplicate.reason());

        byte[] oversized = new byte[2049];
        PaymosWebhookVerifier.VerificationResult tooLarge = PaymosWebhookVerifier.verify(
                PRIMARY, null, validHeader, oversized, ts, 300L, 2048);
        assertFalse(tooLarge.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE, tooLarge.reason());

        // RFC 9110 invalid header name with whitespace must be rejected (never trimmed)
        PaymosWebhookVerifier.VerificationResult paddedName = PaymosWebhookVerifier.verifyHeaders(
                PRIMARY, null, Map.of(" X-Webhook-Signature", validHeader), BODY, ts, 300L);
        assertFalse(paddedName.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, paddedName.reason());

        // Non-positive maxPayloadBytes must throw instead of silently clamping
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> PaymosWebhookVerifier.verify(PRIMARY, null, validHeader, BODY, ts, 300L, 0)
        );
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> PaymosWebhookVerifier.verify(PRIMARY, null, validHeader, BODY, ts, 300L, -10)
        );
    }
}
