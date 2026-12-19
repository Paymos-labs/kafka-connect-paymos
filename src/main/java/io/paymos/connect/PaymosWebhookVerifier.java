package io.paymos.connect;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-closed offline constant-time verifier and test-header generator for Paymos
 * {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook verification contract:
 * <ul>
 *   <li>Header: strictly {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})
 *       with strict header-map alias rejection</li>
 *   <li>Signing secret: strict lowercase {@code whsec_*} prefix, supporting primary + optional
 *       rotated previous secret</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Constant-time {@link MessageDigest#isEqual(byte[], byte[])} evaluated across ALL
 *       {@code (secret, v1)} pairs without early exit</li>
 *   <li>Replay protection tolerance strictly bounded to {@code 0..86400} seconds ({@code t > 0})</li>
 *   <li>Bounded raw payload cap (configurable up to {@value #MAX_PAYLOAD_BYTES} bytes) and header
 *       cap ({@value #MAX_HEADER_BYTES} bytes)</li>
 * </ul>
 */
public final class PaymosWebhookVerifier {

    /** Strict lowercase prefix required for Paymos webhook signing secrets. */
    public static final String WEBHOOK_SECRET_PREFIX = "whsec_";

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification call. */
    public static final int MAX_SECRETS = 16;

    /** Maximum accepted signing secret length in characters. */
    public static final int MAX_SECRET_LENGTH = 512;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_HEADER_BYTES = PaymosCanon.MAX_WEBHOOK_HEADER_BYTES;

    /** Hard ceiling for raw webhook body verification in bytes (1 MiB). */
    public static final int MAX_PAYLOAD_BYTES = PaymosCanon.MAX_WEBHOOK_PAYLOAD_BYTES;

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private PaymosWebhookVerifier() {
    }

    /** Specific fail-closed reason a webhook verification failed. */
    public enum FailureReason {
        INVALID_SECRET,
        TOO_MANY_SECRETS,
        INVALID_CLOCK,
        INVALID_TOLERANCE,
        INVALID_PAYLOAD,
        PAYLOAD_TOO_LARGE,
        FORBIDDEN_HEADER_ALIAS,
        MALFORMED_HEADER,
        TIMESTAMP_SKEW,
        SIGNATURE_MISMATCH,
        INVALID_ENVELOPE
    }

    /** Parsed canonical Paymos webhook event envelope. */
    public record ParsedEvent(
            String eventId,
            String eventType,
            int version,
            long occurredAt,
            Map<String, Object> data
    ) {
    }

    /** Structured outcome of verifying a Paymos {@code X-Webhook-Signature} header and raw body. */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            ParsedEvent event
    ) {
        public static VerificationResult ok(
                long timestamp,
                int secretIndex,
                int signatureIndex,
                ParsedEvent event,
                String message
        ) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex, event);
        }

        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null, null);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    private record HeaderExtraction(String signatureHeader, FailureReason failureReason, String failureMessage) {
    }

    /** Verifies a webhook using one {@code whsec_*} secret, current UTC clock, and 300s tolerance. */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret,
                null,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCanon.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /** Verifies a webhook using primary and optional rotated previous {@code whsec_*} secrets. */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody
    ) {
        return verify(
                primarySecret,
                previousSecret,
                signatureHeader,
                rawBody,
                Long.valueOf(Instant.now().getEpochSecond()),
                Long.valueOf(PaymosCanon.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /** Verifies a webhook from a UTF-8 string body. */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            String rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not be null.",
                    null
            );
        }
        if (rawBody.length() > MAX_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + MAX_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }
        if (PaymosRedactor.containsUnpairedSurrogate(rawBody)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not contain unpaired UTF-16 surrogates.",
                    null
            );
        }
        byte[] payloadBytes = rawBody.getBytes(StandardCharsets.UTF_8);
        return verify(primarySecret, previousSecret, signatureHeader, payloadBytes, nowSeconds, toleranceSeconds);
    }

    /** Verifies a webhook using primary and optional previous {@code whsec_*} secrets. */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        return verify(primarySecret, previousSecret, signatureHeader, rawBody, nowSeconds, toleranceSeconds, MAX_PAYLOAD_BYTES);
    }

    /** Verifies a webhook using primary and optional previous secrets with an explicit max payload byte cap. */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        if (!isValidSecret(primarySecret)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "A valid whsec_* webhook signing secret without whitespace or control characters is required.",
                    null
            );
        }
        List<String> candidateSecrets = new ArrayList<>(2);
        candidateSecrets.add(primarySecret);
        if (previousSecret != null && !previousSecret.isEmpty()) {
            if (!isValidSecret(previousSecret)) {
                return VerificationResult.fail(
                        FailureReason.INVALID_SECRET,
                        "previousSecret must be null or a valid whsec_* secret without whitespace or control characters.",
                        null
                );
            }
            candidateSecrets.add(previousSecret);
        }
        return verify(candidateSecrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxPayloadBytes);
    }

    /** Verifies a webhook from an HTTP single-value header map with strict alias rejection. */
    public static VerificationResult verifyHeaders(
            String primarySecret,
            String previousSecret,
            Map<String, String> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        HeaderExtraction extracted = extractFromSingleValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(primarySecret, previousSecret, extracted.signatureHeader(), rawBody, nowSeconds, toleranceSeconds);
    }

    /** Verifies a webhook from a multi-value HTTP header map with strict alias rejection and byte cap. */
    public static VerificationResult verifyMultiHeaders(
            String primarySecret,
            String previousSecret,
            Map<String, List<String>> headers,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        HeaderExtraction extracted = extractFromMultiValueHeaders(headers);
        if (extracted.failureReason() != null) {
            return VerificationResult.fail(extracted.failureReason(), extracted.failureMessage(), null);
        }
        return verify(
                primarySecret,
                previousSecret,
                extracted.signatureHeader(),
                rawBody,
                nowSeconds,
                toleranceSeconds,
                maxPayloadBytes
        );
    }

    /** Verifies a webhook against candidate {@code whsec_*} secrets in constant time across ALL pairs. */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        return verify(secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, MAX_PAYLOAD_BYTES);
    }

    /** Verifies a webhook against candidate {@code whsec_*} secrets with an explicit max payload byte cap. */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            Long nowSeconds,
            Long toleranceSeconds,
            int maxPayloadBytes
    ) {
        if (secrets == null || secrets.isEmpty()) {
            return VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "At least one valid whsec_* webhook signing secret is required.",
                    null
            );
        }
        if (secrets.size() > MAX_SECRETS) {
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    null
            );
        }
        List<byte[]> secretBytesList = new ArrayList<>(secrets.size());
        for (String s : secrets) {
            if (!isValidSecret(s)) {
                return VerificationResult.fail(
                        FailureReason.INVALID_SECRET,
                        "Every configured webhook signing secret must start with whsec_ without whitespace or control characters.",
                        null
                );
            }
            secretBytesList.add(s.getBytes(StandardCharsets.UTF_8));
        }

        if (nowSeconds == null || nowSeconds <= 0L || nowSeconds > PaymosCanon.MAX_UNIX_TIMESTAMP) {
            return VerificationResult.fail(
                    FailureReason.INVALID_CLOCK,
                    "Current epoch timestamp must be a positive 1..12-digit Unix timestamp.",
                    null
            );
        }
        if (toleranceSeconds == null
                || toleranceSeconds < PaymosCanon.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCanon.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            return VerificationResult.fail(
                    FailureReason.INVALID_TOLERANCE,
                    "Webhook tolerance must be between "
                            + PaymosCanon.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCanon.MAX_WEBHOOK_TOLERANCE_SECONDS + " seconds.",
                    null
            );
        }
        if (rawBody == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload bytes must not be null.",
                    null
            );
        }
        if (maxPayloadBytes <= 0) {
            throw new IllegalArgumentException("maxPayloadBytes must be positive.");
        }
        int effectiveLimit = Math.min(maxPayloadBytes, MAX_PAYLOAD_BYTES);
        if (rawBody.length > effectiveLimit) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + effectiveLimit + " bytes).",
                    null
            );
        }

        ParsedHeader parsed = parseHeader(signatureHeader);
        if (parsed == null) {
            return VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER
                            + " must contain one positive t=<unix> timestamp and 1..16 v1=<64-lower-hex> signatures.",
                    null
            );
        }

        if (isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        // Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual and no short-circuiting.
        boolean anyMatched = false;
        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        List<byte[]> digests = parsed.validDigests();
        for (int sIdx = 0; sIdx < secretBytesList.size(); sIdx++) {
            byte[] expected = computeHmac(secretBytesList.get(sIdx), parsed.timestamp(), rawBody);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                boolean firstMatch = equal & (matchedSecretIndex < 0);
                anyMatched |= equal;
                if (firstMatch) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (!anyMatched) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER
                            + " matched the exact raw payload.",
                    parsed.timestamp()
            );
        }

        ParsedEvent event = tryParseEnvelope(rawBody);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, event, msg);
    }

    /** Verifies the signature AND requires a valid canonical Paymos webhook event JSON envelope. */
    public static VerificationResult verifyAndParseEnvelope(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            String rawBody,
            Long nowSeconds,
            Long toleranceSeconds
    ) {
        VerificationResult result = verify(
                primarySecret, previousSecret, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
        if (!result.valid()) {
            return result;
        }
        if (result.event() == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_ENVELOPE,
                    "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
                    result.timestamp()
            );
        }
        return result;
    }

    /** Generates a valid {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}}) for tests. */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        if (!isValidSecret(secret)) {
            throw new IllegalArgumentException(
                    "Webhook signing secret must start with whsec_ without whitespace, control characters, or unpaired surrogates.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody);
        return "t=" + timestampSeconds + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /** Generates a dual-{@code v1=} rotation header signed with both primary and previous {@code whsec_*} secrets. */
    public static String generateRotatedHeader(
            String primarySecret,
            String previousSecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (!isValidSecret(primarySecret) || !isValidSecret(previousSecret)) {
            throw new IllegalArgumentException(
                    "Both primary and previous webhook secrets must start with whsec_ without whitespace or control characters.");
        }
        PaymosSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(
                computeHmac(primarySecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        String second = LOWER_HEX.formatHex(
                computeHmac(previousSecret.getBytes(StandardCharsets.UTF_8), timestampSeconds, rawBody));
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    /** Returns {@code true} if {@code secret} is a valid lowercase {@code whsec_*} secret. */
    public static boolean isValidSecret(String secret) {
        return secret != null
                && secret.startsWith(WEBHOOK_SECRET_PREFIX)
                && secret.length() > WEBHOOK_SECRET_PREFIX.length()
                && secret.length() <= MAX_SECRET_LENGTH
                && !PaymosRedactor.containsWhitespaceOrControl(secret)
                && !PaymosRedactor.containsUnpairedSurrogate(secret)
                && PaymosCheckoutUrl.isPrintableAsciiOnly(secret);
    }

    private static HeaderExtraction extractFromSingleValueHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int matchCount = 0;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidRfc9110HeaderName(rawName)) {
                return new HeaderExtraction(null, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                matchCount++;
                foundValue = entry.getValue();
            }
        }
        if (matchCount == 0) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (matchCount > 1) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Duplicate " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " headers are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, null, null);
    }

    private static HeaderExtraction extractFromMultiValueHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        String foundValue = null;
        int totalValues = 0;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String rawName = entry.getKey();
            if (!isValidRfc9110HeaderName(rawName)) {
                return new HeaderExtraction(null, FailureReason.MALFORMED_HEADER, "Header map contains an invalid header name.");
            }
            String lower = rawName.toLowerCase(Locale.ROOT);
            if (isForbiddenSignatureAlias(lower)) {
                return new HeaderExtraction(
                        null,
                        FailureReason.FORBIDDEN_HEADER_ALIAS,
                        "Non-canonical webhook signature header alias rejected; only "
                                + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is permitted."
                );
            }
            if ("x-webhook-signature".equals(lower)) {
                List<String> values = entry.getValue();
                if (values == null || values.isEmpty()) {
                    return new HeaderExtraction(
                            null,
                            FailureReason.MALFORMED_HEADER,
                            "Header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " must contain exactly one value."
                    );
                }
                totalValues += values.size();
                if (values.size() == 1) {
                    foundValue = values.get(0);
                }
            }
        }
        if (totalValues == 0) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Required header " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " is missing."
            );
        }
        if (totalValues > 1) {
            return new HeaderExtraction(
                    null,
                    FailureReason.MALFORMED_HEADER,
                    "Multiple " + PaymosCanon.WEBHOOK_SIGNATURE_HEADER + " values are not permitted."
            );
        }
        return new HeaderExtraction(foundValue, null, null);
    }

    private static boolean isValidRfc9110HeaderName(String name) {
        if (name == null || name.isEmpty() || name.length() > 256) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean validTchar = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '!' || c == '#' || c == '$' || c == '%' || c == '&'
                    || c == '\'' || c == '*' || c == '+' || c == '-' || c == '.'
                    || c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
            if (!validTchar) {
                return false;
            }
        }
        return true;
    }

    private static boolean isForbiddenSignatureAlias(String lowerHeaderName) {
        if ("x-webhook-signature".equals(lowerHeaderName)) {
            return false;
        }
        if (lowerHeaderName.contains("webhook-signature")
                || lowerHeaderName.equals("x-signature")
                || lowerHeaderName.equals("webhook-sig")) {
            return true;
        }
        return lowerHeaderName.contains("paymos")
                && (lowerHeaderName.contains("signature") || lowerHeaderName.contains("webhook"));
    }

    private static ParsedEvent tryParseEnvelope(byte[] rawBody) {
        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBody))
                    .toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
        String jsonText = text.startsWith("\uFEFF") ? text.substring(1) : text;
        try {
            Map<String, Object> root = PaymosJson.parseObject(jsonText);
            String eventId = PaymosJson.getString(root, "event_id");
            String eventType = PaymosJson.getString(root, "event_type");
            Long version = PaymosJson.getLong(root, "version");
            Long occurredAt = PaymosJson.getLong(root, "occurred_at");
            Map<String, Object> data = PaymosJson.getObject(root, "data");
            if (eventId == null
                    || PaymosRedactor.containsWhitespaceOrControl(eventId)
                    || eventType == null || eventType.isBlank() || PaymosRedactor.containsControlChar(eventType)
                    || version == null || version < 1L || version > Integer.MAX_VALUE
                    || occurredAt == null || occurredAt <= 0L || occurredAt > PaymosCanon.MAX_UNIX_TIMESTAMP
                    || data == null) {
                return null;
            }
            String safeEventId;
            try {
                safeEventId = PaymosCheckoutUrl.validateSafeIdentifier(eventId, "event_id");
            } catch (IllegalArgumentException ex) {
                return null;
            }
            if (!safeEventId.equals(eventId)) {
                return null;
            }
            return new ParsedEvent(safeEventId, eventType, version.intValue(), occurredAt, data);
        } catch (PaymosJson.JsonException ex) {
            return null;
        }
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(byte[] secretBytes, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty()) {
            return null;
        }
        if (header.length() > MAX_HEADER_BYTES
                || header.getBytes(StandardCharsets.UTF_8).length > MAX_HEADER_BYTES) {
            return null;
        }
        if (PaymosRedactor.containsControlChar(header) || !PaymosCheckoutUrl.isPrintableAsciiOnly(header)) {
            return null;
        }

        String[] parts = header.split(",", -1);
        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String part : parts) {
            if (part.isEmpty()) {
                return null;
            }
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                return null;
            }
            String key = part.substring(0, eq);
            String value = part.substring(eq + 1);

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !PaymosSigner.isCanonicalPositiveTimestamp(value)) {
                    return null;
                }
                timestamp = Long.parseLong(value);
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else {
                return null;
            }
        }

        if (timestamp == null || timestamp <= 0L || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
}
