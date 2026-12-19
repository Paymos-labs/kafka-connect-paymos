package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Security tests for credential pairing, centralized route-vs-role/environment signing guards,
 * O(N) fail-closed redaction (including Pass-0 partial-prefix blinding, symbol secrets, braced
 * Unicode escapes, control whitespace after auth schemes, long v1 hex, and multiline headers),
 * safe truncation, and RFC 9457 Problem Details guarantees.
 */
final class PaymosRedactorAndProblemDetailsTest {

    @Test
    void credentialPairingSupportsPaymentAndPayoutKeysWithMatchingEnvironments() {
        PaymosRedactor.KeyMetadata pkLive = PaymosRedactor.validateCredentialPair("pk_live_demo1", "sk_live_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYMENT, pkLive.role());
        assertEquals(PaymosRedactor.KeyEnvironment.LIVE, pkLive.environment());
        assertEquals("pk_live_****", pkLive.maskedKey());

        PaymosRedactor.KeyMetadata rkLive = PaymosRedactor.validateCredentialPair("rk_live_demo1", "sk_live_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYOUT, rkLive.role());
        assertEquals(PaymosRedactor.KeyEnvironment.LIVE, rkLive.environment());
        assertEquals("rk_live_****", rkLive.maskedKey());

        PaymosRedactor.KeyMetadata pkTest = PaymosRedactor.validateCredentialPair("pk_test_demo1", "sk_test_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYMENT, pkTest.role());
        assertEquals(PaymosRedactor.KeyEnvironment.SANDBOX, pkTest.environment());

        PaymosRedactor.KeyMetadata rkTest = PaymosRedactor.validateCredentialPair("rk_test_demo1", "sk_test_demo1");
        assertEquals(PaymosRedactor.KeyRole.PAYOUT, rkTest.role());
        assertEquals(PaymosRedactor.KeyEnvironment.SANDBOX, rkTest.environment());

        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "rk_live_demo1", "sk_live_demo1", "GET", "/v1/balances", Map.of(), "", 1700000000L));
    }

    @Test
    void mismatchedEnvironmentsUppercaseAndWidgetKeysAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_live_demo1", "sk_test_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("rk_test_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("PK_LIVE_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_live_demo1", "SK_LIVE_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("wgt_demo1", "sk_live_demo1"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateCredentialPair("pk_test_demo1", "plain_secret"));
    }

    @Test
    void signerCentralizedRouteGuardsEnforceRoleEnvironmentAndUnsignedTime() {
        // /v1/time must never be signed (raw or percent-encoded or uppercase)
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "GET", "/v1/time", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "GET", "/v1/%74ime", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_live_key", "sk_live_secret", "GET", "/V1/TIME", Map.of(), "", 1700000000L));

        // Live credentials forbidden on /v1/sandbox/* (raw or percent-encoded)
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_live_key", "sk_live_secret", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "{}", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_live_key", "sk_live_secret", "POST", "/v1/%73andbox/invoices/inv_1/simulate-payment", Map.of(), "{}", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_live_key", "sk_live_secret", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "{}", 1700000000L));

        // Payment keys (pk_*) refused on /v1/balances and /v1/withdrawals/*
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "GET", "/v1/balances", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "GET", "/v1/%62alances", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "GET", "/v1/withdrawals", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "{}", 1700000000L));

        // Payout keys (rk_*) refused on invoices, refunds, payment-channels, and payment-channel-deposits
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "POST", "/v1/invoices", Map.of(), "{}", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "GET", "/v1/refunds", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "GET", "/v1/payment-channels", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "GET", "/v1/payment-channel-deposits", Map.of(), "", 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "{}", 1700000000L));

        // Valid sandbox pairings succeed
        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "pk_test_key", "sk_test_secret", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", Map.of(), "{}", 1700000000L));
        assertDoesNotThrow(() -> PaymosSigner.signRequest(
                "rk_test_key", "sk_test_secret", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", Map.of(), "{}", 1700000000L));
    }

    @Test
    void redactorDefeatsAllBypassVectorsIncludingPartialPrefixBlindingAndSymbolSecrets() {
        // 1. Pass-0 partial-prefix blinding bypasses (percent, 4-hex Unicode, and braced Unicode escapes)
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_ab%63def123456"));
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_ab\\u0063def123456"));
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_ab\\u{63}def123456"));
        assertEquals("before [REDACTED] after", PaymosRedactor.redactSecrets("before sk_live_ab%63def123456 after"));

        // 2. Symbol-containing secrets (!, @, #, $, etc.) redact 100%
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_!@#secret123"));
        assertEquals("[REDACTED]", PaymosRedactor.redactSecrets("sk_live_abc!@#def$999"));
        assertEquals("{\"secret\":\"[REDACTED]\"}", PaymosRedactor.redactSecrets("{\"secret\":\"sk_live_abc!@#def$999\"}"));

        // 3. Control whitespace (\n, \r, \t, \f, \u000B, +) after HMAC-SHA256, Bearer, and Basic
        String hmacNewline = PaymosRedactor.redactSecrets("HMAC-SHA256\npk_test_a:dGVzdHNpZw== ok");
        assertFalse(hmacNewline.contains("pk_test_a"));
        assertFalse(hmacNewline.contains("dGVzdHNpZw=="));
        assertEquals("HMAC-SHA256\n[REDACTED] ok", hmacNewline);

        String hmacCrLf = PaymosRedactor.redactSecrets("HMAC-SHA256\r\npk_test_a:dGVzdHNpZw== ok");
        assertEquals("HMAC-SHA256\r\n[REDACTED] ok", hmacCrLf);

        String bearerTab = PaymosRedactor.redactSecrets("Header Bearer\teyJhbGciOiJIUzI1NiJ9.payload.sig ok");
        assertFalse(bearerTab.contains("eyJhbGci"));
        assertEquals("Header Bearer\t[REDACTED] ok", bearerTab);

        String bearerPlus = PaymosRedactor.redactSecrets("Header Bearer+my_opaque_token_12345 ok");
        assertFalse(bearerPlus.contains("my_opaque_token_12345"));
        assertEquals("Header Bearer+[REDACTED] ok", bearerPlus);

        String basicCred = PaymosRedactor.redactSecrets("Header Basic+dXNlcjpwYXNz ok");
        assertFalse(basicCred.contains("dXNlcjpwYXNz"));
        assertEquals("Header Basic+[REDACTED] ok", basicCred);

        String basicNewline = PaymosRedactor.redactSecrets("Header Basic\ndXNlcjpwYXNz ok");
        assertEquals("Header Basic\n[REDACTED] ok", basicNewline);

        // Preserve WWW-Authenticate Basic realm="..."
        String basicRealm = "WWW-Authenticate: Basic realm=\"Paymos\"";
        assertEquals(basicRealm, PaymosRedactor.redactSecrets(basicRealm));

        // 4. Long hex v1= (> 128 hex chars) redacted without arbitrary upper cap
        String longHex = "ab".repeat(100); // 200 hex chars
        assertEquals("sig v1=[REDACTED] end", PaymosRedactor.redactSecrets("sig v1=" + longHex + " end"));

        // 5. Multiline webhook header t=..., \n v1=...
        String multiLineWh = "t=1700000000,\nv1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        String redMultiLineWh = PaymosRedactor.redactSecrets(multiLineWh);
        assertFalse(redMultiLineWh.contains("8f628229"));
        assertEquals("t=1700000000,\nv1=[REDACTED]", redMultiLineWh);

        // 6. Control-byte prefixes %0A / %09 / \n and deep escape evasion (> 5 passes)
        assertEquals("log%0A[REDACTED] and log%09[REDACTED]",
                PaymosRedactor.redactSecrets("log%0Ask_live_secret999 and log%09whsec_hook888"));
        assertEquals("Leak [REDACTED] end", PaymosRedactor.redactSecrets("Leak %252573k_test_sec999 end"));
        assertEquals(PaymosRedactor.REDACTED,
                PaymosRedactor.redactSecrets("evasion %25252525252573k_test_sec000"));
        assertEquals("Fee 1.0% with key pk_test_****.",
                PaymosRedactor.redactSecrets("Fee 1.0% with key pk_test_****."));
    }

    @Test
    void redactAndTruncateNeverSplitsRedactedMarkerOrSurrogatePairs() {
        String input = "Err sk_test_secret123 tail message";
        for (int max = 1; max <= 35; max++) {
            String out = PaymosRedactor.redactAndTruncate(input, max);
            assertTrue(out.length() <= max);
            assertFalse(PaymosRedactor.containsUnpairedSurrogate(out));
            String stripped = out.replace("[REDACTED]", "");
            assertFalse(stripped.contains("[R"), "Split [REDACTED] at max=" + max + ": " + out);
            assertFalse(stripped.contains("REDACTED"), "Split [REDACTED] at max=" + max + ": " + out);
        }

        String emojiInput = "Hi \uD83D\uDE00\uD83D\uDE00\uD83D\uDE00 world";
        for (int max = 1; max <= emojiInput.length() + 2; max++) {
            String out = PaymosRedactor.redactAndTruncate(emojiInput, max);
            assertTrue(out.length() <= max);
            assertFalse(PaymosRedactor.containsUnpairedSurrogate(out), "Unpaired surrogate at max=" + max);
        }
    }

    @Test
    void redactorRunsInLinearTimeOnLargeAdversarialInput() {
        StringBuilder hostile = new StringBuilder(120_000);
        for (int i = 0; i < 4000; i++) {
            hostile.append("HMAC-SHA256 pk_test_a").append(i).append(":sig").append(i)
                    .append(" t=1700000000,v1=0123456789abcdef0123 ");
        }
        long startNanos = System.nanoTime();
        String result = PaymosRedactor.redactSecrets(hostile.toString());
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        assertFalse(result.contains("pk_test_a"));
        assertTrue(elapsedMs < 2000L, "Expected O(N) redaction, took " + elapsedMs + "ms");
    }

    @Test
    void problemDetailsEnforcesHeadersNeverPromotesFirstFieldErrorAndHandlesLoneSurrogates() {
        Map<String, String> headers = PaymosProblemDetails.responseHeaders();
        assertEquals("application/problem+json; charset=utf-8", headers.get("Content-Type"));
        assertEquals("nosniff", headers.get("X-Content-Type-Options"));
        assertEquals("no-store", headers.get("Cache-Control"));

        String jsonNoDetail = """
                {
                  "type": "about:blank",
                  "title": "Bad Request",
                  "status": 400,
                  "code": "validation_failed",
                  "errors": [
                    {"code": "field_required", "field": "currency", "message": "Currency is required."},
                    {"code": "invalid_amount", "field": "amount", "message": "Amount must be positive."}
                  ]
                }
                """;
        Optional<PaymosProblemDetails> parsedOpt = PaymosProblemDetails.parseStrict(jsonNoDetail, 400);
        assertTrue(parsedOpt.isPresent());
        PaymosProblemDetails pd = parsedOpt.get();
        assertEquals("Bad Request", pd.detail());
        assertEquals("validation_failed", pd.code());
        assertNull(pd.field());
        assertEquals(2, pd.errors().size());
        assertFalse(pd.toSafeSummary().contains("Currency is required."));
        assertTrue(pd.toSafeSummary().contains("(2 field errors)"));

        // Unpaired UTF-16 surrogates in localError must be scrubbed so toJson() never throws
        PaymosProblemDetails withLoneSurrogates = PaymosProblemDetails.localError(
                400, "validation", "Bad \uD83D title", "Detail \uDE00 body");
        String serialized = assertDoesNotThrow(withLoneSurrogates::toJson);
        assertFalse(PaymosRedactor.containsUnpairedSurrogate(serialized));
        assertTrue(serialized.contains("\uFFFD"));

        PaymosProblemDetails fallback = PaymosProblemDetails.parseOrFallback(
                502, "<html><body>Bad Gateway sk_test_secret999</body></html>");
        assertEquals(502, fallback.status());
        assertFalse(fallback.detail().contains("<html>"));
        assertFalse(fallback.detail().contains("sk_test_secret999"));
        assertEquals("https://paymos.io/docs/errors/codes#bad_gateway", fallback.type());
    }
}
