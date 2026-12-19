package io.paymos.connect;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strictly O(N) linear-time fail-closed secret redactor, API credential validator, key masker,
 * safe truncation helper, and control-character scrubber for Paymos Kafka Connect connectors.
 *
 * <p>Validates real Paymos Merchant API credentials: both Payment keys ({@code pk_live_*} /
 * {@code pk_test_*}) and Payout keys ({@code rk_live_*} / {@code rk_test_*}) pair with
 * environment-matching signing secrets ({@code sk_live_*} for live, {@code sk_test_*} for sandbox)
 * using strict lowercase prefixes.
 *
 * <p>Collects raw AND multi-pass decoded spans (supporting {@code %XX}, {@code \u005CuXXXX}, braced
 * {@code \u005Cu{1..6 hex}}, and JSON escapes) against the original input before merging and
 * applying spans once, defeating partial-prefix blinding and deeply nested escape evasion (&gt; 5
 * passes). Never splits {@code [REDACTED]} placeholders or UTF-16 surrogate pairs when truncating.
 */
public final class PaymosRedactor {

    /** Canonical redaction replacement placeholder. */
    public static final String REDACTED = "[REDACTED]";

    /** Minimum character length required for explicit caller secrets to avoid corrupting prose. */
    public static final int MIN_EXPLICIT_SECRET_LENGTH = 6;

    /** Maximum permitted length for API keys and API signing secrets. */
    public static final int MAX_CREDENTIAL_LENGTH = 256;

    /** Maximum multi-pass escape decoding depth inspected before failing closed. */
    public static final int MAX_DECODE_PASSES = 5;

    private static final String REDACTED_UPPER = REDACTED.toUpperCase(Locale.ROOT);
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern API_SECRET_PATTERN =
            Pattern.compile("\\A(?:sk_live_|sk_test_)[\\x21-\\x7E]+\\z");
    private static final Pattern ANCHORED_SECRET_PREFIX_PATTERN =
            Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:(?:pk|rk|sk)_(?:live|test)_|(?:whsec|wgt)_)");
    private static final String[] CREDENTIAL_PREFIXES = {
            "pk_live_", "pk_test_",
            "rk_live_", "rk_test_",
            "sk_live_", "sk_test_",
            "whsec_", "wgt_"
    };

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        /** Payment API key ({@code pk_live_*} or {@code pk_test_*}). */
        PAYMENT("Payment"),
        /** Payout API key ({@code rk_live_*} or {@code rk_test_*}). */
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by credential prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        /** Production mainnet environment ({@code *_live_*}). */
        LIVE("Live"),
        /** Sandbox test environment ({@code *_test_*}). */
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    private record Span(int start, int end) {
    }

    private record MappedString(String text, int[] origStart, int[] origEnd) {
    }

    /** Validates and classifies a Paymos Merchant API key using strict lowercase prefixes. */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiKey)
                || apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException(
                    "API key must contain printable ASCII characters without ':', whitespace, or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /** Validates a Paymos Merchant API signing secret ({@code sk_live_*} or {@code sk_test_*}). */
    public static KeyEnvironment validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isEmpty()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiSecret)
                || containsUnpairedSurrogate(apiSecret)
                || !PaymosCheckoutUrl.isPrintableAsciiOnly(apiSecret)) {
            throw new IllegalArgumentException(
                    "API secret must contain printable non-whitespace ASCII characters without control characters.");
        }
        if (!API_SECRET_PATTERN.matcher(apiSecret).matches()) {
            throw new IllegalArgumentException(
                    "API secret must use a strict lowercase prefix: sk_live_ or sk_test_.");
        }
        return apiSecret.startsWith("sk_live_") ? KeyEnvironment.LIVE : KeyEnvironment.SANDBOX;
    }

    /** Validates an API key and secret pair with matching Live/Sandbox environments. */
    public static KeyMetadata validateCredentialPair(String apiKey, String apiSecret) {
        KeyMetadata keyMeta = classifyApiKey(apiKey);
        KeyEnvironment secretEnv = validateApiSecret(apiSecret);
        if (keyMeta.environment() != secretEnv) {
            throw new IllegalArgumentException(
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
        }
        return keyMeta;
    }

    /** Returns a masked representation of an API key safe for logs (for example {@code pk_test_****}). */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(not configured)";
        }
        if (containsControlChar(key) || containsUnpairedSurrogate(key)) {
            return "(invalid)";
        }
        String scrubbed = scrubControlChars(key).trim();
        if (scrubbed.isEmpty()) {
            return "(not configured)";
        }
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithIgnoreCaseAscii(scrubbed, 0, prefix)) {
                return scrubbed.substring(0, prefix.length()) + "****";
            }
        }
        int prefixLen = Math.min(4, scrubbed.length());
        if (prefixLen > 0 && Character.isHighSurrogate(scrubbed.charAt(prefixLen - 1))) {
            prefixLen--;
        }
        if (prefixLen == 0) {
            return "****";
        }
        return scrubbed.substring(0, prefixLen) + "****";
    }

    /** Returns {@code true} if {@code value} contains an embedded Paymos credential prefix. */
    public static boolean containsAnchoredSecretPrefix(String value) {
        return value != null && !value.isEmpty() && ANCHORED_SECRET_PREFIX_PATTERN.matcher(value).find();
    }

    /** Returns {@code true} if {@code value} contains disallowed C0/DEL/C1 or Unicode line/paragraph controls. */
    public static boolean containsControlChar(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (isDisallowedControlChar(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains any unpaired UTF-16 surrogate. */
    public static boolean containsUnpairedSurrogate(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains whitespace or any disallowed control character. */
    public static boolean containsWhitespaceOrControl(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ' ' || isDisallowedControlChar(c) || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strips ANSI CSI/OSC escape sequences and C0/DEL/C1/{@code U+2028}/{@code U+2029} controls,
     * and replaces unpaired UTF-16 surrogates with {@code U+FFFD} in linear time so output is
     * always safe for JSON serialization and logs.
     */
    public static String scrubControlChars(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int len = text.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (c == 0x1B && i + 1 < len) {
                char next = text.charAt(i + 1);
                if (next == '[') {
                    int j = i + 2;
                    while (j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3F) {
                        j++;
                    }
                    while (j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2F) {
                        j++;
                    }
                    if (j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7E) {
                        i = j + 1;
                        continue;
                    }
                } else if (next == ']') {
                    int j = i + 2;
                    while (j < len) {
                        char oc = text.charAt(j);
                        if (oc == 0x07) {
                            j++;
                            break;
                        }
                        if (oc == 0x1B && j + 1 < len && text.charAt(j + 1) == '\\') {
                            j += 2;
                            break;
                        }
                        j++;
                    }
                    i = j;
                    continue;
                }
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                    out.append(c).append(text.charAt(i + 1));
                    i += 2;
                    continue;
                }
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                i++;
                continue;
            }
            if (c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029') {
                out.append(' ');
            } else if (!isDisallowedControlChar(c)) {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    /** Fail-closed O(N) redactor covering raw, multi-pass percent-encoded, and JSON/braced Unicode escapes. */
    public static String redactSecrets(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> list = null;
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            list = new ArrayList<>(explicitSecrets.length);
            for (String s : explicitSecrets) {
                if (s != null) {
                    list.add(s);
                }
            }
        }
        return redactSecrets(text, list);
    }

    /**
     * Fail-closed O(N) redactor collecting raw AND multi-pass decoded spans against the original
     * input before merging and applying spans once (preventing partial-prefix blinding).
     */
    public static String redactSecrets(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> expanded = (explicitSecrets == null || explicitSecrets.isEmpty())
                ? List.of()
                : expandExplicitSecrets(explicitSecrets);

        MappedString current = identityMapped(text);
        List<Span> originalSpans = new ArrayList<>();

        // Pass 0: raw text spans mapped directly to original indices.
        collectMappedSensitiveSpans(current, expanded, originalSpans);

        // Passes 1..MAX_DECODE_PASSES: decode against untouched original mapping before applying any span.
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasDecodableEscape(current.text())) {
                break;
            }
            MappedString next = decodeOnceMapped(current);
            if (next.text().equals(current.text())) {
                break;
            }
            collectMappedSensitiveSpans(next, expanded, originalSpans);
            current = next;
        }

        // Fail closed on deeply nested escape evasion (> MAX_DECODE_PASSES).
        if (hasDecodableEscape(current.text())) {
            MappedString probe = decodeOnceMapped(current);
            if (!probe.text().equals(current.text())) {
                return REDACTED;
            }
        }

        String result = originalSpans.isEmpty() ? text : applySpans(text, originalSpans);

        // Fail-closed post-check: verify no second-order splice or residual escape exposes sensitive tokens.
        if (containsUnredactedSensitiveMaterial(result, expanded)) {
            return REDACTED;
        }
        return result;
    }

    /** Redacts secrets and strips ANSI/control characters and lone surrogates for safe single-line logs. */
    public static String sanitizeForDisplay(String text, String... explicitSecrets) {
        return scrubControlChars(redactSecrets(text, explicitSecrets)).trim();
    }

    /**
     * Redacts secrets, scrubs control characters and lone surrogates, and truncates to at most
     * {@code maxChars} UTF-16 code units without ever splitting a {@code [REDACTED]} placeholder
     * or UTF-16 surrogate pair.
     */
    public static String redactAndTruncate(String text, int maxChars, String... explicitSecrets) {
        if (maxChars <= 0 || text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = sanitizeForDisplay(text, explicitSecrets);
        if (sanitized.length() <= maxChars) {
            return sanitized;
        }
        String ellipsis = maxChars >= 3 ? "..." : "";
        int budget = maxChars - ellipsis.length();
        int cut = Math.min(budget, sanitized.length());

        cut = backUpOutOfRedactedToken(sanitized, cut);

        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }

        int trimmedEnd = cut;
        if (!ellipsis.isEmpty()) {
            while (trimmedEnd > 0 && sanitized.charAt(trimmedEnd - 1) == ' ') {
                trimmedEnd--;
            }
        }
        return sanitized.substring(0, trimmedEnd) + ellipsis;
    }

    private static int backUpOutOfRedactedToken(String text, int cut) {
        if (cut <= 0 || cut >= text.length()) {
            return cut;
        }
        int searchStart = Math.max(0, cut - REDACTED.length() + 1);
        int idx = text.indexOf(REDACTED, searchStart);
        while (idx >= 0 && idx < cut) {
            if (idx + REDACTED.length() > cut) {
                return idx;
            }
            idx = text.indexOf(REDACTED, idx + REDACTED.length());
        }
        return cut;
    }

    private static boolean containsUnredactedSensitiveMaterial(String text, List<String> expandedExplicit) {
        MappedString current = identityMapped(text);
        List<Span> found = new ArrayList<>();
        collectMappedSensitiveSpans(current, expandedExplicit, found);
        if (!found.isEmpty()) {
            return true;
        }
        if (!hasDecodableEscape(text)) {
            return false;
        }
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasDecodableEscape(current.text())) {
                return false;
            }
            MappedString next = decodeOnceMapped(current);
            if (next.text().equals(current.text())) {
                return false;
            }
            collectMappedSensitiveSpans(next, expandedExplicit, found);
            if (!found.isEmpty()) {
                return true;
            }
            current = next;
        }
        return hasDecodableEscape(current.text()) && !decodeOnceMapped(current).text().equals(current.text());
    }

    private static void collectMappedSensitiveSpans(
            MappedString mapped,
            List<String> expandedExplicit,
            List<Span> outOriginalSpans
    ) {
        String s = mapped.text();
        if (s.isEmpty()) {
            return;
        }
        int[] os = mapped.origStart();
        int[] oe = mapped.origEnd();

        for (String variant : expandedExplicit) {
            int pos = s.indexOf(variant);
            while (pos >= 0) {
                int end = pos + variant.length();
                outOriginalSpans.add(new Span(os[pos], oe[end - 1]));
                pos = s.indexOf(variant, end);
            }
        }

        for (Span span : findHmacTokenSpans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }

        for (Span span : findBearerTokenSpans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }

        for (Span span : findBasicTokenSpans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }

        for (Span span : findWebhookHeaderV1Spans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }

        for (Span span : findV1HexSpans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }

        for (Span span : findCredentialPrefixSpans(s)) {
            outOriginalSpans.add(new Span(os[span.start()], oe[span.end() - 1]));
        }
    }

    private static String applySpans(String input, List<Span> spans) {
        spans.sort(Comparator.comparingInt(Span::start).thenComparingInt(Span::end));
        List<Span> merged = new ArrayList<>(spans.size());
        for (Span s : spans) {
            if (s.start() < 0 || s.end() <= s.start() || s.end() > input.length()) {
                continue;
            }
            if (merged.isEmpty()) {
                merged.add(s);
            } else {
                Span last = merged.get(merged.size() - 1);
                if (s.start() <= last.end()) {
                    merged.set(merged.size() - 1, new Span(last.start(), Math.max(last.end(), s.end())));
                } else {
                    merged.add(s);
                }
            }
        }
        if (merged.isEmpty()) {
            return input;
        }
        StringBuilder out = new StringBuilder(input.length());
        int cursor = 0;
        for (Span s : merged) {
            out.append(input, cursor, s.start());
            out.append(REDACTED);
            cursor = s.end();
        }
        out.append(input, cursor, input.length());
        return out.toString();
    }

    private static MappedString identityMapped(String s) {
        int len = s.length();
        int[] os = new int[len];
        int[] oe = new int[len];
        for (int i = 0; i < len; i++) {
            os[i] = i;
            oe[i] = i + 1;
        }
        return new MappedString(s, os, oe);
    }

    private static boolean hasDecodableEscape(String s) {
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '%' && isValidPercentAt(s, i)) {
                return true;
            }
            if (c == '\\' && i + 1 < len) {
                char n = s.charAt(i + 1);
                if (n == '/' || n == 'n' || n == 'r' || n == 't' || n == 'b' || n == 'f' || n == '"') {
                    return true;
                }
                if ((n == 'u' || n == 'U') && (isFourHexAt(s, i + 2) || findBracedUnicodeEnd(s, i + 2) > 0)) {
                    return true;
                }
                if (n == '\\' && i + 2 < len && (s.charAt(i + 2) == 'u' || s.charAt(i + 2) == 'U')
                        && (isFourHexAt(s, i + 3) || findBracedUnicodeEnd(s, i + 3) > 0)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static MappedString decodeOnceMapped(MappedString cur) {
        String s = cur.text();
        int len = s.length();
        int[] inStart = cur.origStart();
        int[] inEnd = cur.origEnd();

        StringBuilder out = new StringBuilder(len);
        int[] outStart = new int[len * 2 + 2];
        int[] outEnd = new int[len * 2 + 2];
        int outLen = 0;

        int i = 0;
        while (i < len) {
            char c = s.charAt(i);

            // Case 1: Double-escaped Unicode escape prefix (double-backslash uXXXX or u{...}) -> single-backslash u...
            if (c == '\\' && i + 2 < len && s.charAt(i + 1) == '\\'
                    && (s.charAt(i + 2) == 'u' || s.charAt(i + 2) == 'U')
                    && (isFourHexAt(s, i + 3) || findBracedUnicodeEnd(s, i + 3) > 0)) {
                out.append('\\');
                outStart[outLen] = inStart[i];
                outEnd[outLen] = inEnd[i + 1];
                outLen++;
                i += 2;
                continue;
            }

            // Case 2: Braced Unicode escape (backslash-u{1..6 hex})
            if (c == '\\' && i + 1 < len && (s.charAt(i + 1) == 'u' || s.charAt(i + 1) == 'U')) {
                int braceEnd = findBracedUnicodeEnd(s, i + 2);
                if (braceEnd > 0) {
                    int cp = parseHexRange(s, i + 3, braceEnd);
                    int spanS = inStart[i];
                    int spanE = inEnd[braceEnd];
                    if (cp >= 0 && cp <= Character.MAX_CODE_POINT
                            && (cp < Character.MIN_SURROGATE || cp > Character.MAX_SURROGATE)) {
                        char[] chars = Character.toChars(cp);
                        for (char ch : chars) {
                            out.append(ch);
                            outStart[outLen] = spanS;
                            outEnd[outLen] = spanE;
                            outLen++;
                        }
                    } else {
                        out.append('\uFFFD');
                        outStart[outLen] = spanS;
                        outEnd[outLen] = spanE;
                        outLen++;
                    }
                    i = braceEnd + 1;
                    continue;
                }
            }

            // Case 3: Standard 4-hex JSON Unicode escape (backslash-uXXXX, including surrogate pairs)
            if (c == '\\' && i + 1 < len && (s.charAt(i + 1) == 'u' || s.charAt(i + 1) == 'U')
                    && isFourHexAt(s, i + 2)) {
                char codeUnit = parseHex4(s, i + 2);
                if (Character.isHighSurrogate(codeUnit)
                        && i + 11 < len
                        && s.charAt(i + 6) == '\\'
                        && (s.charAt(i + 7) == 'u' || s.charAt(i + 7) == 'U')
                        && isFourHexAt(s, i + 8)) {
                    char low = parseHex4(s, i + 8);
                    if (Character.isLowSurrogate(low)) {
                        int spanS = inStart[i];
                        int spanE = inEnd[i + 11];
                        out.append(codeUnit).append(low);
                        outStart[outLen] = spanS;
                        outEnd[outLen] = spanE;
                        outLen++;
                        outStart[outLen] = spanS;
                        outEnd[outLen] = spanE;
                        outLen++;
                        i += 12;
                        continue;
                    }
                }
                char emitted = (Character.isHighSurrogate(codeUnit) || Character.isLowSurrogate(codeUnit))
                        ? '\uFFFD'
                        : codeUnit;
                out.append(emitted);
                outStart[outLen] = inStart[i];
                outEnd[outLen] = inEnd[i + 5];
                outLen++;
                i += 6;
                continue;
            }

            // Case 4: JSON simple escapes (\/, \n, \r, \t, \b, \f, \")
            if (c == '\\' && i + 1 < len) {
                char esc = s.charAt(i + 1);
                char decoded = switch (esc) {
                    case '/' -> '/';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    case '"' -> '"';
                    default -> 0;
                };
                if (decoded != 0) {
                    out.append(decoded);
                    outStart[outLen] = inStart[i];
                    outEnd[outLen] = inEnd[i + 1];
                    outLen++;
                    i += 2;
                    continue;
                }
            }

            // Case 5: Percent escape %XX
            if (c == '%' && isValidPercentAt(s, i)) {
                int byteVal = (PaymosCheckoutUrl.hexDigit(s.charAt(i + 1)) << 4)
                        | PaymosCheckoutUrl.hexDigit(s.charAt(i + 2));
                if (byteVal < 0x80) {
                    out.append((char) byteVal);
                    outStart[outLen] = inStart[i];
                    outEnd[outLen] = inEnd[i + 2];
                    outLen++;
                    i += 3;
                } else {
                    int runStart = i;
                    ByteArrayOutputStream run = new ByteArrayOutputStream();
                    while (i < len && isValidPercentAt(s, i)) {
                        int b = (PaymosCheckoutUrl.hexDigit(s.charAt(i + 1)) << 4)
                                | PaymosCheckoutUrl.hexDigit(s.charAt(i + 2));
                        if (b < 0x80) {
                            break;
                        }
                        run.write(b);
                        i += 3;
                    }
                    String decoded = decodeUtf8Replace(run.toByteArray());
                    int spanS = inStart[runStart];
                    int spanE = inEnd[i - 1];
                    for (int k = 0; k < decoded.length(); k++) {
                        out.append(decoded.charAt(k));
                        outStart[outLen] = spanS;
                        outEnd[outLen] = spanE;
                        outLen++;
                    }
                }
                continue;
            }

            // Case 6: Literal char
            out.append(c);
            outStart[outLen] = inStart[i];
            outEnd[outLen] = inEnd[i];
            outLen++;
            i++;
        }

        int[] finalStart = new int[outLen];
        int[] finalEnd = new int[outLen];
        System.arraycopy(outStart, 0, finalStart, 0, outLen);
        System.arraycopy(outEnd, 0, finalEnd, 0, outLen);
        return new MappedString(out.toString(), finalStart, finalEnd);
    }

    private static int findBracedUnicodeEnd(String value, int openBraceIdx) {
        int len = value.length();
        if (openBraceIdx >= len || value.charAt(openBraceIdx) != '{') {
            return -1;
        }
        int start = openBraceIdx + 1;
        int maxEnd = Math.min(len - 1, start + 6);
        int digits = 0;
        for (int k = start; k <= maxEnd; k++) {
            char ch = value.charAt(k);
            if (ch == '}') {
                return digits >= 1 ? k : -1;
            }
            if (PaymosCheckoutUrl.hexDigit(ch) < 0) {
                return -1;
            }
            digits++;
        }
        return -1;
    }

    private static int parseHexRange(String value, int start, int endExclusive) {
        int acc = 0;
        for (int i = start; i < endExclusive; i++) {
            acc = (acc << 4) | PaymosCheckoutUrl.hexDigit(value.charAt(i));
        }
        return acc;
    }

    private static String decodeUtf8Replace(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            return "\uFFFD";
        }
    }

    private static boolean isValidPercentAt(String value, int index) {
        return index + 2 < value.length()
                && value.charAt(index) == '%'
                && PaymosCheckoutUrl.hexDigit(value.charAt(index + 1)) >= 0
                && PaymosCheckoutUrl.hexDigit(value.charAt(index + 2)) >= 0;
    }

    private static boolean isFourHexAt(String value, int index) {
        return index + 3 < value.length()
                && PaymosCheckoutUrl.hexDigit(value.charAt(index)) >= 0
                && PaymosCheckoutUrl.hexDigit(value.charAt(index + 1)) >= 0
                && PaymosCheckoutUrl.hexDigit(value.charAt(index + 2)) >= 0
                && PaymosCheckoutUrl.hexDigit(value.charAt(index + 3)) >= 0;
    }

    private static char parseHex4(String value, int index) {
        int v = (PaymosCheckoutUrl.hexDigit(value.charAt(index)) << 12)
                | (PaymosCheckoutUrl.hexDigit(value.charAt(index + 1)) << 8)
                | (PaymosCheckoutUrl.hexDigit(value.charAt(index + 2)) << 4)
                | PaymosCheckoutUrl.hexDigit(value.charAt(index + 3));
        return (char) v;
    }

    private static List<String> expandExplicitSecrets(Collection<String> explicitSecrets) {
        Set<String> variants = new LinkedHashSet<>();
        for (String raw : explicitSecrets) {
            if (raw == null) {
                continue;
            }
            expandSingleSecret(variants, raw);
            String trimmed = raw.trim();
            if (!trimmed.equals(raw)) {
                expandSingleSecret(variants, trimmed);
            }
        }
        List<String> sorted = new ArrayList<>(variants);
        sorted.sort(Comparator.comparingInt(String::length).reversed());
        return sorted;
    }

    private static void expandSingleSecret(Set<String> variants, String base) {
        if (!isSafeExplicitSecretVariant(base)) {
            return;
        }
        addSecretVariant(variants, base);
        String jsonEscaped = jsonEscapeContent(base);
        addSecretVariant(variants, jsonEscaped);
        if (jsonEscaped.indexOf('/') >= 0) {
            addSecretVariant(variants, jsonEscaped.replace("/", "\\/"));
        }
        if (base.indexOf('/') >= 0) {
            addSecretVariant(variants, base.replace("/", "\\/"));
        }
        byte[] utf8 = base.getBytes(StandardCharsets.UTF_8);
        String pctUpper = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, true);
        String pctLower = PaymosCheckoutUrl.rfc3986EncodeBytes(utf8, false);
        addSecretVariant(variants, pctUpper);
        addSecretVariant(variants, pctLower);
        addSecretVariant(variants, PaymosCheckoutUrl.rfc3986EncodeBytes(pctUpper.getBytes(StandardCharsets.UTF_8), true));
        addSecretVariant(variants, PaymosCheckoutUrl.rfc3986EncodeBytes(pctLower.getBytes(StandardCharsets.UTF_8), false));
    }

    private static void addSecretVariant(Set<String> variants, String candidate) {
        if (isSafeExplicitSecretVariant(candidate)) {
            variants.add(candidate);
        }
    }

    private static boolean isSafeExplicitSecretVariant(String candidate) {
        if (candidate == null || candidate.length() < MIN_EXPLICIT_SECRET_LENGTH) {
            return false;
        }
        String upper = candidate.toUpperCase(Locale.ROOT);
        return !REDACTED_UPPER.contains(upper);
    }

    private static List<Span> findHmacTokenSpans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 15) {
            return spans;
        }
        int i = 0;
        while (i <= len - 11) {
            if (!startsWithIgnoreCaseAscii(text, i, "HMAC-SHA256")) {
                i++;
                continue;
            }
            if (!isStartBoundary(text, i)) {
                i++;
                continue;
            }
            int wsStart = i + 11;
            int wsEnd = wsStart;
            while (wsEnd < len && isAuthSeparator(text.charAt(wsEnd))) {
                wsEnd++;
            }
            if (wsEnd == wsStart || wsEnd >= len) {
                i = wsEnd;
                continue;
            }
            if (text.startsWith(REDACTED, wsEnd)) {
                i = wsEnd + REDACTED.length();
                continue;
            }

            int keyStart = wsEnd;
            int keyEnd = keyStart;
            while (keyEnd < len) {
                if (text.startsWith(REDACTED, keyEnd)) {
                    keyEnd += REDACTED.length();
                } else if (isHmacKeyChar(text.charAt(keyEnd))) {
                    keyEnd++;
                } else {
                    break;
                }
            }
            if (keyEnd == keyStart || keyEnd >= len || text.charAt(keyEnd) != ':') {
                i = wsEnd;
                continue;
            }

            int sigStart = keyEnd + 1;
            int sigEnd = sigStart;
            while (sigEnd < len) {
                if (text.startsWith(REDACTED, sigEnd)) {
                    sigEnd += REDACTED.length();
                } else {
                    char ch = text.charAt(sigEnd);
                    if (isHmacSigChar(ch)) {
                        sigEnd++;
                    } else if (ch == '\\' && sigEnd + 1 < len && text.charAt(sigEnd + 1) == '/') {
                        sigEnd += 2;
                    } else {
                        break;
                    }
                }
            }
            if (sigEnd == sigStart) {
                i = sigStart;
                continue;
            }

            int coreEnd = sigEnd;
            while (coreEnd > sigStart && isTrailingPunct(text.charAt(coreEnd - 1))) {
                coreEnd--;
            }
            if (coreEnd == sigStart) {
                i = sigEnd;
                continue;
            }

            spans.add(new Span(keyStart, coreEnd));
            i = sigEnd;
        }
        return spans;
    }

    private static List<Span> findBearerTokenSpans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 10) {
            return spans;
        }
        int i = 0;
        while (i <= len - 6) {
            if (!startsWithIgnoreCaseAscii(text, i, "Bearer") || !isStartBoundary(text, i)) {
                i++;
                continue;
            }
            int wsStart = i + 6;
            int wsEnd = wsStart;
            while (wsEnd < len && isAuthSeparator(text.charAt(wsEnd))) {
                wsEnd++;
            }
            if (wsEnd == wsStart || wsEnd >= len) {
                i = wsEnd;
                continue;
            }
            if (text.startsWith(REDACTED, wsEnd) || startsWithIgnoreCaseAscii(text, wsEnd, "realm=")) {
                i = wsEnd + (text.startsWith(REDACTED, wsEnd) ? REDACTED.length() : 6);
                continue;
            }
            int tokStart = wsEnd;
            int tokEnd = tokStart;
            while (tokEnd < len && isCredentialBodyChar(text.charAt(tokEnd))) {
                tokEnd++;
            }
            int coreEnd = tokEnd;
            while (coreEnd > tokStart && isTrailingPunct(text.charAt(coreEnd - 1))) {
                coreEnd--;
            }
            if (coreEnd - tokStart >= 6) {
                spans.add(new Span(tokStart, coreEnd));
                i = tokEnd;
            } else {
                i = Math.max(tokEnd, wsEnd);
            }
        }
        return spans;
    }

    private static List<Span> findBasicTokenSpans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 10) {
            return spans;
        }
        int i = 0;
        while (i <= len - 5) {
            if (!startsWithIgnoreCaseAscii(text, i, "Basic") || !isStartBoundary(text, i)) {
                i++;
                continue;
            }
            int wsStart = i + 5;
            int wsEnd = wsStart;
            while (wsEnd < len && isAuthSeparator(text.charAt(wsEnd))) {
                wsEnd++;
            }
            if (wsEnd == wsStart || wsEnd >= len) {
                i = wsEnd;
                continue;
            }
            // Preserve WWW-Authenticate challenges such as Basic realm="Paymos"
            if (text.startsWith(REDACTED, wsEnd) || startsWithIgnoreCaseAscii(text, wsEnd, "realm=")) {
                i = wsEnd + (text.startsWith(REDACTED, wsEnd) ? REDACTED.length() : 6);
                continue;
            }
            int tokStart = wsEnd;
            int tokEnd = tokStart;
            while (tokEnd < len && isBasicCredChar(text.charAt(tokEnd))) {
                tokEnd++;
            }
            int coreEnd = tokEnd;
            while (coreEnd > tokStart && isTrailingPunct(text.charAt(coreEnd - 1))) {
                coreEnd--;
            }
            int tokLen = coreEnd - tokStart;
            boolean looksLikeBasicCred = tokLen >= 8
                    || (tokLen >= 4 && text.charAt(coreEnd - 1) == '=')
                    || (tokLen >= 3 && text.indexOf(':', tokStart) >= 0 && text.indexOf(':', tokStart) < coreEnd);
            if (looksLikeBasicCred) {
                spans.add(new Span(tokStart, coreEnd));
                i = tokEnd;
            } else {
                i = Math.max(tokEnd, wsEnd);
            }
        }
        return spans;
    }

    /**
     * Finds {@code v1=<value>} values inside {@code t=<digits>,v1=<value>[,v1=<value>...]}
     * Paymos webhook signature header strings (including multiline whitespace).
     */
    private static List<Span> findWebhookHeaderV1Spans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 8) {
            return spans;
        }
        int i = 0;
        while (i <= len - 6) {
            char c = text.charAt(i);
            if ((c != 't' && c != 'T') || text.charAt(i + 1) != '=' || !isStartBoundary(text, i)) {
                i++;
                continue;
            }
            int p = i + 2;
            int tsStart = p;
            while (p < len && text.charAt(p) >= '0' && text.charAt(p) <= '9') {
                p++;
            }
            if (p == tsStart || p - tsStart > 12 || p >= len) {
                i = Math.max(p, i + 2);
                continue;
            }
            boolean matchedAny = false;
            while (p < len) {
                int saved = p;
                while (p < len && isAsciiWhitespace(text.charAt(p))) {
                    p++;
                }
                if (p >= len || text.charAt(p) != ',') {
                    p = saved;
                    break;
                }
                p++;
                while (p < len && isAsciiWhitespace(text.charAt(p))) {
                    p++;
                }
                if (p + 2 < len
                        && (text.charAt(p) == 'v' || text.charAt(p) == 'V')
                        && text.charAt(p + 1) == '1') {
                    int eqPos = p + 2;
                    while (eqPos < len && isAsciiWhitespace(text.charAt(eqPos))) {
                        eqPos++;
                    }
                    if (eqPos < len && text.charAt(eqPos) == '=') {
                        int valStart = eqPos + 1;
                        while (valStart < len && isAsciiWhitespace(text.charAt(valStart))) {
                            valStart++;
                        }
                        if (text.startsWith(REDACTED, valStart)) {
                            p = valStart + REDACTED.length();
                            matchedAny = true;
                            continue;
                        }
                        int valEnd = valStart;
                        while (valEnd < len && isWebhookSigValueChar(text.charAt(valEnd))) {
                            valEnd++;
                        }
                        while (valEnd > valStart && isTrailingPunct(text.charAt(valEnd - 1))) {
                            valEnd--;
                        }
                        if (valEnd > valStart) {
                            spans.add(new Span(valStart, valEnd));
                            matchedAny = true;
                            p = valEnd;
                            continue;
                        }
                    }
                }
                p = saved;
                break;
            }
            i = matchedAny ? p : i + 2;
        }
        return spans;
    }

    private static List<Span> findV1HexSpans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 19) {
            return spans;
        }
        int i = 0;
        while (i <= len - 3) {
            char c0 = text.charAt(i);
            if ((c0 != 'v' && c0 != 'V') || text.charAt(i + 1) != '1') {
                i++;
                continue;
            }
            if (!isStartBoundary(text, i) || (i > 0 && text.charAt(i - 1) == '_')) {
                i += 2;
                continue;
            }
            int p = i + 2;
            while (p < len && isAsciiWhitespace(text.charAt(p))) {
                p++;
            }
            if (p >= len || text.charAt(p) != '=') {
                i += 2;
                continue;
            }
            p++;
            while (p < len && isAsciiWhitespace(text.charAt(p))) {
                p++;
            }
            int hexStart = p;
            while (p < len && isAsciiHex(text.charAt(p))) {
                p++;
            }
            int hexLen = p - hexStart;
            boolean rightOk = (p == len) || !isAsciiAlnum(text.charAt(p));
            if (hexLen >= 16 && rightOk) {
                spans.add(new Span(hexStart, p));
                i = p;
            } else {
                i = Math.max(p, i + 2);
            }
        }
        return spans;
    }

    private static List<Span> findCredentialPrefixSpans(String text) {
        List<Span> spans = new ArrayList<>();
        int len = text.length();
        if (len < 5) {
            return spans;
        }
        int i = 0;
        while (i < len) {
            if (!isStartBoundary(text, i)) {
                i++;
                continue;
            }
            String matchedPrefix = matchCredentialPrefixAt(text, i);
            if (matchedPrefix == null) {
                i++;
                continue;
            }
            int bodyStart = i + matchedPrefix.length();
            int bodyEnd = bodyStart;
            while (bodyEnd < len) {
                char ch = text.charAt(bodyEnd);
                if (isCredentialBodyChar(ch)) {
                    bodyEnd++;
                } else if (ch == '\\' && bodyEnd + 1 < len && text.charAt(bodyEnd + 1) == '/') {
                    bodyEnd += 2;
                } else {
                    break;
                }
            }

            int punctStart = bodyEnd;
            while (punctStart > bodyStart && isTrailingPunct(text.charAt(punctStart - 1))) {
                punctStart--;
            }

            int starsStart = punctStart;
            while (starsStart > bodyStart && text.charAt(starsStart - 1) == '*') {
                starsStart--;
            }

            if (starsStart == bodyStart) {
                i = Math.max(bodyEnd, bodyStart);
                continue;
            }

            spans.add(new Span(i, punctStart));
            i = bodyEnd;
        }
        return spans;
    }

    private static boolean isStartBoundary(String text, int index) {
        if (index <= 0) {
            return true;
        }
        char prev = text.charAt(index - 1);
        if (!isAsciiAlnum(prev)) {
            return true;
        }
        if (index >= 2 && text.charAt(index - 2) == '\\'
                && (prev == 'n' || prev == 'r' || prev == 't' || prev == 'b' || prev == 'f')) {
            return true;
        }
        if (index >= 3 && text.charAt(index - 3) == '%') {
            int hi = PaymosCheckoutUrl.hexDigit(text.charAt(index - 2));
            int lo = PaymosCheckoutUrl.hexDigit(prev);
            if (hi >= 0 && lo >= 0) {
                int byteVal = (hi << 4) | lo;
                if (byteVal <= 0x1F || byteVal == 0x7F) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String matchCredentialPrefixAt(String text, int offset) {
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithIgnoreCaseAscii(text, offset, prefix)) {
                return prefix;
            }
        }
        return null;
    }

    private static boolean startsWithIgnoreCaseAscii(String text, int offset, String asciiTarget) {
        int tLen = asciiTarget.length();
        if (offset < 0 || offset + tLen > text.length()) {
            return false;
        }
        for (int i = 0; i < tLen; i++) {
            char a = text.charAt(offset + i);
            char b = asciiTarget.charAt(i);
            if (a != b) {
                char la = (a >= 'A' && a <= 'Z') ? (char) (a + 32) : a;
                char lb = (b >= 'A' && b <= 'Z') ? (char) (b + 32) : b;
                if (la != lb) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isDisallowedControlChar(char c) {
        return c <= 0x1F || (c >= 0x7F && c <= 0x9F) || c == '\u2028' || c == '\u2029';
    }

    private static boolean isAsciiWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\u000B';
    }

    private static boolean isAuthSeparator(char c) {
        return isAsciiWhitespace(c) || c == '+';
    }

    private static boolean isAsciiAlnum(char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    private static boolean isAsciiHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isHmacKeyChar(char c) {
        return isAsciiAlnum(c) || c == '_' || c == '.' || c == '-';
    }

    private static boolean isHmacSigChar(char c) {
        return isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == '.';
    }

    private static boolean isBasicCredChar(char c) {
        return isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == ':';
    }

    private static boolean isWebhookSigValueChar(char c) {
        return isAsciiAlnum(c) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=';
    }

    /**
     * Printable non-whitespace ASCII excluding structural delimiters so secrets containing symbols
     * such as {@code !}, {@code @}, {@code #}, {@code $} are redacted completely while JSON, URL
     * query, and header delimiters remain intact.
     */
    private static boolean isCredentialBodyChar(char c) {
        if (c < 0x21 || c > 0x7E) {
            return false;
        }
        return switch (c) {
            case '"', '\'', '`', '<', '>', ',', ';', ':', '(', ')', '[', ']', '{', '}', '\\', '?', '&', '%' -> false;
            default -> true;
        };
    }

    private static boolean isTrailingPunct(char c) {
        return c == '.' || c == ':';
    }

    private static String jsonEscapeContent(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
