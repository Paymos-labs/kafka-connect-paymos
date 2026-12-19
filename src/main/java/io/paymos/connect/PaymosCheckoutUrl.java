package io.paymos.connect;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Strict Paymos Hosted Checkout URL allowlister, API origin validator, API path validator, and
 * RFC 3986 encoder.
 *
 * <p>Hosted Checkout URLs are strictly allowlisted to:
 * <ul>
 *   <li>{@code https://checkout.paymos.io/invoice/{id}}</li>
 *   <li>{@code https://pay.paymos.io/i/{id}}</li>
 * </ul>
 * Rejects queries ({@code ?}), fragments ({@code #}), percent-encoding ({@code %}), path traversal
 * ({@code ..}), explicit ports ({@code :443}), trailing host dots, userinfo ({@code @}), embedded
 * credential prefixes, non-HTTPS schemes ({@code http:}, {@code javascript:}, {@code data:}), and
 * any non-printable or non-ASCII characters.
 */
public final class PaymosCheckoutUrl {

    /** Maximum permitted URL or request path length in characters. */
    public static final int MAX_URL_LENGTH = 2048;

    /** Maximum percent-decoding passes allowed before failing closed on deeply nested encoding. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final Pattern SAFE_CHECKOUT_ID_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{1,128}\\z");
    private static final Pattern SAFE_PROJECT_ID_PATTERN = Pattern.compile("\\Aprj_[A-Za-z0-9_-]{1,124}\\z");
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z");
    private static final Pattern LOOPBACK_ORIGIN_PATTERN =
            Pattern.compile("\\Ahttp://(127\\.0\\.0\\.1|localhost)(?::([1-9][0-9]{0,4}))?/?\\z");
    private static final Pattern FORBIDDEN_PATH_PERCENT_PATTERN =
            Pattern.compile("(?i)%(?:2e|2f|25|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)");

    private PaymosCheckoutUrl() {
    }

    record MultiPassResult(List<String> passes, boolean exceededMaxPasses) {
    }

    /**
     * Strictly validates a canonical Paymos Hosted Checkout URL and returns its parsed {@link URI}.
     * Accepts ONLY exact lowercase {@code https://checkout.paymos.io/invoice/{id}} or
     * {@code https://pay.paymos.io/i/{id}}.
     */
    public static URI validate(String url) {
        if (url == null
                || url.isEmpty()
                || url.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(url)
                || containsUrlForbiddenMetaChars(url)) {
            throw new IllegalArgumentException(
                    "Checkout URL must be a valid canonical https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} URL.");
        }

        if (!url.startsWith("https://")) {
            throw new IllegalArgumentException("Checkout URL must use exact lowercase https://.");
        }
        String afterScheme = url.substring("https://".length());
        int slashIdx = afterScheme.indexOf('/');
        if (slashIdx <= 0) {
            throw new IllegalArgumentException("Checkout URL must include a canonical checkout path.");
        }
        String rawAuthority = afterScheme.substring(0, slashIdx);
        if (rawAuthority.indexOf(':') >= 0 || rawAuthority.indexOf('@') >= 0 || rawAuthority.endsWith(".")) {
            throw new IllegalArgumentException(
                    "Checkout URL must not contain credentials, explicit ports, or trailing host dots.");
        }

        final String expectedPrefix;
        final String expectedHost;
        if ("checkout.paymos.io".equals(rawAuthority)) {
            expectedHost = "checkout.paymos.io";
            expectedPrefix = "/invoice/";
        } else if ("pay.paymos.io".equals(rawAuthority)) {
            expectedHost = "pay.paymos.io";
            expectedPrefix = "/i/";
        } else {
            throw new IllegalArgumentException(
                    "Checkout URL host must be strictly checkout.paymos.io or pay.paymos.io.");
        }

        String rawPath = afterScheme.substring(slashIdx);
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new IllegalArgumentException(
                    "Checkout URL path must start with " + expectedPrefix + ".");
        }

        String safeId = rawPath.substring(expectedPrefix.length());
        if (!SAFE_CHECKOUT_ID_PATTERN.matcher(safeId).matches()) {
            throw new IllegalArgumentException(
                    "Checkout URL must contain a single safe invoice identifier segment.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(safeId)
                || PaymosRedactor.containsAnchoredSecretPrefix(url)
                || containsEmbeddedKeyPrefix(safeId)) {
            throw new IllegalArgumentException(
                    "Checkout URL must not contain embedded Paymos credential prefixes.");
        }

        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout URL is not a valid URI.");
        }
        if (!"https".equals(uri.getScheme())
                || !expectedHost.equals(uri.getHost())
                || uri.getPort() != -1
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || !rawPath.equals(uri.getRawPath())
                || !url.equals(uri.toASCIIString())) {
            throw new IllegalArgumentException("Checkout URL failed canonical URI verification.");
        }
        return uri;
    }

    /** Returns {@code true} if and only if {@code url} passes {@link #validate(String)}. */
    public static boolean isValid(String url) {
        try {
            validate(url);
            return true;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /** Builds and strictly validates {@code https://checkout.paymos.io/invoice/{invoiceId}}. */
    public static String buildInvoiceUrl(String invoiceId) {
        validateCheckoutInvoiceId(invoiceId);
        return validate(PaymosCanon.CHECKOUT_BASE_URL + invoiceId).toASCIIString();
    }

    /** Builds and strictly validates {@code https://pay.paymos.io/i/{invoiceId}}. */
    public static String buildShortInvoiceUrl(String invoiceId) {
        validateCheckoutInvoiceId(invoiceId);
        return validate(PaymosCanon.SHORT_CHECKOUT_BASE_URL + invoiceId).toASCIIString();
    }

    /** Validates a Hosted Checkout URL and extracts its invoice identifier segment. */
    public static String extractInvoiceId(String url) {
        URI uri = validate(url);
        String path = uri.getRawPath();
        return path.startsWith("/invoice/")
                ? path.substring("/invoice/".length())
                : path.substring("/i/".length());
    }

    /** Strictly locks the Paymos Merchant API origin to {@code https://api.paymos.io}. */
    public static String validateApiOrigin(String baseUrl) {
        return validateApiBaseUrl(baseUrl, false);
    }

    /**
     * Validates a required prefixed Paymos project identifier ({@code prj_*}).
     */
    public static String validateProjectId(String projectId) {
        if (projectId == null) {
            throw new IllegalArgumentException("project_id is required.");
        }
        if (PaymosRedactor.containsControlChar(projectId) || PaymosRedactor.containsUnpairedSurrogate(projectId)) {
            throw new IllegalArgumentException("project_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = projectId.trim();
        if (!SAFE_PROJECT_ID_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "project_id must be a prefixed Paymos project identifier (prj_...) up to 128 characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed) || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    "project_id must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /**
     * Validates a required {@code external_order_id} (1..128 chars, rejecting control chars,
     * unpaired surrogates, {@code wgt_} widget key prefix, and any Paymos credential prefixes).
     */
    public static String validateExternalOrderId(String externalOrderId) {
        if (externalOrderId == null) {
            throw new IllegalArgumentException("external_order_id is required.");
        }
        if (PaymosRedactor.containsControlChar(externalOrderId)
                || PaymosRedactor.containsUnpairedSurrogate(externalOrderId)) {
            throw new IllegalArgumentException(
                    "external_order_id must not contain control characters or unpaired surrogates.");
        }
        String trimmed = externalOrderId.trim();
        if (trimmed.isEmpty() || trimmed.length() > 128) {
            throw new IllegalArgumentException("external_order_id must be between 1 and 128 characters.");
        }
        if (trimmed.toLowerCase(Locale.ROOT).startsWith("wgt_")
                || PaymosRedactor.containsAnchoredSecretPrefix(trimmed)
                || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    "external_order_id must not use wgt_ or embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    static String validateApiBaseUrl(String baseUrl, boolean allowLoopbackHttp) {
        if (baseUrl == null
                || baseUrl.isEmpty()
                || baseUrl.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(baseUrl)
                || containsUrlForbiddenMetaChars(baseUrl)) {
            throw new IllegalArgumentException(
                    "API origin is strictly locked to " + PaymosCanon.API_BASE_URL + ".");
        }

        if (PaymosCanon.API_BASE_URL.equals(baseUrl)
                || (PaymosCanon.API_BASE_URL + "/").equals(baseUrl)) {
            return PaymosCanon.API_BASE_URL;
        }

        if (allowLoopbackHttp) {
            var matcher = LOOPBACK_ORIGIN_PATTERN.matcher(baseUrl);
            if (matcher.matches()) {
                String portGroup = matcher.group(2);
                if (portGroup != null) {
                    int port = Integer.parseInt(portGroup);
                    if (port < 1 || port > 65535) {
                        throw new IllegalArgumentException("Loopback API port is out of range.");
                    }
                }
                final URI uri;
                try {
                    uri = URI.create(baseUrl);
                } catch (IllegalArgumentException ex) {
                    throw new IllegalArgumentException("API base URL is not a valid URI.");
                }
                String rawPath = uri.getRawPath();
                if ("http".equals(uri.getScheme())
                        && uri.getRawUserInfo() == null
                        && uri.getRawQuery() == null
                        && uri.getRawFragment() == null
                        && (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath))) {
                    return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
                }
            }
        }

        throw new IllegalArgumentException(
                "API origin is strictly locked to " + PaymosCanon.API_BASE_URL + ".");
    }

    /** Strictly validates an API request path against traversal, smuggling, and embedded credential prefixes. */
    public static String validateApiPath(String path) {
        if (path == null
                || path.isEmpty()
                || path.length() > MAX_URL_LENGTH
                || path.charAt(0) != '/'
                || !isPrintableAsciiOnly(path)
                || containsDisallowedUriDelimiter(path)
                || path.contains("//")
                || path.indexOf('\\') >= 0
                || path.indexOf('?') >= 0
                || path.indexOf('#') >= 0
                || hasMalformedPercentEscape(path)
                || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(path).find()) {
            throw new IllegalArgumentException(
                    "API request path must start with '/' and contain only safe printable ASCII segments.");
        }
        if (hasDotSegment(path)) {
            throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(path)) {
            throw new IllegalArgumentException(
                    "API request path must not contain embedded Paymos credential prefixes.");
        }

        final URI parsedUri;
        try {
            parsedUri = URI.create(PaymosCanon.API_BASE_URL + path);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API request path is not a valid RFC 3986 URI path.");
        }
        if (!path.equals(parsedUri.getRawPath())
                || parsedUri.getRawQuery() != null
                || parsedUri.getRawFragment() != null) {
            throw new IllegalArgumentException("API request path failed canonical URI verification.");
        }

        String current = path;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (current.indexOf('%') < 0) {
                break;
            }
            if (hasMalformedPercentEscape(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path contains disallowed or malformed percent-encoding.");
            }
            String decoded = decodePercentStrictUtf8(current);
            if (decoded.equals(current)) {
                break;
            }
            current = decoded;
            if (!isPrintableAsciiOnly(current)
                    || containsDisallowedUriDelimiter(current)
                    || current.contains("//")
                    || current.indexOf('\\') >= 0
                    || current.indexOf('?') >= 0
                    || current.indexOf('#') >= 0
                    || hasDotSegment(current)
                    || PaymosRedactor.containsAnchoredSecretPrefix(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path failed multi-pass traversal or credential validation.");
            }
            if (current.indexOf('%') >= 0 && hasMalformedPercentEscape(current)) {
                throw new IllegalArgumentException(
                        "API request path contains nested malformed percent-encoding.");
            }
        }

        if (current.indexOf('%') >= 0) {
            throw new IllegalArgumentException(
                    "API request path contains deeply nested percent-encoding.");
        }
        return path;
    }

    /** Validates a Paymos invoice, event, project, or external order identifier. */
    public static String validateSafeIdentifier(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException(label + " is required.");
        }
        if (PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(label + " must not contain control characters or unpaired surrogates.");
        }
        if (value.isBlank()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        String trimmed = value.trim();
        if (".".equals(trimmed) || "..".equals(trimmed) || trimmed.contains("..")) {
            throw new IllegalArgumentException(label + " must not contain dot path segments.");
        }
        if (!SAFE_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1-128 characters using letters, digits, '-', '_', '.', or ':'.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed) || containsEmbeddedKeyPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    label + " must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /** RFC 3986 percent-encodes a single URL path segment after strict validation. */
    public static String encodePathSegment(String segment) {
        if (segment == null || segment.isBlank()) {
            throw new IllegalArgumentException("Path segment is required.");
        }
        if (PaymosRedactor.containsControlChar(segment) || PaymosRedactor.containsUnpairedSurrogate(segment)) {
            throw new IllegalArgumentException("Path segment must not contain control characters or unpaired surrogates.");
        }
        if (".".equals(segment) || "..".equals(segment)) {
            throw new IllegalArgumentException("Path segment must not be '.' or '..'.");
        }
        return rfc3986Encode(segment);
    }

    /** RFC 3986 percent-encodes a UTF-8 string keeping only unreserved characters. */
    public static String rfc3986Encode(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates.");
        }
        return rfc3986EncodeBytes(value.getBytes(StandardCharsets.UTF_8), true);
    }

    static String rfc3986EncodeBytes(byte[] bytes, boolean uppercaseHex) {
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                char hi = Character.forDigit(b >>> 4, 16);
                char lo = Character.forDigit(b & 0x0F, 16);
                out.append(uppercaseHex ? Character.toUpperCase(hi) : hi);
                out.append(uppercaseHex ? Character.toUpperCase(lo) : lo);
            }
        }
        return out.toString();
    }

    /** Returns {@code true} if every character is printable non-space ASCII ({@code 0x21..0x7E}). */
    public static boolean isPrintableAsciiOnly(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    static boolean containsDisallowedUriDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '{' || c == '}' || c == '[' || c == ']' || c == '|' || c == '^'
                    || c == '<' || c == '>' || c == '"' || c == '`' || c == '\'') {
                return true;
            }
        }
        return false;
    }

    static boolean hasMalformedPercentEscape(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == '%') {
                if (i + 2 >= value.length()
                        || hexDigit(value.charAt(i + 1)) < 0
                        || hexDigit(value.charAt(i + 2)) < 0) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean hasValidPercentEscape(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i + 2 < len; i++) {
            if (value.charAt(i) == '%'
                    && hexDigit(value.charAt(i + 1)) >= 0
                    && hexDigit(value.charAt(i + 2)) >= 0) {
                return true;
            }
        }
        return false;
    }

    static MultiPassResult inspectMultiPass(String value) {
        List<String> passes = new ArrayList<>(MAX_DECODE_PASSES + 1);
        if (value == null) {
            return new MultiPassResult(passes, false);
        }
        passes.add(value);
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasValidPercentEscape(current)) {
                return new MultiPassResult(passes, false);
            }
            String next = decodeValidPercentRunsOnce(current);
            if (next.equals(current)) {
                return new MultiPassResult(passes, false);
            }
            passes.add(next);
            current = next;
        }
        boolean stillDecodes = hasValidPercentEscape(current) && !decodeValidPercentRunsOnce(current).equals(current);
        return new MultiPassResult(passes, stillDecodes);
    }

    static String decodeValidPercentRunsOnce(String value) {
        int len = value.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (isValidPercentAt(value, i)) {
                ByteArrayOutputStream run = new ByteArrayOutputStream();
                while (i < len && isValidPercentAt(value, i)) {
                    int hi = hexDigit(value.charAt(i + 1));
                    int lo = hexDigit(value.charAt(i + 2));
                    run.write((hi << 4) | lo);
                    i += 3;
                }
                byte[] bytes = run.toByteArray();
                try {
                    out.append(StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPLACE)
                            .onUnmappableCharacter(CodingErrorAction.REPLACE)
                            .decode(ByteBuffer.wrap(bytes)));
                } catch (CharacterCodingException ex) {
                    out.append('\uFFFD');
                }
            } else {
                out.append(value.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    static String decodePercentStrictUtf8(String value) {
        int len = value.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c == '%') {
                if (i + 2 >= len) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                int hi = hexDigit(value.charAt(i + 1));
                int lo = hexDigit(value.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else if (c < 0x80) {
                out.write(c);
            } else if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
                }
                byte[] utf8 = value.substring(i, i + 2).getBytes(StandardCharsets.UTF_8);
                out.writeBytes(utf8);
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.writeBytes(utf8);
            }
        }
        byte[] decodedBytes = out.toByteArray();
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(decodedBytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 percent-encoded sequence.");
        }
    }

    private static void validateCheckoutInvoiceId(String invoiceId) {
        if (invoiceId == null || !SAFE_CHECKOUT_ID_PATTERN.matcher(invoiceId).matches()) {
            throw new IllegalArgumentException("Invoice ID must match [A-Za-z0-9_-]{1,128}.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(invoiceId) || containsEmbeddedKeyPrefix(invoiceId)) {
            throw new IllegalArgumentException("Invoice ID must not contain embedded Paymos credential prefixes.");
        }
    }

    private static boolean containsEmbeddedKeyPrefix(String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.contains("pk_live_")
                || lower.contains("pk_test_")
                || lower.contains("rk_live_")
                || lower.contains("rk_test_")
                || lower.contains("sk_live_")
                || lower.contains("sk_test_")
                || lower.contains("whsec_")
                || lower.contains("wgt_");
    }

    private static boolean isValidPercentAt(String value, int index) {
        return index + 2 < value.length()
                && value.charAt(index) == '%'
                && hexDigit(value.charAt(index + 1)) >= 0
                && hexDigit(value.charAt(index + 2)) >= 0;
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsUrlForbiddenMetaChars(String value) {
        if (containsDisallowedUriDelimiter(value)) {
            return true;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == '?' || c == '#' || c == '@' || c == '%') {
                return true;
            }
        }
        return false;
    }

    static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
