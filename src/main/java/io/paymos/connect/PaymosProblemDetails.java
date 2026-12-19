package io.paymos.connect;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Strict RFC 9457 Problem Details representation, parser, and serializer for Paymos Merchant API
 * errors and HTTP webhook receiver error responses.
 *
 * <p>Always preserves the top-level {@code detail}, {@code code}, and {@code field} alongside the
 * full {@code errors} collection; never promotes an individual field error into the top-level
 * request error. Emits strict response headers ({@code Content-Type: application/problem+json; charset=utf-8},
 * {@code X-Content-Type-Options: nosniff}, {@code Cache-Control: no-store}).
 */
public record PaymosProblemDetails(
        String type,
        String title,
        int status,
        String detail,
        String code,
        String field,
        String traceId,
        List<FieldError> errors
) {

    /** Base RFC 9457 Problem Details media type without charset parameter. */
    public static final String PROBLEM_JSON_MEDIA_TYPE_BASE = "application/problem+json";

    /** Canonical RFC 9457 Problem Details media type with UTF-8 charset. */
    public static final String PROBLEM_JSON_MEDIA_TYPE = "application/problem+json; charset=utf-8";

    /** Required {@code X-Content-Type-Options} security header value. */
    public static final String HEADER_X_CONTENT_TYPE_OPTIONS_VALUE = "nosniff";

    /** Required {@code Cache-Control} security header value. */
    public static final String HEADER_CACHE_CONTROL_VALUE = "no-store";

    /** Canonical Paymos error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = PaymosCanon.ERROR_CODES_DOCS_URL;

    /** Maximum number of field errors accepted from an RFC 9457 {@code errors} array. */
    public static final int MAX_FIELD_ERRORS = 50;

    /** Maximum length of sanitized problem detail text fields. */
    public static final int MAX_TEXT_LENGTH = 512;

    /** Maximum raw JSON payload size accepted by strict and fallback parsers (1 MiB). */
    public static final int MAX_BODY_BYTES = PaymosCanon.MAX_PROBLEM_BODY_BYTES;

    private static final Pattern VALID_CODE_PATTERN = Pattern.compile("\\A[a-z0-9_.-]{1,64}\\z");
    private static final Pattern SAFE_FRAGMENT_PATTERN = Pattern.compile("\\A[A-Za-z0-9_.-]{1,128}\\z");
    private static final Map<String, String> RESPONSE_HEADERS = Map.of(
            "Content-Type", PROBLEM_JSON_MEDIA_TYPE,
            "X-Content-Type-Options", HEADER_X_CONTENT_TYPE_OPTIONS_VALUE,
            "Cache-Control", HEADER_CACHE_CONTROL_VALUE
    );

    public PaymosProblemDetails {
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        if (!isValidTypeUri(type)) {
            throw new IllegalArgumentException(
                    "RFC 9457 ProblemDetails type must be 'about:blank' or a safe https://paymos.io/... URI.");
        }
        if (code != null && !isSafeCode(code)) {
            throw new IllegalArgumentException(
                    "Problem code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
        }
        if (errors == null) {
            errors = List.of();
        } else if (errors.size() > MAX_FIELD_ERRORS) {
            throw new IllegalArgumentException(
                    "ProblemDetails errors cannot exceed " + MAX_FIELD_ERRORS + " entries.");
        } else {
            errors = List.copyOf(errors);
        }
    }

    /** Convenience constructor omitting {@code traceId}. */
    public PaymosProblemDetails(
            String type,
            String title,
            int status,
            String detail,
            String code,
            String field,
            List<FieldError> errors
    ) {
        this(type, title, status, detail, code, field, null, errors);
    }

    /** Individual field validation failure item inside an RFC 9457 {@code errors} array. */
    public record FieldError(String code, String field, String message) {
        public FieldError {
            if (!isSafeCode(code)) {
                throw new IllegalArgumentException(
                        "FieldError code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
            }
        }
    }

    /** Returns the immutable map of required headers for emitting an RFC 9457 Problem Details response. */
    public static Map<String, String> responseHeaders() {
        return RESPONSE_HEADERS;
    }

    /** Returns {@code true} if {@code code} matches {@code ^[a-z0-9_.-]{1,64}$}. */
    public static boolean isValidCode(String code) {
        return code != null && VALID_CODE_PATTERN.matcher(code).matches();
    }

    /** Returns {@code true} if {@code code} is syntactically valid and free of Paymos credentials or active secrets. */
    public static boolean isSafeCode(String code, String... activeSecrets) {
        return isValidCode(code)
                && !PaymosRedactor.containsAnchoredSecretPrefix(code)
                && PaymosRedactor.redactSecrets(code, activeSecrets).equals(code);
    }

    /** Returns {@code true} if {@code uri} is strictly {@code "about:blank"} or a safe {@code https://paymos.io/...} URI. */
    public static boolean isValidTypeUri(String uri, String... activeSecrets) {
        if (uri == null || uri.isEmpty() || uri.length() > MAX_TEXT_LENGTH) {
            return false;
        }
        if ("about:blank".equals(uri)) {
            return true;
        }
        if (!PaymosCheckoutUrl.isPrintableAsciiOnly(uri) || PaymosCheckoutUrl.containsDisallowedUriDelimiter(uri)) {
            return false;
        }
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c == '\\' || c == '@' || c == '?') {
                return false;
            }
        }
        if (!uri.startsWith("https://paymos.io")) {
            return false;
        }
        String rest = uri.substring("https://paymos.io".length());
        final String pathPart;
        final String fragmentPart;
        if (rest.isEmpty()) {
            pathPart = "/";
            fragmentPart = null;
        } else if (rest.charAt(0) == '/') {
            int hashIdx = rest.indexOf('#');
            if (hashIdx >= 0) {
                pathPart = rest.substring(0, hashIdx);
                fragmentPart = rest.substring(hashIdx + 1);
            } else {
                pathPart = rest;
                fragmentPart = null;
            }
        } else if (rest.charAt(0) == '#') {
            pathPart = "/";
            fragmentPart = rest.substring(1);
        } else {
            return false;
        }

        final URI parsedUri;
        try {
            parsedUri = URI.create(uri);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        if (!"https".equals(parsedUri.getScheme())
                || !"paymos.io".equals(parsedUri.getHost())
                || parsedUri.getPort() != -1
                || parsedUri.getRawUserInfo() != null
                || parsedUri.getRawQuery() != null) {
            return false;
        }

        try {
            PaymosCheckoutUrl.validateApiPath(pathPart);
        } catch (IllegalArgumentException ex) {
            return false;
        }

        if (fragmentPart != null && !SAFE_FRAGMENT_PATTERN.matcher(fragmentPart).matches()) {
            return false;
        }

        PaymosCheckoutUrl.MultiPassResult pathPasses = PaymosCheckoutUrl.inspectMultiPass(pathPart);
        PaymosCheckoutUrl.MultiPassResult uriPasses = PaymosCheckoutUrl.inspectMultiPass(uri);
        if (pathPasses.exceededMaxPasses() || uriPasses.exceededMaxPasses()) {
            return false;
        }
        for (String pass : pathPasses.passes()) {
            if (!isSafeDecodedTypePass(pass, activeSecrets)) {
                return false;
            }
        }
        for (String pass : uriPasses.passes()) {
            if (!isSafeDecodedTypePass(pass, activeSecrets)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSafeDecodedTypePass(String pass, String... activeSecrets) {
        return !PaymosRedactor.containsControlChar(pass)
                && !PaymosCheckoutUrl.containsDisallowedUriDelimiter(pass)
                && !PaymosRedactor.containsAnchoredSecretPrefix(pass)
                && PaymosRedactor.redactSecrets(pass, activeSecrets).equals(pass);
    }

    /** Builds the canonical Paymos error documentation URI for a safe error code. */
    public static String typeUri(String code) {
        if (!isSafeCode(code)) {
            return ERROR_CODES_DOCS_URL;
        }
        return ERROR_CODES_DOCS_URL + "#" + code;
    }

    /** Returns the default machine-readable error code for an HTTP status code. */
    public static String defaultCodeForStatus(int httpStatus) {
        String mapped = PaymosCanon.httpErrorCategory(httpStatus);
        if (mapped != null) {
            return mapped;
        }
        return switch (httpStatus) {
            case 405 -> "method_not_allowed";
            case 408 -> "request_timeout";
            case 413 -> "payload_too_large";
            case 415 -> "unsupported_media_type";
            case 431 -> "request_header_fields_too_large";
            case 502 -> "bad_gateway";
            case 504 -> "request_timeout";
            default -> "api_error";
        };
    }

    /** Returns a fixed human-readable title for an HTTP status code. */
    public static String defaultTitleForStatus(int httpStatus) {
        return switch (httpStatus) {
            case 400 -> "Bad Request";
            case 401 -> "Authentication Failed";
            case 403 -> "Permission Denied";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 408 -> "Request Timeout";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 413 -> "Payload Too Large";
            case 415 -> "Unsupported Media Type";
            case 429 -> "Rate Limit Exceeded";
            case 431 -> "Request Header Fields Too Large";
            case 500 -> "Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "Paymos API Error";
        };
    }

    /** Strictly parses a raw RFC 9457 JSON body, preserving top-level fields separately from {@code errors}. */
    public static Optional<PaymosProblemDetails> parseStrict(
            String rawBody,
            Integer expectedHttpStatus,
            String... activeSecrets
    ) {
        if (rawBody == null || rawBody.isBlank()) {
            return Optional.empty();
        }
        if (rawBody.length() > MAX_BODY_BYTES
                || rawBody.getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }

        final Map<String, Object> map;
        try {
            map = PaymosJson.parseObject(rawBody);
        } catch (PaymosJson.JsonException ex) {
            return Optional.empty();
        }
        return parseStrictMap(map, expectedHttpStatus, activeSecrets);
    }

    static Optional<PaymosProblemDetails> parseStrictMap(
            Map<String, Object> map,
            Integer expectedHttpStatus,
            String... activeSecrets
    ) {
        if (map == null) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }

        Object rawStatusObj = map.get("status");
        Integer bodyStatus = null;
        if (rawStatusObj != null) {
            Long parsedLong = PaymosJson.getLong(map, "status");
            if (parsedLong == null || parsedLong < 400L || parsedLong > 599L) {
                return Optional.empty();
            }
            bodyStatus = parsedLong.intValue();
            if (expectedHttpStatus != null && !bodyStatus.equals(expectedHttpStatus)) {
                return Optional.empty();
            }
        }

        Integer resolvedStatus = bodyStatus != null ? bodyStatus : expectedHttpStatus;
        if (resolvedStatus == null || resolvedStatus < 400 || resolvedStatus > 599) {
            return Optional.empty();
        }

        Object rawTypeObj = map.get("type");
        final String resolvedType;
        if (rawTypeObj == null) {
            resolvedType = "about:blank";
        } else if (rawTypeObj instanceof String typeStr && isValidTypeUri(typeStr, activeSecrets)) {
            resolvedType = typeStr;
        } else {
            return Optional.empty();
        }

        Object rawCodeObj = map.get("code");
        final String resolvedCode;
        if (rawCodeObj == null) {
            resolvedCode = null;
        } else if (rawCodeObj instanceof String codeStr && isSafeCode(codeStr, activeSecrets)) {
            resolvedCode = codeStr;
        } else {
            return Optional.empty();
        }

        String rawTitle = PaymosJson.getString(map, "title");
        String rawDetail = PaymosJson.getString(map, "detail");
        String rawField = PaymosJson.getString(map, "field");
        String rawTraceId = PaymosJson.getString(map, "trace_id");

        String cleanedTitle = rawTitle == null ? "" : PaymosRedactor.redactAndTruncate(rawTitle, 160, activeSecrets);
        String cleanedDetail = rawDetail == null ? "" : PaymosRedactor.redactAndTruncate(rawDetail, MAX_TEXT_LENGTH, activeSecrets);
        String cleanedField = rawField == null ? "" : PaymosRedactor.redactAndTruncate(rawField, 128, activeSecrets);
        String cleanedTraceId = rawTraceId == null ? "" : PaymosRedactor.redactAndTruncate(rawTraceId, 128, activeSecrets);

        Object rawErrorsObj = map.get("errors");
        List<FieldError> fieldErrors = new ArrayList<>();
        if (rawErrorsObj != null) {
            if (!(rawErrorsObj instanceof List<?> rawList)) {
                return Optional.empty();
            }
            for (Object item : rawList) {
                if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                    break;
                }
                if (!(item instanceof Map<?, ?>)) {
                    return Optional.empty();
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> errObj = (Map<String, Object>) item;
                String rawErrCode = PaymosJson.getString(errObj, "code");
                Object rawErrFieldObj = errObj.get("field");
                String eMsg = PaymosJson.getString(errObj, "message");
                if (rawErrCode == null || eMsg == null || !isSafeCode(rawErrCode, activeSecrets)) {
                    return Optional.empty();
                }
                if (rawErrFieldObj != null && !(rawErrFieldObj instanceof String)) {
                    return Optional.empty();
                }
                String cleanedMsg = PaymosRedactor.redactAndTruncate(eMsg, 240, activeSecrets);
                if (cleanedMsg.isEmpty()) {
                    return Optional.empty();
                }
                String cleanedErrField = rawErrFieldObj == null
                        ? ""
                        : PaymosRedactor.redactAndTruncate((String) rawErrFieldObj, 128, activeSecrets);
                fieldErrors.add(new FieldError(
                        rawErrCode,
                        cleanedErrField.isEmpty() ? null : cleanedErrField,
                        cleanedMsg
                ));
            }
        }

        boolean hasMarker = !cleanedTitle.isEmpty()
                || !cleanedDetail.isEmpty()
                || resolvedCode != null
                || !fieldErrors.isEmpty();
        if (!hasMarker) {
            return Optional.empty();
        }

        // Keep top-level detail, code, and field independent from individual field errors.
        String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(resolvedStatus);
        String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
        String safeField = cleanedField.isEmpty() ? null : cleanedField;
        String safeTraceId = cleanedTraceId.isEmpty() ? null : cleanedTraceId;

        return Optional.of(new PaymosProblemDetails(
                resolvedType,
                safeTitle,
                resolvedStatus,
                safeDetail,
                resolvedCode,
                safeField,
                safeTraceId,
                fieldErrors
        ));
    }

    /** Parses an HTTP error response body as RFC 9457 Problem Details, or returns a safe fixed fallback. */
    public static PaymosProblemDetails parseOrFallback(
            int httpStatus,
            String rawBody,
            String... activeSecrets
    ) {
        int baseStatus = (httpStatus >= 400 && httpStatus <= 599) ? httpStatus : 502;
        if (rawBody != null
                && !rawBody.isBlank()
                && rawBody.length() <= MAX_BODY_BYTES
                && rawBody.getBytes(StandardCharsets.UTF_8).length <= MAX_BODY_BYTES) {
            Optional<PaymosProblemDetails> strict = parseStrict(rawBody, baseStatus, activeSecrets);
            if (strict.isPresent()) {
                return strict.get();
            }
            try {
                Map<String, Object> map = PaymosJson.parseObject(rawBody);
                String rawTitle = PaymosJson.getString(map, "title");
                String rawDetail = PaymosJson.getString(map, "detail");
                String rawCode = PaymosJson.getString(map, "code");
                String rawType = PaymosJson.getString(map, "type");
                String rawField = PaymosJson.getString(map, "field");
                String rawTraceId = PaymosJson.getString(map, "trace_id");

                String cleanedTitle = rawTitle == null ? "" : PaymosRedactor.redactAndTruncate(rawTitle, 160, activeSecrets);
                String cleanedDetail = rawDetail == null ? "" : PaymosRedactor.redactAndTruncate(rawDetail, MAX_TEXT_LENGTH, activeSecrets);
                String cleanedField = rawField == null ? "" : PaymosRedactor.redactAndTruncate(rawField, 128, activeSecrets);
                String cleanedTraceId = rawTraceId == null ? "" : PaymosRedactor.redactAndTruncate(rawTraceId, 128, activeSecrets);

                List<FieldError> fieldErrors = new ArrayList<>();
                List<Object> rawErrors = PaymosJson.getArray(map, "errors");
                if (rawErrors != null) {
                    for (Object item : rawErrors) {
                        if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                            break;
                        }
                        if (item instanceof Map<?, ?>) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> errObj = (Map<String, Object>) item;
                            String rawErrCode = PaymosJson.getString(errObj, "code");
                            String eField = PaymosJson.getString(errObj, "field");
                            String eMsg = PaymosJson.getString(errObj, "message");
                            if (rawErrCode != null && eMsg != null) {
                                String cleanedMsg = PaymosRedactor.redactAndTruncate(eMsg, 240, activeSecrets);
                                if (cleanedMsg.isEmpty()) {
                                    continue;
                                }
                                String safeErrCode = isSafeCode(rawErrCode, activeSecrets)
                                        ? rawErrCode
                                        : defaultCodeForStatus(baseStatus);
                                String cleanedErrField = eField == null
                                        ? ""
                                        : PaymosRedactor.redactAndTruncate(eField, 128, activeSecrets);
                                fieldErrors.add(new FieldError(
                                        safeErrCode,
                                        cleanedErrField.isEmpty() ? null : cleanedErrField,
                                        cleanedMsg
                                ));
                            }
                        }
                    }
                }

                boolean hasUsableContent = !cleanedTitle.isEmpty()
                        || !cleanedDetail.isEmpty()
                        || isSafeCode(rawCode, activeSecrets)
                        || !fieldErrors.isEmpty();
                if (hasUsableContent) {
                    String safeCode = isSafeCode(rawCode, activeSecrets)
                            ? rawCode
                            : defaultCodeForStatus(baseStatus);
                    String safeType = isValidTypeUri(rawType, activeSecrets)
                            ? rawType
                            : typeUri(safeCode);
                    String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(baseStatus);
                    String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
                    String safeField = cleanedField.isEmpty() ? null : cleanedField;
                    String safeTraceId = cleanedTraceId.isEmpty() ? null : cleanedTraceId;
                    return new PaymosProblemDetails(
                            safeType, safeTitle, baseStatus, safeDetail, safeCode, safeField, safeTraceId, fieldErrors);
                }
            } catch (PaymosJson.JsonException ignored) {
                // Fall through to fixed safe summary without echoing raw non-JSON upstream content.
            }
        }
        String fallbackCode = defaultCodeForStatus(baseStatus);
        String fallbackTitle = defaultTitleForStatus(baseStatus);
        return new PaymosProblemDetails(
                typeUri(fallbackCode),
                fallbackTitle,
                baseStatus,
                "Paymos API returned HTTP " + baseStatus + " (" + fallbackTitle + ").",
                fallbackCode,
                null,
                null,
                List.of()
        );
    }

    /** Builds a sanitized local RFC 9457 Problem Details payload with fail-closed redaction. */
    public static PaymosProblemDetails localError(
            int status,
            String code,
            String title,
            String detail,
            String... activeSecrets
    ) {
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        String safeCode = isSafeCode(code, activeSecrets) ? code : defaultCodeForStatus(status);
        String cleanedTitle = title == null ? "" : PaymosRedactor.redactAndTruncate(title, 160, activeSecrets);
        String cleanedDetail = detail == null ? "" : PaymosRedactor.redactAndTruncate(detail, MAX_TEXT_LENGTH, activeSecrets);
        String safeTitle = cleanedTitle.isEmpty() ? defaultTitleForStatus(status) : cleanedTitle;
        String safeDetail = cleanedDetail.isEmpty() ? safeTitle : cleanedDetail;
        return new PaymosProblemDetails(
                typeUri(safeCode), safeTitle, status, safeDetail, safeCode, null, null, List.of());
    }

    /** Converts this Problem Details instance to an ordered JSON-serializable map. */
    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", type);
        body.put("title", title);
        body.put("status", status);
        body.put("detail", detail);
        if (code != null) {
            body.put("code", code);
        }
        if (field != null) {
            body.put("field", field);
        }
        if (traceId != null) {
            body.put("trace_id", traceId);
        }
        if (!errors.isEmpty()) {
            List<Map<String, Object>> errList = new ArrayList<>(errors.size());
            for (FieldError item : errors) {
                Map<String, Object> errMap = new LinkedHashMap<>();
                errMap.put("code", item.code());
                if (item.field() != null) {
                    errMap.put("field", item.field());
                }
                errMap.put("message", item.message());
                errList.add(errMap);
            }
            body.put("errors", errList);
        }
        return body;
    }

    /** Serializes this Problem Details instance to compact RFC 9457 JSON. */
    public String toJson() {
        return PaymosJson.stringify(toMap());
    }

    /** Formats a safe single-line summary keeping top-level code, detail, and field intact. */
    public String toSafeSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(status).append(' ');
        if (code != null && !code.isBlank()) {
            sb.append('[').append(code).append("] ");
        }
        if (detail != null && !detail.isBlank()) {
            sb.append(detail);
        } else if (title != null && !title.isBlank()) {
            sb.append(title);
        } else {
            sb.append("Request failed.");
        }
        if (field != null && !field.isBlank()) {
            sb.append(" (field: ").append(field).append(')');
        } else if (!errors.isEmpty()) {
            sb.append(" (").append(errors.size())
                    .append(errors.size() == 1 ? " field error)" : " field errors)");
        }
        return sb.toString();
    }
}
