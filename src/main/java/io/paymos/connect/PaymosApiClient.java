package io.paymos.connect;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Hardened JDK 17 {@link HttpClient} for Paymos Merchant API v1 targeting strictly
 * {@code https://api.paymos.io}.
 */
public final class PaymosApiClient {

    public static final String TIME_PATH = "/v1/time";
    public static final String INVOICES_PATH = "/v1/invoices";
    public static final String BALANCES_PATH = "/v1/balances";

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration MAX_TIMEOUT = Duration.ofSeconds(60);
    public static final int DEFAULT_MAX_RETRIES = 2;
    public static final long DEFAULT_BASE_DELAY_MS = 150L;
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
    public static final long MIN_SERVER_TIME_SECONDS = 1_577_836_800L;
    public static final long MAX_SERVER_TIME_SECONDS = 4_102_444_800L;

    public static final int MAX_PRODUCT_ITEMS = 50;
    public static final int MAX_CLIENT_ID_LENGTH = 200;
    public static final int MAX_CANCEL_REASON_LENGTH = 500;

    private static final long MAX_RETRY_AFTER_MS = 5_000L;
    private static final Pattern NON_NEGATIVE_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");

    private final String baseUrl;
    private final String apiKey;
    private final String apiSecret;
    private final PaymosRedactor.KeyMetadata keyMetadata;
    private final Duration timeout;
    private final int maxRetries;
    private final long baseDelayMs;
    private final int maxResponseBytes;
    private final Clock clock;
    private final HttpClient httpClient;

    /** Optional checkout line item for {@code POST /v1/invoices} (`products`, 1..50 items). */
    public record ProductLineItem(
            String title,
            String description,
            int quantity,
            String unitAmount
    ) {
        public ProductLineItem {
            if (title == null
                    || PaymosRedactor.containsControlChar(title)
                    || PaymosRedactor.containsUnpairedSurrogate(title)) {
                throw new IllegalArgumentException("Product title is required without control chars or lone surrogates.");
            }
            title = title.trim();
            if (title.isEmpty() || title.codePointCount(0, title.length()) > 200) {
                throw new IllegalArgumentException("Product title must be 1..200 Unicode scalar values.");
            }
            if (PaymosRedactor.containsAnchoredSecretPrefix(title)) {
                throw new IllegalArgumentException("Product title must not contain Paymos credential prefixes.");
            }
            if (description != null) {
                if (PaymosRedactor.containsControlChar(description)
                        || PaymosRedactor.containsUnpairedSurrogate(description)) {
                    throw new IllegalArgumentException(
                            "Product description must not contain control chars or lone surrogates.");
                }
                String trimmedDesc = description.trim();
                if (trimmedDesc.isEmpty()) {
                    description = null;
                } else {
                    if (trimmedDesc.codePointCount(0, trimmedDesc.length()) > 2000) {
                        throw new IllegalArgumentException("Product description must be at most 2000 Unicode scalar values.");
                    }
                    if (PaymosRedactor.containsAnchoredSecretPrefix(trimmedDesc)) {
                        throw new IllegalArgumentException(
                                "Product description must not contain Paymos credential prefixes.");
                    }
                    description = trimmedDesc;
                }
            }
            if (quantity < 1) {
                throw new IllegalArgumentException("Product quantity must be an integer >= 1.");
            }
            if (unitAmount == null
                    || PaymosRedactor.containsControlChar(unitAmount)
                    || PaymosRedactor.containsUnpairedSurrogate(unitAmount)) {
                throw new IllegalArgumentException("Product unit_amount is required.");
            }
            unitAmount = unitAmount.trim();
            if (!NON_NEGATIVE_DECIMAL_PATTERN.matcher(unitAmount).matches()) {
                throw new IllegalArgumentException(
                        "Product unit_amount must be a canonical non-negative decimal string.");
            }
            if (new BigDecimal(unitAmount).signum() < 0) {
                throw new IllegalArgumentException("Product unit_amount must be non-negative.");
            }
        }
    }

    /** Canonical wire request payload for {@code POST /v1/invoices}. */
    public record CreateInvoiceRequest(
            String projectId,
            String amount,
            String currency,
            String externalOrderId,
            String network,
            Integer customerFeePercent,
            String clientId,
            List<ProductLineItem> products
    ) {
        public CreateInvoiceRequest {
            projectId = PaymosCheckoutUrl.validateProjectId(projectId);
            currency = PaymosCanon.normalizeCurrency(currency);
            amount = PaymosCanon.validateInvoiceAmount(amount, currency);
            externalOrderId = PaymosCheckoutUrl.validateExternalOrderId(externalOrderId);

            if (network != null && !network.isBlank()) {
                if (!PaymosCanon.isInvoiceDepositNetwork(network)) {
                    throw new IllegalArgumentException("Unsupported Paymos invoice deposit network.");
                }
                network = network.trim().toUpperCase(Locale.ROOT);
            } else {
                network = null;
            }

            if (customerFeePercent != null && (customerFeePercent < 0 || customerFeePercent > 100)) {
                throw new IllegalArgumentException("customer_fee_percent must be between 0 and 100.");
            }

            if (clientId != null && !clientId.isBlank()) {
                if (PaymosRedactor.containsControlChar(clientId)
                        || PaymosRedactor.containsUnpairedSurrogate(clientId)) {
                    throw new IllegalArgumentException(
                            "client_id must not contain control characters or unpaired surrogates.");
                }
                clientId = clientId.trim();
                if (clientId.length() > MAX_CLIENT_ID_LENGTH) {
                    throw new IllegalArgumentException("client_id must be at most 200 characters.");
                }
                if (PaymosRedactor.containsAnchoredSecretPrefix(clientId)) {
                    throw new IllegalArgumentException("client_id must not contain embedded credential prefixes.");
                }
            } else {
                clientId = null;
            }

            if (products != null) {
                if (products.isEmpty() || products.size() > MAX_PRODUCT_ITEMS) {
                    throw new IllegalArgumentException(
                            "products, when provided, must contain between 1 and " + MAX_PRODUCT_ITEMS + " items.");
                }
                for (ProductLineItem item : products) {
                    if (item == null) {
                        throw new IllegalArgumentException("products entries must not be null.");
                    }
                }
                products = List.copyOf(products);
            }
        }
    }

    /** Validated response from {@code POST /v1/invoices} or {@code POST /v1/invoices/{id}/cancel}. */
    public record InvoiceResponse(
            String invoiceId,
            String status,
            String checkoutUrl,
            Map<String, Object> raw
    ) {
    }

    /** Validated response from unsigned {@code GET /v1/time}. */
    public record ServerTimeResult(long serverTimeSeconds, long localTimeSeconds, long skewSeconds) {
    }

    /** Exception raised on Paymos Merchant API transport, protocol, HTTP error, or validation failure. */
    public static final class PaymosApiException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        private final int statusCode;
        private final boolean retriable;
        private final transient PaymosProblemDetails problemDetails;

        public PaymosApiException(
                String message,
                int statusCode,
                boolean retriable,
                PaymosProblemDetails problemDetails
        ) {
            super(Objects.requireNonNull(message, "message"));
            this.statusCode = statusCode;
            this.retriable = retriable;
            this.problemDetails = problemDetails;
        }

        public int statusCode() {
            return statusCode;
        }

        public boolean isRetriable() {
            return retriable;
        }

        public PaymosProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private static final class SharedHttpClientPool {
        private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);
        private static final int MAX_CACHED_CLIENTS = 16;
        private static final ConcurrentHashMap<Duration, HttpClient> BY_CONNECT_TIMEOUT = new ConcurrentHashMap<>();
        private static final ExecutorService SHARED_DAEMON_EXECUTOR = Executors.newCachedThreadPool(runnable -> {
            Thread t = new Thread(runnable, "paymos-connect-http-" + THREAD_COUNTER.getAndIncrement());
            t.setDaemon(true);
            t.setContextClassLoader(ClassLoader.getSystemClassLoader());
            return t;
        });

        static HttpClient forConnectTimeout(Duration connectTimeout) {
            HttpClient existing = BY_CONNECT_TIMEOUT.get(connectTimeout);
            if (existing != null) {
                return existing;
            }
            if (BY_CONNECT_TIMEOUT.size() >= MAX_CACHED_CLIENTS) {
                return createHardenedClient(connectTimeout);
            }
            return BY_CONNECT_TIMEOUT.computeIfAbsent(connectTimeout, SharedHttpClientPool::createHardenedClient);
        }

        private static HttpClient createHardenedClient(Duration connectTimeout) {
            ClassLoader previousCl = Thread.currentThread().getContextClassLoader();
            ClassLoader systemCl = ClassLoader.getSystemClassLoader();
            SSLParameters sslParameters = new SSLParameters();
            sslParameters.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                Thread.currentThread().setContextClassLoader(systemCl);
                return HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(connectTimeout)
                        .sslParameters(sslParameters)
                        .executor(SHARED_DAEMON_EXECUTOR)
                        .build();
            } finally {
                Thread.currentThread().setContextClassLoader(previousCl);
            }
        }
    }

    /** Creates a production client strictly locked to {@code https://api.paymos.io}, honoring {@code timeout} for connect and request timeouts. */
    public PaymosApiClient(String apiKey, String apiSecret, Duration timeout, int maxRetries) {
        this(
                PaymosCanon.API_BASE_URL,
                false,
                apiKey,
                apiSecret,
                timeout,
                maxRetries,
                DEFAULT_BASE_DELAY_MS,
                DEFAULT_MAX_RESPONSE_BYTES,
                Clock.systemUTC(),
                SharedHttpClientPool.forConnectTimeout(validateTimeout(timeout))
        );
    }

    /** Package-private constructor permitting loopback HTTP mock servers for unit tests ONLY. */
    PaymosApiClient(
            String baseUrl,
            boolean allowLoopbackHttp,
            String apiKey,
            String apiSecret,
            Duration timeout,
            int maxRetries,
            long baseDelayMs,
            int maxResponseBytes,
            Clock clock,
            HttpClient httpClient
    ) {
        this.baseUrl = PaymosCheckoutUrl.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        this.keyMetadata = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.timeout = validateTimeout(timeout);
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be between 0 and 5.");
        }
        if (baseDelayMs < 0L || baseDelayMs > 5_000L) {
            throw new IllegalArgumentException("baseDelayMs must be between 0 and 5000.");
        }
        if (maxResponseBytes < 64 || maxResponseBytes > DEFAULT_MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException("maxResponseBytes must be between 64 and 1048576.");
        }
        this.maxRetries = maxRetries;
        this.baseDelayMs = baseDelayMs;
        this.maxResponseBytes = maxResponseBytes;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
    }

    private static Duration validateTimeout(Duration timeout) {
        if (timeout == null || timeout.isZero() || timeout.isNegative() || timeout.compareTo(MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException(
                    "timeout must be positive and at most " + MAX_TIMEOUT.toSeconds() + " seconds.");
        }
        return timeout;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public Duration connectTimeout() {
        return httpClient.connectTimeout().orElse(timeout);
    }

    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /** Calls strictly unsigned {@code GET /v1/time} and validates {@code {"server_time": <int64>}}. */
    public ServerTimeResult fetchServerTime() {
        HttpResult res = executeWithRetry("GET", TIME_PATH, null, false);
        if (res.body() == null || res.body().isBlank()) {
            throw new PaymosApiException("Paymos /v1/time returned an empty response body.", 200, false, null);
        }
        final Map<String, Object> obj;
        try {
            obj = PaymosJson.parseObject(res.body());
        } catch (PaymosJson.JsonException ex) {
            throw new PaymosApiException("Paymos /v1/time returned invalid JSON.", 200, false, null);
        }
        Long serverTime = PaymosJson.getLong(obj, "server_time");
        if (serverTime == null) {
            throw new PaymosApiException(
                    "Paymos /v1/time response is missing integer field server_time.", 200, false, null);
        }
        if (serverTime < MIN_SERVER_TIME_SECONDS || serverTime > MAX_SERVER_TIME_SECONDS) {
            throw new PaymosApiException(
                    "Paymos /v1/time returned an out-of-bounds server_time value.", 200, false, null);
        }
        long local = clock.instant().getEpochSecond();
        long skew;
        try {
            skew = Math.subtractExact(serverTime, local);
        } catch (ArithmeticException ex) {
            throw new PaymosApiException("Local clock epoch timestamp is out of bounds.", 200, false, null);
        }
        return new ServerTimeResult(serverTime, local, skew);
    }

    /**
     * Calls signed {@code POST /v1/invoices} using a Payment key ({@code pk_*}) with the exact
     * Paymos wire contract and strictly validates any returned Hosted Checkout URL.
     */
    public InvoiceResponse createInvoice(CreateInvoiceRequest request) {
        Objects.requireNonNull(request, "request");
        PaymosSigner.validateRouteForCredential(INVOICES_PATH, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("project_id", request.projectId());
        bodyMap.put("amount", request.amount());
        bodyMap.put("currency", request.currency());
        bodyMap.put("external_order_id", request.externalOrderId());
        if (request.network() != null) {
            bodyMap.put("network", request.network());
        }
        if (request.customerFeePercent() != null) {
            bodyMap.put("customer_fee_percent", request.customerFeePercent());
        }
        if (request.clientId() != null) {
            bodyMap.put("client_id", request.clientId());
        }
        if (request.products() != null) {
            List<Map<String, Object>> productMaps = new ArrayList<>(request.products().size());
            for (ProductLineItem item : request.products()) {
                Map<String, Object> pMap = new LinkedHashMap<>();
                pMap.put("title", item.title());
                if (item.description() != null) {
                    pMap.put("description", item.description());
                }
                pMap.put("quantity", item.quantity());
                pMap.put("unit_amount", item.unitAmount());
                productMaps.add(pMap);
            }
            bodyMap.put("products", productMaps);
        }

        String jsonBody = PaymosJson.stringify(bodyMap);
        HttpResult res = executeWithRetry("POST", INVOICES_PATH, jsonBody, true);
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/invoices");

        String invoiceId = PaymosJson.getString(parsed, "invoice_id");
        if (invoiceId == null || invoiceId.isBlank()) {
            throw new PaymosApiException("Paymos invoice response is missing invoice_id.", res.status(), false, null);
        }
        String safeInvoiceId;
        try {
            safeInvoiceId = PaymosCheckoutUrl.validateSafeIdentifier(invoiceId, "invoice_id");
        } catch (IllegalArgumentException ex) {
            throw new PaymosApiException("Paymos invoice response returned an invalid invoice_id.", res.status(), false, null);
        }

        // Fail closed if payment_url / checkout_url key exists with a non-String JSON value.
        String rawCheckoutUrl = extractStrictOptionalStringField(parsed, "payment_url", res.status());
        if (rawCheckoutUrl == null) {
            rawCheckoutUrl = extractStrictOptionalStringField(parsed, "checkout_url", res.status());
        }
        final String validatedCheckoutUrl;
        if (rawCheckoutUrl != null) {
            try {
                validatedCheckoutUrl = PaymosCheckoutUrl.validate(rawCheckoutUrl).toASCIIString();
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException(
                        "Paymos invoice response returned a non-allowlisted Hosted Checkout URL.",
                        res.status(),
                        false,
                        null
                );
            }
        } else {
            validatedCheckoutUrl = null;
        }

        String status = PaymosJson.getString(parsed, "status");
        return new InvoiceResponse(safeInvoiceId, status, validatedCheckoutUrl, parsed);
    }

    /**
     * Calls signed {@code POST /v1/invoices/{id}/cancel} with JSON body {@code {"reason": "..."}}.
     */
    public InvoiceResponse cancelInvoice(String invoiceId, String reason) {
        String safeId = PaymosCheckoutUrl.validateSafeIdentifier(invoiceId, "invoice_id");
        String validatedReason = validateCancelReason(reason);
        String path = INVOICES_PATH + "/" + PaymosCheckoutUrl.encodePathSegment(safeId) + "/cancel";
        PaymosSigner.validateRouteForCredential(path, keyMetadata);

        Map<String, Object> bodyMap = new LinkedHashMap<>();
        bodyMap.put("reason", validatedReason);
        String jsonBody = PaymosJson.stringify(bodyMap);

        HttpResult res = executeWithRetry("POST", path, jsonBody, true);
        if (res.body() == null || res.body().isBlank()) {
            return new InvoiceResponse(safeId, PaymosCanon.InvoiceStatus.CANCELLED.wireValue(), null, Map.of());
        }
        Map<String, Object> parsed = parseJsonObjectOrThrow(res.body(), "POST /v1/invoices/{id}/cancel");
        String returnedId = extractStrictOptionalStringField(parsed, "invoice_id", res.status());
        final String validatedReturnedId;
        if (returnedId != null) {
            try {
                validatedReturnedId = PaymosCheckoutUrl.validateSafeIdentifier(returnedId, "invoice_id");
            } catch (IllegalArgumentException ex) {
                throw new PaymosApiException(
                        "Paymos cancel response returned an invalid invoice_id.", res.status(), false, null);
            }
        } else {
            validatedReturnedId = safeId;
        }
        String status = PaymosJson.getString(parsed, "status");
        return new InvoiceResponse(validatedReturnedId, status, null, parsed);
    }

    /** Calls signed {@code GET /v1/balances}. Requires a Payout key ({@code rk_*}); refuses {@code pk_*}. */
    public Map<String, Object> getBalances() {
        PaymosSigner.validateRouteForCredential(BALANCES_PATH, keyMetadata);
        HttpResult res = executeWithRetry("GET", BALANCES_PATH, "", true);
        return parseJsonObjectOrThrow(res.body(), "GET /v1/balances");
    }

    /** Validates a required cancellation reason string. */
    public static String validateCancelReason(String reason) {
        if (reason == null
                || PaymosRedactor.containsControlChar(reason)
                || PaymosRedactor.containsUnpairedSurrogate(reason)) {
            throw new IllegalArgumentException(
                    "cancel reason is required without control characters or unpaired surrogates.");
        }
        String trimmed = reason.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_CANCEL_REASON_LENGTH) {
            throw new IllegalArgumentException(
                    "cancel reason must be between 1 and " + MAX_CANCEL_REASON_LENGTH + " characters.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)) {
            throw new IllegalArgumentException("cancel reason must not contain embedded credential prefixes.");
        }
        return trimmed;
    }

    private static String extractStrictOptionalStringField(Map<String, Object> map, String field, int status) {
        if (!map.containsKey(field)) {
            return null;
        }
        Object raw = map.get(field);
        if (raw == null) {
            return null;
        }
        if (raw instanceof String s) {
            return s;
        }
        throw new PaymosApiException(
                "Paymos API response returned non-string field '" + field + "'.", status, false, null);
    }

    private record HttpResult(int status, String body) {
    }

    private HttpResult executeWithRetry(String method, String path, String body, boolean signed) {
        if (signed) {
            PaymosSigner.validateRouteForCredential(path, keyMetadata);
        }
        boolean idempotentRead = "GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method);
        byte[] bodyBytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);

        int attempt = 0;
        while (true) {
            attempt++;
            try {
                HttpResponse<String> response = sendOnce(method, path, bodyBytes, signed);
                int status = response.statusCode();
                String respBody = response.body() == null ? "" : response.body();

                if (status >= 200 && status <= 299) {
                    return new HttpResult(status, respBody);
                }

                if (status >= 300 && status <= 399) {
                    throw new PaymosApiException(
                            "Paymos API rejected unexpected HTTP redirect (" + status + ").",
                            status,
                            false,
                            PaymosProblemDetails.localError(
                                    502,
                                    "bad_gateway",
                                    "Unexpected Redirect",
                                    "Paymos API client rejected an unexpected HTTP redirect."
                            )
                    );
                }

                boolean canRetryStatus = (status == 429) || (idempotentRead && status >= 500 && status <= 599);
                if (canRetryStatus && attempt <= maxRetries) {
                    sleepBackoff(attempt, response.headers().firstValue("Retry-After").orElse(null));
                    continue;
                }

                PaymosProblemDetails problem = PaymosProblemDetails.parseOrFallback(status, respBody, apiSecret, apiKey);
                String safeSummary = PaymosRedactor.redactAndTruncate(problem.toSafeSummary(), 400, apiSecret, apiKey);
                throw new PaymosApiException(safeSummary, status, canRetryStatus, problem);
            } catch (PaymosApiException ex) {
                if (ex.statusCode() == 0 && ex.isRetriable() && idempotentRead && attempt <= maxRetries) {
                    sleepBackoff(attempt, null);
                    continue;
                }
                throw ex;
            }
        }
    }

    private HttpResponse<String> sendOnce(String method, String path, byte[] bodyBytes, boolean signed) {
        URI targetUri = URI.create(baseUrl + path);
        HttpRequest.Builder builder = HttpRequest.newBuilder(targetUri)
                .timeout(timeout)
                .header("Accept", "application/json")
                .header("User-Agent", PaymosCanon.USER_AGENT);

        if (signed) {
            long ts = clock.instant().getEpochSecond();
            PaymosSigner.SignedRequest sr = PaymosSigner.signRequest(
                    apiKey, apiSecret, method, path, Map.of(), bodyBytes, ts);
            builder.header(PaymosCanon.AUTHORIZATION_HEADER, sr.authorization());
            builder.header(PaymosCanon.REQUEST_TIMESTAMP_HEADER, sr.timestamp());
        }

        if ("GET".equals(method)) {
            builder.GET();
        } else if ("POST".equals(method)) {
            if (bodyBytes.length > 0) {
                builder.header("Content-Type", "application/json; charset=utf-8");
                builder.POST(HttpRequest.BodyPublishers.ofByteArray(bodyBytes));
            } else {
                builder.POST(HttpRequest.BodyPublishers.noBody());
            }
        } else {
            throw new IllegalArgumentException("Unsupported HTTP method.");
        }

        HttpRequest request = builder.build();
        try {
            CompletableFuture<HttpResponse<String>> future =
                    httpClient.sendAsync(request, info -> new BoundedUtf8BodySubscriber(maxResponseBytes));
            try {
                return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (TimeoutException timeoutEx) {
                future.cancel(true);
                throw new PaymosApiException("Paymos API request timed out.", 0, true, null);
            } catch (InterruptedException interrupted) {
                future.cancel(true);
                Thread.currentThread().interrupt();
                throw new PaymosApiException("Paymos API request was interrupted.", 0, false, null);
            } catch (ExecutionException execEx) {
                Throwable cause = execEx.getCause();
                if (cause instanceof PayloadTooLargeException) {
                    throw new PaymosApiException("Paymos API response exceeded maximum allowed size.", 0, false, null);
                }
                if (cause instanceof InvalidUtf8Exception) {
                    throw new PaymosApiException("Paymos API response was not valid UTF-8.", 0, false, null);
                }
                if (cause instanceof HttpTimeoutException) {
                    throw new PaymosApiException("Paymos API request timed out.", 0, true, null);
                }
                if (cause instanceof SSLException) {
                    throw new PaymosApiException("Paymos API TLS handshake failed.", 0, false, null);
                }
                if (cause instanceof ConnectException) {
                    throw new PaymosApiException("Unable to connect to Paymos API.", 0, true, null);
                }
                throw new PaymosApiException("Paymos API transport request failed.", 0, true, null);
            }
        } catch (PaymosApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new PaymosApiException("Paymos API request failed.", 0, false, null);
        }
    }

    static long computeRetryDelayMs(long baseDelayMs, int attempt, String retryAfterHeader) {
        long delayMs = baseDelayMs * (1L << Math.min(Math.max(0, attempt - 1), 4));
        if (retryAfterHeader != null && !retryAfterHeader.isBlank()) {
            try {
                long retryAfterSec = Long.parseLong(retryAfterHeader.trim());
                if (retryAfterSec >= 0L) {
                    long clampedSec = Math.min(retryAfterSec, MAX_RETRY_AFTER_MS / 1000L);
                    delayMs = clampedSec * 1000L;
                }
            } catch (NumberFormatException ignored) {
                // Fall back to computed exponential backoff
            }
        }
        return Math.min(Math.max(0L, delayMs), MAX_RETRY_AFTER_MS);
    }

    private void sleepBackoff(int attempt, String retryAfterHeader) {
        long delayMs = computeRetryDelayMs(baseDelayMs, attempt, retryAfterHeader);
        if (delayMs <= 0L) {
            return;
        }
        try {
            Thread.sleep(delayMs);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new PaymosApiException("Paymos API retry backoff was interrupted.", 0, false, null);
        }
    }

    private Map<String, Object> parseJsonObjectOrThrow(String body, String operation) {
        if (body == null || body.isBlank()) {
            throw new PaymosApiException(operation + " returned an empty JSON response.", 200, false, null);
        }
        try {
            return PaymosJson.parseObject(body);
        } catch (PaymosJson.JsonException ex) {
            throw new PaymosApiException(operation + " returned invalid JSON.", 200, false, null);
        }
    }

    private static final class PayloadTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        PayloadTooLargeException() {
            super("Response exceeded maximum size limit.");
        }
    }

    private static final class InvalidUtf8Exception extends IOException {
        private static final long serialVersionUID = 1L;

        InvalidUtf8Exception() {
            super("Response is not valid UTF-8.");
        }
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new PayloadTooLargeException());
                    return;
                }
                byte[] chunk = new byte[remaining];
                buf.get(chunk);
                buffer.write(chunk, 0, remaining);
                totalBytes += remaining;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (result.isDone()) {
                return;
            }
            try {
                String text = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(buffer.toByteArray()))
                        .toString();
                result.complete(text);
            } catch (CharacterCodingException ex) {
                result.completeExceptionally(new InvalidUtf8Exception());
            }
        }
    }
}
