package io.paymos.connect;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.kafka.connect.data.Schema;
import org.apache.kafka.connect.data.SchemaBuilder;
import org.apache.kafka.connect.data.Struct;
import org.apache.kafka.connect.errors.ConnectException;
import org.apache.kafka.connect.header.ConnectHeaders;
import org.apache.kafka.connect.source.SourceRecord;
import org.apache.kafka.connect.source.SourceTask;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Apache Kafka Connect {@link SourceTask} hosting a hardened embedded {@link HttpServer} webhook
 * receiver for Paymos deliveries.
 */
public final class PaymosWebhookSourceTask extends SourceTask {

    private static final Logger LOG = LoggerFactory.getLogger(PaymosWebhookSourceTask.class);
    private static final AtomicInteger WORKER_THREAD_SEQ = new AtomicInteger(1);

    static final int HTTP_CORE_THREADS = 4;
    static final int HTTP_MAX_THREADS = 16;
    static final int HTTP_WORK_QUEUE_CAPACITY = 64;
    static final int MAX_HEADER_COUNT = 64;
    static final int MAX_TOTAL_HEADER_BYTES = 16 * 1024;
    static final int MAX_DEDUP_ENTRIES = 10_000;

    /** Strongly-typed Kafka Connect value schema for verified Paymos webhook events. */
    public static final Schema WEBHOOK_EVENT_SCHEMA = SchemaBuilder.struct()
            .name("io.paymos.connect.WebhookEvent")
            .version(1)
            .field("event_id", Schema.STRING_SCHEMA)
            .field("event_type", Schema.STRING_SCHEMA)
            .field("occurred_at", Schema.INT64_SCHEMA)
            .field("invoice_id", Schema.OPTIONAL_STRING_SCHEMA)
            .field("status", Schema.OPTIONAL_STRING_SCHEMA)
            .field("currency", Schema.OPTIONAL_STRING_SCHEMA)
            .field("amount", Schema.OPTIONAL_STRING_SCHEMA)
            .field("network", Schema.OPTIONAL_STRING_SCHEMA)
            .field("raw_payload", Schema.STRING_SCHEMA)
            .build();

    private final Clock clock;
    private final AtomicLong sequenceCounter = new AtomicLong(0L);
    private final AtomicInteger activeRequests = new AtomicInteger(0);
    private final Object dedupLock = new Object();

    private volatile PaymosWebhookSourceConfig config;
    private volatile ArrayBlockingQueue<QueuedWebhook> queue;
    private volatile HttpServer httpServer;
    private volatile ThreadPoolExecutor httpExecutor;
    private volatile ScheduledExecutorService readWatchdog;
    private volatile String[] activeSecrets;
    private volatile EventDedupCache dedupCache;

    /** Default no-arg constructor used by Apache Kafka Connect. */
    public PaymosWebhookSourceTask() {
        this(Clock.systemUTC());
    }

    /** Package-private constructor allowing deterministic clock injection in tests. */
    PaymosWebhookSourceTask(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    private record QueuedWebhook(
            long signatureTimestamp,
            long sequence,
            String eventId,
            String eventType,
            long occurredAt,
            String invoiceId,
            String status,
            String currency,
            String amount,
            String network,
            String rawPayload
    ) {
    }

    private static final class DigestKey {
        private final byte[] digest;
        private final int hashCode;

        DigestKey(byte[] digest) {
            this.digest = digest;
            this.hashCode = Arrays.hashCode(digest);
        }

        static DigestKey ofEventId(String eventId) {
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256")
                        .digest(eventId.getBytes(StandardCharsets.UTF_8));
                return new DigestKey(hash);
            } catch (NoSuchAlgorithmException ex) {
                throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
            }
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof DigestKey other && Arrays.equals(this.digest, other.digest);
        }

        @Override
        public int hashCode() {
            return hashCode;
        }
    }

    private static final class EventDedupCache extends LinkedHashMap<DigestKey, Long> {
        private static final long serialVersionUID = 1L;
        private final int maxEntries;

        EventDedupCache(int maxEntries) {
            super(Math.min(maxEntries, 256), 0.75f, true);
            this.maxEntries = maxEntries;
        }

        @Override
        protected boolean removeEldestEntry(Map.Entry<DigestKey, Long> eldest) {
            return size() > maxEntries;
        }

        boolean isDuplicate(DigestKey key, long nowSeconds) {
            Long expiresAt = get(key);
            if (expiresAt == null) {
                return false;
            }
            if (expiresAt < nowSeconds) {
                remove(key);
                return false;
            }
            return true;
        }

        void record(DigestKey key, long nowSeconds, long ttlSeconds) {
            long effectiveTtl = Math.max(1L, ttlSeconds);
            long expiresAt = (Long.MAX_VALUE - effectiveTtl < nowSeconds)
                    ? Long.MAX_VALUE
                    : nowSeconds + effectiveTtl;
            put(key, expiresAt);
        }
    }

    @Override
    public String version() {
        return PaymosCanon.CONNECTOR_VERSION;
    }

    @Override
    public void start(Map<String, String> props) {
        PaymosWebhookSourceConfig cfg = new PaymosWebhookSourceConfig(props);
        ArrayBlockingQueue<QueuedWebhook> q = new ArrayBlockingQueue<>(cfg.queueCapacity());
        String primary = cfg.primarySecret();
        String previous = cfg.previousSecret();
        String[] secrets = previous == null ? new String[]{primary} : new String[]{primary, previous};

        ThreadFactory workerFactory = runnable -> {
            Thread t = new Thread(runnable, "paymos-webhook-http-" + WORKER_THREAD_SEQ.getAndIncrement());
            t.setDaemon(true);
            return t;
        };
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                HTTP_CORE_THREADS,
                HTTP_MAX_THREADS,
                30L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(HTTP_WORK_QUEUE_CAPACITY),
                workerFactory,
                (runnable, pool) -> {
                    LOG.warn("Paymos webhook HTTP worker queue saturated; rejecting incoming request.");
                    throw new RejectedExecutionException("Paymos webhook HTTP worker queue saturated.");
                }
        );
        ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread t = new Thread(runnable, "paymos-webhook-read-watchdog-" + WORKER_THREAD_SEQ.getAndIncrement());
            t.setDaemon(true);
            return t;
        });

        HttpServer server = null;
        try {
            InetSocketAddress bindAddr = new InetSocketAddress(cfg.bindHost(), cfg.bindPort());
            server = HttpServer.create(bindAddr, 128);
            server.setExecutor(executor);
            server.createContext("/", this::handleExchange);

            this.config = cfg;
            this.queue = q;
            this.activeSecrets = secrets;
            this.dedupCache = new EventDedupCache(MAX_DEDUP_ENTRIES);
            this.httpExecutor = executor;
            this.readWatchdog = watchdog;
            this.httpServer = server;

            server.start();
            LOG.info(
                    "Paymos webhook source task started on http://{}:{}{} -> topic '{}'",
                    cfg.bindHost(),
                    server.getAddress().getPort(),
                    cfg.webhookPath(),
                    cfg.topic()
            );
        } catch (IOException | RuntimeException ex) {
            if (server != null) {
                server.stop(0);
            }
            shutdownExecutor(executor);
            shutdownExecutor(watchdog);
            this.httpServer = null;
            this.httpExecutor = null;
            this.readWatchdog = null;
            this.activeSecrets = null;
            this.dedupCache = null;
            this.queue = null;
            this.config = null;
            throw new ConnectException("Failed to bind Paymos webhook HTTP listener on configured address.");
        }
    }

    @Override
    public List<SourceRecord> poll() throws InterruptedException {
        ArrayBlockingQueue<QueuedWebhook> localQueue = this.queue;
        PaymosWebhookSourceConfig localConfig = this.config;
        if (localQueue == null || localConfig == null) {
            return Collections.emptyList();
        }

        QueuedWebhook first = localQueue.poll(localConfig.pollTimeoutMs(), TimeUnit.MILLISECONDS);
        if (first == null) {
            return Collections.emptyList();
        }

        int batchSize = localConfig.pollBatchSize();
        List<QueuedWebhook> batch = new ArrayList<>(Math.min(batchSize, localQueue.size() + 1));
        batch.add(first);
        if (batchSize > 1) {
            localQueue.drainTo(batch, batchSize - 1);
        }

        batch.sort(Comparator.comparingLong(QueuedWebhook::signatureTimestamp)
                .thenComparingLong(QueuedWebhook::sequence));

        Map<String, String> sourcePartition = Map.of(
                "source", "paymos-webhook",
                "path", localConfig.webhookPath()
        );

        List<SourceRecord> records = new ArrayList<>(batch.size());
        for (QueuedWebhook item : batch) {
            Struct value = new Struct(WEBHOOK_EVENT_SCHEMA)
                    .put("event_id", item.eventId())
                    .put("event_type", item.eventType())
                    .put("occurred_at", item.occurredAt())
                    .put("invoice_id", item.invoiceId())
                    .put("status", item.status())
                    .put("currency", item.currency())
                    .put("amount", item.amount())
                    .put("network", item.network())
                    .put("raw_payload", item.rawPayload());

            Map<String, Object> sourceOffset = new LinkedHashMap<>();
            sourceOffset.put("event_id", item.eventId());
            sourceOffset.put("t", item.signatureTimestamp());
            sourceOffset.put("occurred_at", item.occurredAt());

            ConnectHeaders headers = new ConnectHeaders();
            headers.addString("paymos.event_id", item.eventId());
            headers.addString("paymos.event_type", item.eventType());
            headers.addLong("paymos.signature_timestamp", item.signatureTimestamp());

            records.add(new SourceRecord(
                    sourcePartition,
                    sourceOffset,
                    localConfig.topic(),
                    null,
                    Schema.STRING_SCHEMA,
                    item.eventId(),
                    WEBHOOK_EVENT_SCHEMA,
                    value,
                    item.occurredAt() * 1000L,
                    headers
            ));
        }
        return records;
    }

    @Override
    public void stop() {
        HttpServer server = this.httpServer;
        this.httpServer = null;
        if (server != null) {
            server.stop(1);
        }
        ThreadPoolExecutor executor = this.httpExecutor;
        this.httpExecutor = null;
        shutdownExecutor(executor);

        ScheduledExecutorService watchdog = this.readWatchdog;
        this.readWatchdog = null;
        shutdownExecutor(watchdog);

        this.activeSecrets = null;
        this.dedupCache = null;
        this.queue = null;
        this.config = null;
        LOG.info("Paymos webhook source task stopped.");
    }

    int listeningPort() {
        HttpServer server = this.httpServer;
        if (server == null) {
            throw new IllegalStateException("Webhook HTTP server is not running.");
        }
        return server.getAddress().getPort();
    }

    ThreadPoolExecutor httpExecutor() {
        return this.httpExecutor;
    }

    private void handleExchange(HttpExchange exchange) {
        PaymosWebhookSourceConfig localConfig = this.config;
        String[] localSecrets = this.activeSecrets;
        ArrayBlockingQueue<QueuedWebhook> localQueue = this.queue;
        EventDedupCache localDedup = this.dedupCache;
        ScheduledExecutorService localWatchdog = this.readWatchdog;

        int concurrent = activeRequests.incrementAndGet();
        try (exchange) {
            if (localConfig == null || localQueue == null || localDedup == null) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503, "unavailable", "Service Unavailable", "Webhook listener is shutting down."),
                        Map.of("Retry-After", "5")
                );
                return;
            }
            if (concurrent > HTTP_MAX_THREADS) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Webhook listener concurrency limit reached; please retry delivery later.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            }

            if (!withinHeaderBounds(exchange.getRequestHeaders())) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                431,
                                "request_header_fields_too_large",
                                "Request Header Fields Too Large",
                                "Request headers exceed maximum allowed count or byte limit.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            String rawPath = exchange.getRequestURI() == null ? null : exchange.getRequestURI().getRawPath();
            if (!localConfig.webhookPath().equals(rawPath)) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                404, "not_found", "Not Found", "Webhook endpoint not found.", localSecrets),
                        null
                );
                return;
            }

            if (!"POST".equals(exchange.getRequestMethod())) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                405,
                                "method_not_allowed",
                                "Method Not Allowed",
                                "Only HTTP POST deliveries are permitted on this webhook endpoint.",
                                localSecrets
                        ),
                        Map.of("Allow", "POST")
                );
                return;
            }

            int maxBodyBytes = localConfig.maxBodyBytes();
            String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
            if (contentLengthHeader != null) {
                try {
                    long declaredLength = Long.parseLong(contentLengthHeader.trim());
                    if (declaredLength < 0L) {
                        sendProblem(
                                exchange,
                                PaymosProblemDetails.localError(
                                        400, "validation", "Bad Request", "Invalid Content-Length header.", localSecrets),
                                null
                        );
                        return;
                    }
                    if (declaredLength > maxBodyBytes) {
                        sendProblem(
                                exchange,
                                PaymosProblemDetails.localError(
                                        413,
                                        "payload_too_large",
                                        "Payload Too Large",
                                        "Webhook request body exceeds the configured byte limit.",
                                        localSecrets
                                ),
                                null
                        );
                        return;
                    }
                } catch (NumberFormatException ex) {
                    sendProblem(
                            exchange,
                            PaymosProblemDetails.localError(
                                    400, "validation", "Bad Request", "Malformed Content-Length header.", localSecrets),
                            null
                    );
                    return;
                }
            }

            BodyReadOutcome bodyRead = readBoundedBodyWithDeadline(
                    exchange, maxBodyBytes, localConfig.readTimeoutMs(), localWatchdog, localSecrets);
            if (bodyRead.timedOut()) {
                // Watchdog already sent HTTP 408 RFC 9457 ProblemDetails and closed the exchange.
                return;
            }
            if (bodyRead.tooLarge()) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                413,
                                "payload_too_large",
                                "Payload Too Large",
                                "Webhook request body exceeds the configured byte limit.",
                                localSecrets
                        ),
                        null
                );
                return;
            }
            byte[] rawBody = bodyRead.bytes();

            long nowSeconds = clock.instant().getEpochSecond();
            PaymosWebhookVerifier.VerificationResult check = PaymosWebhookVerifier.verifyMultiHeaders(
                    localConfig.primarySecret(),
                    localConfig.previousSecret(),
                    exchange.getRequestHeaders(),
                    rawBody,
                    nowSeconds,
                    localConfig.toleranceSeconds(),
                    maxBodyBytes
            );

            if (!check.valid()) {
                PaymosWebhookVerifier.FailureReason failure = check.reason();
                sendProblem(exchange, mapVerificationFailure(failure, localSecrets), null);
                return;
            }

            PaymosWebhookVerifier.ParsedEvent event = check.event();
            if (event == null) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "invalid_webhook_payload",
                                "Bad Request",
                                "Webhook signature verified, but the JSON event envelope is invalid.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            if (!PaymosCanon.isWebhookEventType(event.eventType())) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                400,
                                "unsupported_event_type",
                                "Bad Request",
                                "Webhook event_type is not a canonical Paymos webhook event.",
                                localSecrets
                        ),
                        null
                );
                return;
            }

            String rawPayloadUtf8 = new String(rawBody, StandardCharsets.UTF_8);
            if (rawPayloadUtf8.startsWith("\uFEFF")) {
                rawPayloadUtf8 = rawPayloadUtf8.substring(1);
            }
            String safeRawPayload = PaymosRedactor.redactSecrets(rawPayloadUtf8, localSecrets);

            Map<String, Object> data = event.data();
            Map<String, Object> payment = PaymosJson.getObject(data, "payment");
            Map<String, Object> order = PaymosJson.getObject(data, "order");

            String invoiceId = sanitizeOptionalField(firstNonBlank(PaymosJson.getString(data, "invoice_id")), localSecrets);
            String status = sanitizeOptionalField(firstNonBlank(PaymosJson.getString(data, "status")), localSecrets);
            String currency = sanitizeOptionalField(
                    firstNonBlank(
                            PaymosJson.getString(data, "currency"),
                            PaymosJson.getString(payment, "currency"),
                            PaymosJson.getString(order, "currency")
                    ),
                    localSecrets
            );
            String amount = sanitizeOptionalField(
                    firstNonBlank(
                            PaymosJson.getString(data, "amount"),
                            PaymosJson.getString(payment, "expected"),
                            PaymosJson.getString(data, "gross"),
                            PaymosJson.getString(order, "amount")
                    ),
                    localSecrets
            );
            String network = sanitizeOptionalField(
                    firstNonBlank(
                            PaymosJson.getString(data, "network"),
                            PaymosJson.getString(payment, "network")
                    ),
                    localSecrets
            );

            DigestKey dedupKey = DigestKey.ofEventId(event.eventId());
            boolean isDuplicate;
            boolean enqueued = false;
            synchronized (dedupLock) {
                isDuplicate = localDedup.isDuplicate(dedupKey, nowSeconds);
                if (!isDuplicate) {
                    QueuedWebhook queued = new QueuedWebhook(
                            check.timestamp(),
                            sequenceCounter.incrementAndGet(),
                            event.eventId(),
                            event.eventType(),
                            event.occurredAt(),
                            invoiceId,
                            status,
                            currency,
                            amount,
                            network,
                            safeRawPayload
                    );
                    enqueued = localQueue.offer(queued);
                    if (enqueued) {
                        localDedup.record(dedupKey, nowSeconds, localConfig.toleranceSeconds());
                    }
                }
            }

            if (isDuplicate) {
                Map<String, Object> dupAck = new LinkedHashMap<>();
                dupAck.put("received", true);
                dupAck.put("duplicate", true);
                dupAck.put("event_id", event.eventId());
                sendJsonAck(exchange, dupAck);
                return;
            }

            if (!enqueued) {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                503,
                                "unavailable",
                                "Service Unavailable",
                                "Webhook ingestion queue is full; please retry delivery later.",
                                localSecrets
                        ),
                        Map.of("Retry-After", "5")
                );
                return;
            }

            Map<String, Object> ack = new LinkedHashMap<>();
            ack.put("received", true);
            ack.put("event_id", event.eventId());
            sendJsonAck(exchange, ack);
        } catch (IOException | RuntimeException ex) {
            LOG.warn("Paymos webhook HTTP request processing failed.");
            try {
                sendProblem(
                        exchange,
                        PaymosProblemDetails.localError(
                                500, "server", "Server Error", "Unable to process webhook request.", localSecrets),
                        null
                );
            } catch (IOException ignored) {
                // Connection closed before response could be flushed
            }
        } finally {
            activeRequests.decrementAndGet();
        }
    }

    private static boolean withinHeaderBounds(Headers headers) {
        if (headers == null) {
            return true;
        }
        int count = 0;
        int totalBytes = 0;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String key = entry.getKey();
            int keyBytes = key == null ? 0 : key.getBytes(StandardCharsets.UTF_8).length;
            List<String> values = entry.getValue();
            if (values == null || values.isEmpty()) {
                count++;
                totalBytes += keyBytes + 4;
                if (count > MAX_HEADER_COUNT || totalBytes > MAX_TOTAL_HEADER_BYTES) {
                    return false;
                }
                continue;
            }
            for (String v : values) {
                count++;
                int valBytes = v == null ? 0 : v.getBytes(StandardCharsets.UTF_8).length;
                totalBytes += keyBytes + valBytes + 4;
                if (count > MAX_HEADER_COUNT || totalBytes > MAX_TOTAL_HEADER_BYTES) {
                    return false;
                }
            }
        }
        return true;
    }

    private record BodyReadOutcome(byte[] bytes, boolean tooLarge, boolean timedOut) {
    }

    private static BodyReadOutcome readBoundedBodyWithDeadline(
            HttpExchange exchange,
            int maxBytes,
            int readTimeoutMs,
            ScheduledExecutorService watchdog,
            String[] localSecrets
    ) throws IOException {
        Thread workerThread = Thread.currentThread();
        final Object ioLock = new Object();
        final boolean[] readActive = {true};
        final boolean[] timedOut = {false};
        ScheduledFuture<?> timeoutTask = null;
        if (watchdog != null && !watchdog.isShutdown()) {
            timeoutTask = watchdog.schedule(() -> {
                synchronized (ioLock) {
                    if (!readActive[0]) {
                        return;
                    }
                    readActive[0] = false;
                    timedOut[0] = true;
                    try {
                        sendProblemFlushOnly(
                                exchange,
                                PaymosProblemDetails.localError(
                                        408,
                                        "request_timeout",
                                        "Request Timeout",
                                        "Webhook request body read exceeded deadline.",
                                        localSecrets
                                )
                        );
                    } catch (IOException | RuntimeException ignored) {
                        // Best-effort 408 response before forcing socket read abort
                    } finally {
                        // Interrupt blocked SocketChannel.read() while holding ioLock so worker
                        // finally cannot clear the interrupt flag or close exchange concurrently.
                        workerThread.interrupt();
                    }
                }
            }, readTimeoutMs, TimeUnit.MILLISECONDS);
        }

        InputStream in = exchange.getRequestBody();
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(readTimeoutMs);
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 4096));
        byte[] buf = new byte[4096];
        int total = 0;
        try {
            int n;
            while ((n = in.read(buf)) != -1) {
                if (System.nanoTime() > deadlineNanos) {
                    boolean sendHere = false;
                    synchronized (ioLock) {
                        if (readActive[0]) {
                            readActive[0] = false;
                            timedOut[0] = true;
                            sendHere = true;
                        }
                    }
                    if (sendHere) {
                        sendProblemFlushOnly(
                                exchange,
                                PaymosProblemDetails.localError(
                                        408,
                                        "request_timeout",
                                        "Request Timeout",
                                        "Webhook request body read exceeded deadline.",
                                        localSecrets
                                )
                        );
                    }
                    return new BodyReadOutcome(null, false, true);
                }
                if (n == 0) {
                    continue;
                }
                if (total + n > maxBytes) {
                    synchronized (ioLock) {
                        if (!readActive[0]) {
                            return new BodyReadOutcome(null, false, true);
                        }
                        readActive[0] = false;
                    }
                    return new BodyReadOutcome(null, true, false);
                }
                out.write(buf, 0, n);
                total += n;
            }
            synchronized (ioLock) {
                if (!readActive[0]) {
                    return new BodyReadOutcome(null, false, true);
                }
                readActive[0] = false;
            }
            return new BodyReadOutcome(out.toByteArray(), false, false);
        } catch (IOException ex) {
            boolean wasTimedOut;
            synchronized (ioLock) {
                readActive[0] = false;
                wasTimedOut = timedOut[0];
            }
            if (wasTimedOut) {
                return new BodyReadOutcome(null, false, true);
            }
            throw ex;
        } finally {
            if (timeoutTask != null) {
                timeoutTask.cancel(false);
            }
            boolean clearInterrupt;
            synchronized (ioLock) {
                readActive[0] = false;
                clearInterrupt = timedOut[0];
            }
            if (clearInterrupt) {
                Thread.interrupted();
            }
        }
    }

    private static PaymosProblemDetails mapVerificationFailure(
            PaymosWebhookVerifier.FailureReason reason,
            String[] localSecrets
    ) {
        if (reason == null) {
            return PaymosProblemDetails.localError(
                    401, "authentication", "Authentication Failed", "Webhook signature verification failed.", localSecrets);
        }
        return switch (reason) {
            case PAYLOAD_TOO_LARGE -> PaymosProblemDetails.localError(
                    413,
                    "payload_too_large",
                    "Payload Too Large",
                    "Webhook request body exceeds the configured byte limit.",
                    localSecrets
            );
            case FORBIDDEN_HEADER_ALIAS -> PaymosProblemDetails.localError(
                    401,
                    "forbidden_signature_header",
                    "Authentication Failed",
                    "Only the canonical X-Webhook-Signature header is permitted.",
                    localSecrets
            );
            case MALFORMED_HEADER -> PaymosProblemDetails.localError(
                    401,
                    "invalid_signature_header",
                    "Authentication Failed",
                    "Missing or malformed X-Webhook-Signature header.",
                    localSecrets
            );
            case TIMESTAMP_SKEW -> PaymosProblemDetails.localError(
                    401,
                    "timestamp_out_of_range",
                    "Authentication Failed",
                    "Webhook signature timestamp is outside the configured replay tolerance window.",
                    localSecrets
            );
            case SIGNATURE_MISMATCH -> PaymosProblemDetails.localError(
                    401,
                    "invalid_signature",
                    "Authentication Failed",
                    "Webhook HMAC-SHA256 signature verification failed.",
                    localSecrets
            );
            case INVALID_ENVELOPE, INVALID_PAYLOAD -> PaymosProblemDetails.localError(
                    400,
                    "invalid_webhook_payload",
                    "Bad Request",
                    "Webhook payload is missing or not a valid Paymos event envelope.",
                    localSecrets
            );
            default -> PaymosProblemDetails.localError(
                    500,
                    "server",
                    "Server Error",
                    "Webhook verification configuration error.",
                    localSecrets
            );
        };
    }

    private static void sendJsonAck(HttpExchange exchange, Map<String, Object> ack) throws IOException {
        byte[] responseBytes = PaymosJson.stringify(ack).getBytes(StandardCharsets.UTF_8);
        Headers respHeaders = exchange.getResponseHeaders();
        respHeaders.set("Content-Type", "application/json; charset=utf-8");
        respHeaders.set("X-Content-Type-Options", PaymosProblemDetails.HEADER_X_CONTENT_TYPE_OPTIONS_VALUE);
        respHeaders.set("Cache-Control", PaymosProblemDetails.HEADER_CACHE_CONTROL_VALUE);
        exchange.sendResponseHeaders(200, responseBytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(responseBytes);
        }
    }

    private static void sendProblem(
            HttpExchange exchange,
            PaymosProblemDetails problem,
            Map<String, String> extraHeaders
    ) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        for (Map.Entry<String, String> entry : PaymosProblemDetails.responseHeaders().entrySet()) {
            headers.set(entry.getKey(), entry.getValue());
        }
        int status = problem.status();
        if (status == 400 || status == 408 || status == 413 || status == 431 || status >= 500) {
            headers.set("Connection", "close");
        }
        if (extraHeaders != null) {
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                headers.set(entry.getKey(), entry.getValue());
            }
        }
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(status, -1L);
            return;
        }
        byte[] body = problem.toJson().getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    /** Writes and flushes a ProblemDetails response without closing OutputStream (used by watchdog before channel interrupt). */
    private static void sendProblemFlushOnly(
            HttpExchange exchange,
            PaymosProblemDetails problem
    ) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        for (Map.Entry<String, String> entry : PaymosProblemDetails.responseHeaders().entrySet()) {
            headers.set(entry.getKey(), entry.getValue());
        }
        headers.set("Connection", "close");
        byte[] body = problem.toJson().getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(problem.status(), body.length);
        OutputStream out = exchange.getResponseBody();
        out.write(body);
        out.flush();
    }

    private static void shutdownExecutor(ExecutorService executor) {
        if (executor != null) {
            executor.shutdownNow();
            try {
                executor.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static String sanitizeOptionalField(String raw, String[] localSecrets) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String sanitized = PaymosRedactor.sanitizeForDisplay(raw, localSecrets);
        return sanitized.isEmpty() ? null : sanitized;
    }

    private static String firstNonBlank(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank()) {
                return c;
            }
        }
        return null;
    }
}
