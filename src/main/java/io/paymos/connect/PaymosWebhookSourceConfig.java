package io.paymos.connect;

import java.util.Map;
import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.config.ConfigDef.Importance;
import org.apache.kafka.common.config.ConfigDef.Type;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.common.config.types.Password;

/**
 * Configuration definition and validated settings for {@link PaymosWebhookSourceConnector} and
 * {@link PaymosWebhookSourceTask}.
 *
 * <p>Uses {@link Type#PASSWORD} for {@code paymos.webhook.secret} and
 * {@code paymos.webhook.previous.secret} so Kafka Connect never logs plaintext secrets.
 */
public final class PaymosWebhookSourceConfig extends AbstractConfig {

    public static final String TOPIC_CONFIG = "paymos.webhook.topic";
    public static final String DEFAULT_TOPIC = "paymos.webhooks";

    public static final String BIND_HOST_CONFIG = "paymos.webhook.bind.host";
    public static final String DEFAULT_BIND_HOST = "127.0.0.1";

    public static final String BIND_PORT_CONFIG = "paymos.webhook.bind.port";
    public static final int DEFAULT_BIND_PORT = 8088;

    public static final String PATH_CONFIG = "paymos.webhook.path";
    public static final String DEFAULT_PATH = "/webhooks/paymos";

    public static final String WEBHOOK_SECRET_CONFIG = "paymos.webhook.secret";
    public static final String WEBHOOK_PREVIOUS_SECRET_CONFIG = "paymos.webhook.previous.secret";

    public static final String TOLERANCE_SECONDS_CONFIG = "paymos.webhook.tolerance.seconds";
    public static final long DEFAULT_TOLERANCE_SECONDS = PaymosCanon.DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

    public static final String MAX_BODY_BYTES_CONFIG = "paymos.webhook.max.body.bytes";
    public static final int DEFAULT_MAX_BODY_BYTES = PaymosCanon.DEFAULT_WEBHOOK_MAX_BODY_BYTES;

    public static final String QUEUE_CAPACITY_CONFIG = "paymos.webhook.queue.capacity";
    public static final int DEFAULT_QUEUE_CAPACITY = 1024;

    public static final String POLL_BATCH_SIZE_CONFIG = "paymos.webhook.poll.batch.size";
    public static final int DEFAULT_POLL_BATCH_SIZE = 100;

    public static final String POLL_TIMEOUT_MS_CONFIG = "paymos.webhook.poll.timeout.ms";
    public static final int DEFAULT_POLL_TIMEOUT_MS = 250;

    public static final String READ_TIMEOUT_MS_CONFIG = "paymos.webhook.read.timeout.ms";
    public static final int DEFAULT_READ_TIMEOUT_MS = 5_000;

    public static final ConfigDef CONFIG_DEF = buildConfigDef();

    public PaymosWebhookSourceConfig(Map<String, ?> originals) {
        super(CONFIG_DEF, originals);
    }

    private static ConfigDef buildConfigDef() {
        return new ConfigDef()
                .define(
                        TOPIC_CONFIG,
                        Type.STRING,
                        DEFAULT_TOPIC,
                        new SafeTokenValidator("Kafka topic"),
                        Importance.HIGH,
                        "Target Kafka topic where verified Paymos webhook SourceRecords are published."
                )
                .define(
                        BIND_HOST_CONFIG,
                        Type.STRING,
                        DEFAULT_BIND_HOST,
                        new SafeTokenValidator("Bind host"),
                        Importance.HIGH,
                        "Local interface address for the embedded Paymos webhook HTTP listener (default 127.0.0.1)."
                )
                .define(
                        BIND_PORT_CONFIG,
                        Type.INT,
                        DEFAULT_BIND_PORT,
                        ConfigDef.Range.between(0, 65535),
                        Importance.HIGH,
                        "TCP port for the embedded Paymos webhook HTTP listener (default 8088; 0 selects an ephemeral port)."
                )
                .define(
                        PATH_CONFIG,
                        Type.STRING,
                        DEFAULT_PATH,
                        new WebhookPathValidator(),
                        Importance.HIGH,
                        "HTTP endpoint path accepting Paymos POST webhook deliveries (default /webhooks/paymos)."
                )
                .define(
                        WEBHOOK_SECRET_CONFIG,
                        Type.PASSWORD,
                        ConfigDef.NO_DEFAULT_VALUE,
                        new WebhookSecretValidator(true),
                        Importance.HIGH,
                        "Primary Paymos webhook signing secret (whsec_*). Stored as Kafka Connect Password."
                )
                .define(
                        WEBHOOK_PREVIOUS_SECRET_CONFIG,
                        Type.PASSWORD,
                        new Password(""),
                        new WebhookSecretValidator(false),
                        Importance.MEDIUM,
                        "Optional rotated previous Paymos webhook signing secret (whsec_*) accepted during secret rotation."
                )
                .define(
                        TOLERANCE_SECONDS_CONFIG,
                        Type.LONG,
                        DEFAULT_TOLERANCE_SECONDS,
                        ConfigDef.Range.between(
                                PaymosCanon.MIN_WEBHOOK_TOLERANCE_SECONDS,
                                PaymosCanon.MAX_WEBHOOK_TOLERANCE_SECONDS),
                        Importance.MEDIUM,
                        "Replay protection window in seconds (0..86400, default 300)."
                )
                .define(
                        MAX_BODY_BYTES_CONFIG,
                        Type.INT,
                        DEFAULT_MAX_BODY_BYTES,
                        ConfigDef.Range.between(1024, PaymosCanon.MAX_WEBHOOK_PAYLOAD_BYTES),
                        Importance.MEDIUM,
                        "Maximum raw HTTP webhook payload size in bytes (default 262144 = 256 KiB; larger payloads return HTTP 413)."
                )
                .define(
                        QUEUE_CAPACITY_CONFIG,
                        Type.INT,
                        DEFAULT_QUEUE_CAPACITY,
                        ConfigDef.Range.between(1, 100_000),
                        Importance.MEDIUM,
                        "Bounded in-memory ArrayBlockingQueue capacity (returns HTTP 503 RFC 9457 ProblemDetails when full)."
                )
                .define(
                        POLL_BATCH_SIZE_CONFIG,
                        Type.INT,
                        DEFAULT_POLL_BATCH_SIZE,
                        ConfigDef.Range.between(1, 10_000),
                        Importance.LOW,
                        "Maximum number of verified webhook records returned per poll() call."
                )
                .define(
                        POLL_TIMEOUT_MS_CONFIG,
                        Type.INT,
                        DEFAULT_POLL_TIMEOUT_MS,
                        ConfigDef.Range.between(10, 10_000),
                        Importance.LOW,
                        "Maximum wait time in milliseconds inside poll() when the queue is empty."
                )
                .define(
                        READ_TIMEOUT_MS_CONFIG,
                        Type.INT,
                        DEFAULT_READ_TIMEOUT_MS,
                        ConfigDef.Range.between(100, 60_000),
                        Importance.LOW,
                        "Per-request body read deadline in milliseconds to mitigate slow-body attacks (100..60000, default 5000)."
                );
    }

    public String topic() {
        return getString(TOPIC_CONFIG).trim();
    }

    public String bindHost() {
        return getString(BIND_HOST_CONFIG).trim();
    }

    public int bindPort() {
        return getInt(BIND_PORT_CONFIG);
    }

    public String webhookPath() {
        return getString(PATH_CONFIG).trim();
    }

    public String primarySecret() {
        Password pwd = getPassword(WEBHOOK_SECRET_CONFIG);
        return pwd == null ? null : pwd.value();
    }

    public String previousSecret() {
        Password pwd = getPassword(WEBHOOK_PREVIOUS_SECRET_CONFIG);
        if (pwd == null || pwd.value() == null || pwd.value().isEmpty()) {
            return null;
        }
        return pwd.value();
    }

    public long toleranceSeconds() {
        return getLong(TOLERANCE_SECONDS_CONFIG);
    }

    public int maxBodyBytes() {
        return getInt(MAX_BODY_BYTES_CONFIG);
    }

    public int queueCapacity() {
        return getInt(QUEUE_CAPACITY_CONFIG);
    }

    public int pollBatchSize() {
        return getInt(POLL_BATCH_SIZE_CONFIG);
    }

    public int pollTimeoutMs() {
        return getInt(POLL_TIMEOUT_MS_CONFIG);
    }

    public int readTimeoutMs() {
        return getInt(READ_TIMEOUT_MS_CONFIG);
    }

    private static final class SafeTokenValidator implements ConfigDef.Validator {
        private final String label;

        SafeTokenValidator(String label) {
            this.label = label;
        }

        @Override
        public void ensureValid(String name, Object value) {
            if (!(value instanceof String str) || str.isBlank()) {
                throw new ConfigException(name, null, label + " must be a non-blank string.");
            }
            if (PaymosRedactor.containsWhitespaceOrControl(str)
                    || PaymosRedactor.containsUnpairedSurrogate(str)) {
                throw new ConfigException(name, null, label + " must not contain whitespace or control characters.");
            }
        }
    }

    private static final class WebhookPathValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            if (!(value instanceof String path) || path.isBlank()) {
                throw new ConfigException(name, null, "Webhook path must be a non-blank path starting with '/'.");
            }
            try {
                PaymosCheckoutUrl.validateApiPath(path);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name, null, "Webhook path must start with '/' and contain only safe ASCII path segments.");
            }
        }
    }

    private static final class WebhookSecretValidator implements ConfigDef.Validator {
        private final boolean required;

        WebhookSecretValidator(boolean required) {
            this.required = required;
        }

        @Override
        public void ensureValid(String name, Object value) {
            String raw = extractPasswordValue(value);
            if (raw == null || raw.isEmpty()) {
                if (required) {
                    throw new ConfigException(name, "[hidden]", "Webhook signing secret (whsec_*) is required.");
                }
                return;
            }
            if (!PaymosWebhookVerifier.isValidSecret(raw)) {
                throw new ConfigException(
                        name,
                        "[hidden]",
                        "Webhook signing secret must start with strict lowercase whsec_ and contain printable non-whitespace ASCII."
                );
            }
        }

        private static String extractPasswordValue(Object value) {
            if (value instanceof Password pwd) {
                return pwd.value();
            }
            if (value instanceof String s) {
                return s;
            }
            return null;
        }
    }
}
