package io.paymos.connect;

import java.time.Duration;
import java.util.Map;
import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.config.ConfigDef.Importance;
import org.apache.kafka.common.config.ConfigDef.Type;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.common.config.types.Password;

/**
 * Configuration definition and validated settings for {@link PaymosInvoiceSinkConnector} and
 * {@link PaymosInvoiceSinkTask}.
 */
public final class PaymosInvoiceSinkConfig extends AbstractConfig {

    public static final String API_KEY_CONFIG = "paymos.api.key";
    public static final String API_SECRET_CONFIG = "paymos.api.secret";
    public static final String API_BASE_URL_CONFIG = "paymos.api.base.url";
    public static final String DEFAULT_API_BASE_URL = PaymosCanon.API_BASE_URL;

    public static final String PROJECT_ID_CONFIG = "paymos.project.id";
    public static final String CANCEL_DEFAULT_REASON_CONFIG = "paymos.cancel.default.reason";
    public static final String HTTP_TIMEOUT_MS_CONFIG = "paymos.http.timeout.ms";
    public static final int DEFAULT_HTTP_TIMEOUT_MS = 10_000;

    public static final String HTTP_MAX_RETRIES_CONFIG = "paymos.http.max.retries";
    public static final int DEFAULT_HTTP_MAX_RETRIES = PaymosApiClient.DEFAULT_MAX_RETRIES;

    public static final String VERIFY_SERVER_TIME_ON_START_CONFIG = "paymos.verify.server.time.on.start";

    public static final ConfigDef CONFIG_DEF = buildConfigDef();

    private final PaymosRedactor.KeyMetadata keyMetadata;

    public PaymosInvoiceSinkConfig(Map<String, ?> originals) {
        super(CONFIG_DEF, originals);
        try {
            this.keyMetadata = PaymosRedactor.validateCredentialPair(apiKey(), apiSecret());
        } catch (IllegalArgumentException ex) {
            throw new ConfigException(
                    API_SECRET_CONFIG,
                    "[hidden]",
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
            );
        }
    }

    private static ConfigDef buildConfigDef() {
        return new ConfigDef()
                .define(
                        API_KEY_CONFIG,
                        Type.STRING,
                        ConfigDef.NO_DEFAULT_VALUE,
                        new ApiKeyValidator(),
                        Importance.HIGH,
                        "Paymos Merchant API key (pk_live_* or pk_test_* for invoice operations; rk_live_* or rk_test_* for payout operations)."
                )
                .define(
                        API_SECRET_CONFIG,
                        Type.PASSWORD,
                        ConfigDef.NO_DEFAULT_VALUE,
                        new ApiSecretValidator(),
                        Importance.HIGH,
                        "Paymos Merchant API signing secret (sk_live_* or sk_test_* matching key environment). Stored as Kafka Connect Password."
                )
                .define(
                        API_BASE_URL_CONFIG,
                        Type.STRING,
                        DEFAULT_API_BASE_URL,
                        new ApiBaseUrlValidator(),
                        Importance.MEDIUM,
                        "Canonical Paymos Merchant API origin (strictly locked to https://api.paymos.io for both Live and Sandbox)."
                )
                .define(
                        PROJECT_ID_CONFIG,
                        Type.STRING,
                        "",
                        new OptionalProjectIdValidator(),
                        Importance.HIGH,
                        "Optional default prefixed Paymos project_id (prj_...) applied when create_invoice sink records omit project_id."
                )
                .define(
                        CANCEL_DEFAULT_REASON_CONFIG,
                        Type.STRING,
                        "",
                        new OptionalCancelReasonValidator(),
                        Importance.LOW,
                        "Optional default cancellation reason applied when cancel_invoice sink records omit reason."
                )
                .define(
                        HTTP_TIMEOUT_MS_CONFIG,
                        Type.INT,
                        DEFAULT_HTTP_TIMEOUT_MS,
                        ConfigDef.Range.between(1_000, 60_000),
                        Importance.LOW,
                        "Per-request and TCP connect HTTP timeout in milliseconds (1000..60000, default 10000)."
                )
                .define(
                        HTTP_MAX_RETRIES_CONFIG,
                        Type.INT,
                        DEFAULT_HTTP_MAX_RETRIES,
                        ConfigDef.Range.between(0, 5),
                        Importance.LOW,
                        "Maximum retries for HTTP 429 rate-limit responses and idempotent GET transport/5xx errors (0..5, default 2)."
                )
                .define(
                        VERIFY_SERVER_TIME_ON_START_CONFIG,
                        Type.BOOLEAN,
                        false,
                        Importance.LOW,
                        "When true, calls unsigned GET /v1/time during task startup to verify API reachability and server clock."
                );
    }

    public String apiKey() {
        return getString(API_KEY_CONFIG);
    }

    public String apiSecret() {
        Password pwd = getPassword(API_SECRET_CONFIG);
        return pwd == null ? null : pwd.value();
    }

    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    public String apiBaseUrl() {
        return PaymosCheckoutUrl.validateApiOrigin(getString(API_BASE_URL_CONFIG));
    }

    public String defaultProjectId() {
        String raw = getString(PROJECT_ID_CONFIG);
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    public String defaultCancelReason() {
        String raw = getString(CANCEL_DEFAULT_REASON_CONFIG);
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    public Duration httpTimeout() {
        return Duration.ofMillis(getInt(HTTP_TIMEOUT_MS_CONFIG));
    }

    public int httpMaxRetries() {
        return getInt(HTTP_MAX_RETRIES_CONFIG);
    }

    public boolean verifyServerTimeOnStart() {
        return getBoolean(VERIFY_SERVER_TIME_ON_START_CONFIG);
    }

    private static final class ApiKeyValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            if (!(value instanceof String key) || key.isEmpty()) {
                throw new ConfigException(name, null, "Paymos API key is required.");
            }
            try {
                PaymosRedactor.classifyApiKey(key);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name,
                        PaymosRedactor.maskKey(key),
                        "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_."
                );
            }
        }
    }

    private static final class ApiSecretValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            String raw = value instanceof Password pwd ? pwd.value() : (value instanceof String s ? s : null);
            if (raw == null || raw.isEmpty()) {
                throw new ConfigException(name, "[hidden]", "Paymos API signing secret is required.");
            }
            try {
                PaymosRedactor.validateApiSecret(raw);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name,
                        "[hidden]",
                        "API secret must use a strict lowercase prefix: sk_live_ or sk_test_ without whitespace or control characters."
                );
            }
        }
    }

    private static final class ApiBaseUrlValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            if (!(value instanceof String url)) {
                throw new ConfigException(name, null, "API base URL must be https://api.paymos.io.");
            }
            try {
                PaymosCheckoutUrl.validateApiOrigin(url);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name,
                        null,
                        "Paymos API origin is strictly locked to https://api.paymos.io (Production and Sandbox are selected by API key prefix)."
                );
            }
        }
    }

    private static final class OptionalProjectIdValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            if (value == null) {
                return;
            }
            if (!(value instanceof String str)) {
                throw new ConfigException(name, null, "project_id must be a string.");
            }
            if (str.isBlank()) {
                return;
            }
            try {
                PaymosCheckoutUrl.validateProjectId(str);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name, null, "project_id must be a prefixed Paymos project identifier (prj_...) without credential prefixes.");
            }
        }
    }

    private static final class OptionalCancelReasonValidator implements ConfigDef.Validator {
        @Override
        public void ensureValid(String name, Object value) {
            if (value == null) {
                return;
            }
            if (!(value instanceof String str)) {
                throw new ConfigException(name, null, "Cancel reason must be a string.");
            }
            if (str.isBlank()) {
                return;
            }
            try {
                PaymosApiClient.validateCancelReason(str);
            } catch (IllegalArgumentException ex) {
                throw new ConfigException(
                        name, null, "Cancel reason must be 1..500 characters without control characters or credential prefixes.");
            }
        }
    }
}
