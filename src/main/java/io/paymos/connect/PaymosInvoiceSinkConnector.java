package io.paymos.connect;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.kafka.common.config.Config;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.common.config.ConfigValue;
import org.apache.kafka.connect.connector.Task;
import org.apache.kafka.connect.sink.SinkConnector;

/**
 * Apache Kafka Connect {@link SinkConnector} consuming invoice command records from Kafka topics
 * and invoking the Paymos Merchant API v1 ({@code https://api.paymos.io}) with canonical
 * HMAC-SHA256 request signing.
 */
public final class PaymosInvoiceSinkConnector extends SinkConnector {

    private volatile Map<String, String> configProps;

    @Override
    public String version() {
        return PaymosCanon.CONNECTOR_VERSION;
    }

    @Override
    public void start(Map<String, String> props) {
        if (props == null) {
            throw new ConfigException("Connector configuration map must not be null.");
        }
        PaymosInvoiceSinkConfig cfg = new PaymosInvoiceSinkConfig(props);
        if (cfg.keyMetadata().role() != PaymosRedactor.KeyRole.PAYMENT) {
            throw new ConfigException(
                    PaymosInvoiceSinkConfig.API_KEY_CONFIG,
                    cfg.keyMetadata().maskedKey(),
                    "PaymosInvoiceSinkConnector requires a Payment API key (pk_live_* or pk_test_*)."
            );
        }
        this.configProps = Collections.unmodifiableMap(new HashMap<>(props));
    }

    @Override
    public Class<? extends Task> taskClass() {
        return PaymosInvoiceSinkTask.class;
    }

    @Override
    public List<Map<String, String>> taskConfigs(int maxTasks) {
        if (maxTasks < 1 || configProps == null) {
            return Collections.emptyList();
        }
        List<Map<String, String>> configs = new ArrayList<>(maxTasks);
        for (int i = 0; i < maxTasks; i++) {
            configs.add(configProps);
        }
        return configs;
    }

    @Override
    public void stop() {
        this.configProps = null;
    }

    @Override
    public ConfigDef config() {
        return PaymosInvoiceSinkConfig.CONFIG_DEF;
    }

    @Override
    public Config validate(Map<String, String> connectorConfigs) {
        Config config = super.validate(connectorConfigs);
        ConfigValue apiKeyVal = findValue(config, PaymosInvoiceSinkConfig.API_KEY_CONFIG);
        ConfigValue apiSecretVal = findValue(config, PaymosInvoiceSinkConfig.API_SECRET_CONFIG);

        if (apiKeyVal != null && apiSecretVal != null
                && apiKeyVal.errorMessages().isEmpty()
                && apiSecretVal.errorMessages().isEmpty()) {
            String rawKey = connectorConfigs == null ? null : connectorConfigs.get(PaymosInvoiceSinkConfig.API_KEY_CONFIG);
            String rawSecret = connectorConfigs == null ? null : connectorConfigs.get(PaymosInvoiceSinkConfig.API_SECRET_CONFIG);
            if (rawKey != null && rawSecret != null) {
                try {
                    PaymosRedactor.KeyMetadata meta = PaymosRedactor.validateCredentialPair(rawKey, rawSecret);
                    if (meta.role() != PaymosRedactor.KeyRole.PAYMENT) {
                        apiKeyVal.addErrorMessage(
                                "PaymosInvoiceSinkConnector requires a Payment API key (pk_live_* or pk_test_*).");
                    }
                } catch (IllegalArgumentException ex) {
                    apiSecretVal.addErrorMessage(
                            "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
                }
            }
        }
        return config;
    }

    private static ConfigValue findValue(Config config, String name) {
        for (ConfigValue cv : config.configValues()) {
            if (name.equals(cv.name())) {
                return cv;
            }
        }
        return null;
    }
}
