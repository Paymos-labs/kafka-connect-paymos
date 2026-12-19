package io.paymos.connect;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.connect.connector.Task;
import org.apache.kafka.connect.source.SourceConnector;

/**
 * Apache Kafka Connect {@link SourceConnector} receiving Paymos webhooks over an embedded HTTP
 * listener, verifying {@code X-Webhook-Signature} in constant time, and emitting strongly-typed
 * {@link org.apache.kafka.connect.source.SourceRecord} events to Kafka.
 */
public final class PaymosWebhookSourceConnector extends SourceConnector {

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
        new PaymosWebhookSourceConfig(props);
        this.configProps = Collections.unmodifiableMap(new HashMap<>(props));
    }

    @Override
    public Class<? extends Task> taskClass() {
        return PaymosWebhookSourceTask.class;
    }

    @Override
    public List<Map<String, String>> taskConfigs(int maxTasks) {
        if (maxTasks < 1 || configProps == null) {
            return Collections.emptyList();
        }
        // Single task owns the configured TCP bind port to prevent port conflicts.
        return List.of(configProps);
    }

    @Override
    public void stop() {
        this.configProps = null;
    }

    @Override
    public ConfigDef config() {
        return PaymosWebhookSourceConfig.CONFIG_DEF;
    }
}
