package io.paymos.connect;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.kafka.connect.data.Field;
import org.apache.kafka.connect.data.Struct;
import org.apache.kafka.connect.errors.ConnectException;
import org.apache.kafka.connect.errors.DataException;
import org.apache.kafka.connect.errors.RetriableException;
import org.apache.kafka.connect.sink.SinkRecord;
import org.apache.kafka.connect.sink.SinkTask;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Apache Kafka Connect {@link SinkTask} consuming invoice command records ({@link Struct},
 * {@link Map}, or JSON {@link String}) and invoking Paymos Merchant API v1 endpoints
 * ({@code POST /v1/invoices} and {@code POST /v1/invoices/{id}/cancel}) on
 * {@code https://api.paymos.io}.
 */
public final class PaymosInvoiceSinkTask extends SinkTask {

    private static final Logger LOG = LoggerFactory.getLogger(PaymosInvoiceSinkTask.class);

    public static final String ACTION_CREATE_INVOICE = "create_invoice";
    public static final String ACTION_CANCEL_INVOICE = "cancel_invoice";

    private static final int MAX_INTEGER_DIGITS = 20;
    private static final int MAX_FRACTIONAL_DIGITS = 18;

    private final PaymosApiClient injectedClient;
    private volatile PaymosInvoiceSinkConfig config;
    private volatile PaymosApiClient apiClient;
    private volatile String[] activeSecrets;

    /** Default no-arg constructor used by Apache Kafka Connect. */
    public PaymosInvoiceSinkTask() {
        this.injectedClient = null;
    }

    /** Package-private constructor allowing loopback mock HTTP server testing. */
    PaymosInvoiceSinkTask(PaymosApiClient customClient) {
        this.injectedClient = customClient;
    }

    @Override
    public String version() {
        return PaymosCanon.CONNECTOR_VERSION;
    }

    @Override
    public void start(Map<String, String> props) {
        PaymosInvoiceSinkConfig cfg = new PaymosInvoiceSinkConfig(props);
        if (cfg.keyMetadata().role() != PaymosRedactor.KeyRole.PAYMENT) {
            throw new ConnectException(
                    "PaymosInvoiceSinkTask requires a Payment API key (pk_live_* or pk_test_*).");
        }
        String[] secrets = new String[]{cfg.apiSecret(), cfg.apiKey()};
        PaymosApiClient client = injectedClient != null
                ? injectedClient
                : new PaymosApiClient(
                        cfg.apiKey(),
                        cfg.apiSecret(),
                        cfg.httpTimeout(),
                        cfg.httpMaxRetries()
                );

        if (cfg.verifyServerTimeOnStart()) {
            try {
                PaymosApiClient.ServerTimeResult time = client.fetchServerTime();
                LOG.info(
                        "Paymos /v1/time verified: server_time={}, skew={}s",
                        time.serverTimeSeconds(),
                        time.skewSeconds()
                );
            } catch (PaymosApiClient.PaymosApiException apiErr) {
                throw new ConnectException(
                        PaymosRedactor.redactAndTruncate(
                                "Startup /v1/time verification failed: " + apiErr.getMessage(),
                                300,
                                secrets
                        )
                );
            }
        }

        this.config = cfg;
        this.activeSecrets = secrets;
        this.apiClient = client;

        LOG.info(
                "Paymos invoice sink task started (key={}, environment={}, origin={})",
                cfg.keyMetadata().maskedKey(),
                cfg.keyMetadata().environment().displayName(),
                client.baseUrl()
        );
    }

    @Override
    public void put(Collection<SinkRecord> records) {
        if (records == null || records.isEmpty()) {
            return;
        }
        PaymosApiClient localClient = this.apiClient;
        PaymosInvoiceSinkConfig localConfig = this.config;
        String[] localSecrets = this.activeSecrets;
        if (localClient == null || localConfig == null) {
            throw new ConnectException("PaymosInvoiceSinkTask has not been started.");
        }
        for (SinkRecord record : records) {
            if (record == null || record.value() == null) {
                continue;
            }
            processRecord(record, localClient, localConfig, localSecrets);
        }
    }

    @Override
    public void stop() {
        this.apiClient = null;
        this.config = null;
        this.activeSecrets = null;
        LOG.info("Paymos invoice sink task stopped.");
    }

    private static void processRecord(
            SinkRecord record,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        Map<String, Object> fields = extractFields(record.value());
        String rawAction = readOptionalString(fields, "action");
        if (rawAction == null || rawAction.isBlank()) {
            throw new DataException(
                    "Sink record is missing required 'action' field (create_invoice or cancel_invoice).");
        }
        String action = rawAction.trim().toLowerCase(Locale.ROOT);

        try {
            switch (action) {
                case ACTION_CREATE_INVOICE -> handleCreateInvoice(fields, localClient, localConfig, localSecrets);
                case ACTION_CANCEL_INVOICE -> handleCancelInvoice(fields, localClient, localConfig, localSecrets);
                default -> throw new DataException(
                        "Unsupported Paymos sink action; expected 'create_invoice' or 'cancel_invoice'.");
            }
        } catch (PaymosApiClient.PaymosApiException apiErr) {
            String safeMessage = PaymosRedactor.redactAndTruncate(apiErr.getMessage(), 320, localSecrets);
            if (apiErr.isRetriable()) {
                throw new RetriableException(safeMessage);
            }
            throw new ConnectException(safeMessage);
        } catch (IllegalArgumentException validationErr) {
            String safeMessage = PaymosRedactor.redactAndTruncate(validationErr.getMessage(), 320, localSecrets);
            throw new DataException(safeMessage);
        }
    }

    private static void handleCreateInvoice(
            Map<String, Object> fields,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        String projectId = readOptionalString(fields, "project_id");
        if (projectId == null) {
            projectId = localConfig.defaultProjectId();
        }
        if (projectId == null || projectId.isBlank()) {
            throw new DataException(
                    "create_invoice requires 'project_id' (in record or paymos.project.id connector config).");
        }

        String amount = readDecimalString(fields, "amount", false);
        String currency = readOptionalString(fields, "currency");

        String externalOrderId = readOptionalString(fields, "external_order_id");
        if (externalOrderId == null) {
            externalOrderId = readOptionalString(fields, "order_id");
        }
        if (externalOrderId == null || externalOrderId.isBlank()) {
            throw new DataException("create_invoice requires 'external_order_id' (or 'order_id').");
        }

        String network = readOptionalString(fields, "network");
        Integer customerFeePercent = readOptionalInt(fields, "customer_fee_percent");
        String clientId = readOptionalString(fields, "client_id");
        List<PaymosApiClient.ProductLineItem> products = readOptionalProducts(fields);

        PaymosApiClient.CreateInvoiceRequest req = new PaymosApiClient.CreateInvoiceRequest(
                projectId,
                amount,
                currency,
                externalOrderId,
                network,
                customerFeePercent,
                clientId,
                products
        );
        PaymosApiClient.InvoiceResponse resp = localClient.createInvoice(req);
        LOG.info(
                "Created Paymos invoice id={} status={} checkout_url={}",
                PaymosRedactor.sanitizeForDisplay(resp.invoiceId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets),
                resp.checkoutUrl() != null
                        ? PaymosRedactor.sanitizeForDisplay(resp.checkoutUrl(), localSecrets)
                        : "(none)"
        );
    }

    private static void handleCancelInvoice(
            Map<String, Object> fields,
            PaymosApiClient localClient,
            PaymosInvoiceSinkConfig localConfig,
            String[] localSecrets
    ) {
        String invoiceId = readOptionalString(fields, "invoice_id");
        if (invoiceId == null || invoiceId.isBlank()) {
            throw new DataException("cancel_invoice action requires a non-blank 'invoice_id' field.");
        }
        String reason = readOptionalString(fields, "reason");
        if (reason == null) {
            reason = localConfig.defaultCancelReason();
        }
        if (reason == null || reason.isBlank()) {
            throw new DataException(
                    "cancel_invoice action requires a non-blank 'reason' field (or paymos.cancel.default.reason config).");
        }
        PaymosApiClient.InvoiceResponse resp = localClient.cancelInvoice(invoiceId, reason);
        LOG.info(
                "Cancelled Paymos invoice id={} status={}",
                PaymosRedactor.sanitizeForDisplay(resp.invoiceId(), localSecrets),
                PaymosRedactor.sanitizeForDisplay(resp.status(), localSecrets)
        );
    }

    private static List<PaymosApiClient.ProductLineItem> readOptionalProducts(Map<String, Object> fields) {
        Object raw = fields.get("products");
        if (raw == null) {
            return null;
        }
        if (!(raw instanceof List<?> list)) {
            throw new DataException("Field 'products' must be a list of product line items.");
        }
        if (list.isEmpty() || list.size() > PaymosApiClient.MAX_PRODUCT_ITEMS) {
            throw new DataException(
                    "Field 'products' must contain between 1 and " + PaymosApiClient.MAX_PRODUCT_ITEMS + " items.");
        }
        List<PaymosApiClient.ProductLineItem> items = new ArrayList<>(list.size());
        for (Object elem : list) {
            Map<String, Object> itemMap = extractFields(elem);
            String title = readOptionalString(itemMap, "title");
            String desc = readOptionalString(itemMap, "description");
            Integer qty = readOptionalInt(itemMap, "quantity");
            if (qty == null) {
                throw new DataException("Each product item requires an integer 'quantity' >= 1.");
            }
            String unitAmount = readDecimalString(itemMap, "unit_amount", true);
            items.add(new PaymosApiClient.ProductLineItem(title, desc, qty, unitAmount));
        }
        return items;
    }

    private static Map<String, Object> extractFields(Object value) {
        if (value instanceof Struct struct) {
            Map<String, Object> map = new LinkedHashMap<>();
            if (struct.schema() != null) {
                for (Field field : struct.schema().fields()) {
                    map.put(field.name(), struct.get(field));
                }
            }
            return map;
        }
        if (value instanceof Map<?, ?> rawMap) {
            Map<String, Object> map = new LinkedHashMap<>(rawMap.size());
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                if (entry.getKey() instanceof String key) {
                    map.put(key, entry.getValue());
                }
            }
            return map;
        }
        if (value instanceof String json) {
            try {
                return PaymosJson.parseObject(json);
            } catch (PaymosJson.JsonException ex) {
                throw new DataException("Sink record string value must be a valid JSON object.");
            }
        }
        throw new DataException("Sink record value must be a Kafka Connect Struct, Map, or JSON String.");
    }

    private static String readOptionalString(Map<String, Object> fields, String key) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            return s.isBlank() ? null : s;
        }
        throw new DataException("Field '" + key + "' must be a string.");
    }

    private static Integer readOptionalInt(Map<String, Object> fields, String key) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof Byte b) {
            return b.intValue();
        }
        if (v instanceof Short s) {
            return s.intValue();
        }
        if (v instanceof Integer i) {
            return i;
        }
        if (v instanceof Long l) {
            if (l < Integer.MIN_VALUE || l > Integer.MAX_VALUE) {
                throw new DataException("Field '" + key + "' is out of integer range.");
            }
            return l.intValue();
        }
        throw new DataException("Field '" + key + "' must be an integer.");
    }

    /**
     * Converts a decimal string or numeric field safely while blocking extreme-scale
     * {@link BigDecimal#toPlainString()} OOM DoS payloads (for example {@code 1e999999999} or
     * {@code 1e-999999999}).
     */
    static String readDecimalString(Map<String, Object> fields, String key, boolean allowZero) {
        Object v = fields.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            return s;
        }
        if (v instanceof BigDecimal bd) {
            return safeBigDecimalToPlainString(bd, key, allowZero);
        }
        if (v instanceof Double d) {
            if (!Double.isFinite(d)) {
                throw new DataException("Field '" + key + "' must be a finite decimal value.");
            }
            if (allowZero ? (d < 0.0) : (d <= 0.0)) {
                throw new DataException("Field '" + key + "' must be " + (allowZero ? "non-negative." : "positive."));
            }
            if (d > 1e20 || (d > 0.0 && d < 1e-18)) {
                throw new DataException("Field '" + key + "' exponent is outside supported decimal bounds.");
            }
            return safeBigDecimalToPlainString(BigDecimal.valueOf(d), key, allowZero);
        }
        if (v instanceof Float f) {
            if (!Float.isFinite(f)) {
                throw new DataException("Field '" + key + "' must be a finite decimal value.");
            }
            if (allowZero ? (f < 0.0f) : (f <= 0.0f)) {
                throw new DataException("Field '" + key + "' must be " + (allowZero ? "non-negative." : "positive."));
            }
            if (f > 1e20f || (f > 0.0f && f < 1e-18f)) {
                throw new DataException("Field '" + key + "' exponent is outside supported decimal bounds.");
            }
            return safeBigDecimalToPlainString(BigDecimal.valueOf(f.doubleValue()), key, allowZero);
        }
        if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte) {
            BigDecimal bd = BigDecimal.valueOf(((Number) v).longValue());
            return safeBigDecimalToPlainString(bd, key, allowZero);
        }
        throw new DataException("Field '" + key + "' must be a decimal string or number.");
    }

    private static String safeBigDecimalToPlainString(BigDecimal bd, String key, boolean allowZero) {
        if (allowZero ? (bd.signum() < 0) : (bd.signum() <= 0)) {
            throw new DataException("Field '" + key + "' must be " + (allowZero ? "non-negative." : "positive."));
        }
        int scale = bd.scale();
        long integerDigits = (long) bd.precision() - (long) scale;
        if (scale > MAX_FRACTIONAL_DIGITS
                || scale < -MAX_INTEGER_DIGITS
                || integerDigits > MAX_INTEGER_DIGITS) {
            throw new DataException(
                    "Field '" + key + "' exceeds canonical decimal precision limits (max 20 integer, 18 fractional digits).");
        }
        return bd.toPlainString();
    }
}
