package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifies Confluent Hub {@code manifest.json}, brand logo PNG, example connector property files,
 * Apache-2.0 {@code LICENSE}, and Kafka Connect ServiceLoader manifests.
 */
final class ConfluentHubPackageTest {

    private static final Path REPO_ROOT = Path.of("").toAbsolutePath();

    @Test
    @SuppressWarnings("unchecked")
    void manifestJsonMatchesOfficialConfluentHubSchema() throws Exception {
        Path manifestPath = REPO_ROOT.resolve("manifest.json");
        assertTrue(Files.isRegularFile(manifestPath), "manifest.json must exist at repository root");

        String raw = Files.readString(manifestPath, StandardCharsets.UTF_8);
        Map<String, Object> manifest = PaymosJson.parseObject(raw);

        assertEquals("kafka-connect-paymos", PaymosJson.getString(manifest, "name"));
        assertEquals(PaymosCanon.CONNECTOR_VERSION, PaymosJson.getString(manifest, "version"));
        assertEquals("Paymos Connector for Apache Kafka Connect", PaymosJson.getString(manifest, "title"));
        assertEquals("https://paymos.io/docs/overview", PaymosJson.getString(manifest, "documentation_url"));
        assertEquals("https://github.com/Paymos-labs/kafka-connect-paymos", PaymosJson.getString(manifest, "source_url"));
        assertEquals("2026-12-19", PaymosJson.getString(manifest, "release_date"));

        List<Object> componentTypes = PaymosJson.getArray(manifest, "component_types");
        assertEquals(List.of("source", "sink"), componentTypes);

        List<Object> tags = PaymosJson.getArray(manifest, "tags");
        assertEquals(List.of("paymos", "payments", "crypto", "webhooks", "invoices", "fintech", "stablecoins"), tags);

        Map<String, Object> owner = PaymosJson.getObject(manifest, "owner");
        assertNotNull(owner);
        assertEquals("paymoslabs", PaymosJson.getString(owner, "username"));
        assertEquals("Paymos Labs", PaymosJson.getString(owner, "name"));
        assertEquals("organization", PaymosJson.getString(owner, "type"));
        assertEquals("https://paymos.io", PaymosJson.getString(owner, "url"));
        assertEquals("assets/paymos-logo.png", PaymosJson.getString(owner, "logo"));

        Map<String, Object> support = PaymosJson.getObject(manifest, "support");
        assertNotNull(support);
        assertEquals("Paymos Labs", PaymosJson.getString(support, "provider_name"));
        assertEquals("https://paymos.io/docs/overview", PaymosJson.getString(support, "url"));
        assertEquals("assets/paymos-logo.png", PaymosJson.getString(support, "logo"));

        List<Object> licenses = PaymosJson.getArray(manifest, "license");
        assertNotNull(licenses);
        assertEquals(1, licenses.size());
        Map<String, Object> apache = (Map<String, Object>) licenses.get(0);
        assertEquals("Apache License, Version 2.0", PaymosJson.getString(apache, "name"));
        assertEquals("https://www.apache.org/licenses/LICENSE-2.0", PaymosJson.getString(apache, "url"));

        Map<String, Object> features = PaymosJson.getObject(manifest, "features");
        assertNotNull(features);
        assertEquals(Boolean.TRUE, features.get("single_message_transforms"));
        assertEquals(Boolean.TRUE, features.get("confluent_control_center_integration"));
        assertEquals(Boolean.TRUE, features.get("kafka_connect_api"));
    }

    @Test
    void logoLicensePropertiesAndServiceLoaderDescriptorsAreValid() throws Exception {
        Path logoPath = REPO_ROOT.resolve("assets/paymos-logo.png");
        assertTrue(Files.isRegularFile(logoPath), "assets/paymos-logo.png must exist");
        byte[] png = Files.readAllBytes(logoPath);
        assertTrue(png.length > 24);
        assertEquals((byte) 0x89, png[0]);
        assertEquals((byte) 'P', png[1]);
        assertEquals((byte) 'N', png[2]);
        assertEquals((byte) 'G', png[3]);
        int width = ByteBuffer.wrap(png, 16, 4).getInt();
        int height = ByteBuffer.wrap(png, 20, 4).getInt();
        assertEquals(256, width);
        assertEquals(256, height);

        String license = Files.readString(REPO_ROOT.resolve("LICENSE"), StandardCharsets.UTF_8);
        assertTrue(license.contains("Apache License"));
        assertTrue(license.contains("Version 2.0, January 2004"));
        assertTrue(license.contains("Copyright 2026 Paymos Labs"));
        assertTrue(license.replaceAll("\\s+", " ").contains("assume any risks"));
        assertTrue(license.getBytes(StandardCharsets.UTF_8).length >= 11_300);

        String readme = Files.readString(REPO_ROOT.resolve("README.md"), StandardCharsets.UTF_8);
        assertFalse(readme.contains("](LICENSE)"), "README must not contain relative Markdown links");
        assertTrue(readme.contains("https://www.apache.org/licenses/LICENSE-2.0"));

        String sourceProps = Files.readString(REPO_ROOT.resolve("etc/paymos-webhook-source.properties"), StandardCharsets.UTF_8);
        assertTrue(sourceProps.contains("io.paymos.connect.PaymosWebhookSourceConnector"));
        assertTrue(sourceProps.contains("REPLACE_WITH_YOUR_WEBHOOK_SECRET"));
        assertFalse(PaymosRedactor.containsAnchoredSecretPrefix(sourceProps));

        String sinkProps = Files.readString(REPO_ROOT.resolve("etc/paymos-invoice-sink.properties"), StandardCharsets.UTF_8);
        assertTrue(sinkProps.contains("io.paymos.connect.PaymosInvoiceSinkConnector"));
        assertTrue(sinkProps.contains("REPLACE_WITH_YOUR_API_KEY"));
        assertTrue(sinkProps.contains("REPLACE_WITH_YOUR_API_SECRET"));
        assertFalse(PaymosRedactor.containsAnchoredSecretPrefix(sinkProps));

        String sourceSpi = Files.readString(
                REPO_ROOT.resolve("src/main/resources/META-INF/services/org.apache.kafka.connect.source.SourceConnector"),
                StandardCharsets.UTF_8
        ).trim();
        assertEquals("io.paymos.connect.PaymosWebhookSourceConnector", sourceSpi);

        String sinkSpi = Files.readString(
                REPO_ROOT.resolve("src/main/resources/META-INF/services/org.apache.kafka.connect.sink.SinkConnector"),
                StandardCharsets.UTF_8
        ).trim();
        assertEquals("io.paymos.connect.PaymosInvoiceSinkConnector", sinkSpi);
    }
}
