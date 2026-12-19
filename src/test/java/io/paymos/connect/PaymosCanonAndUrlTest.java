package io.paymos.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifies canonical Paymos product metadata (assets, networks, 45 fiats, 9 statuses, 18 webhook
 * events) and strict Hosted Checkout / Merchant API origin allowlisting.
 */
final class PaymosCanonAndUrlTest {

    @Test
    void stablecoinsAndGoldBackedXautAreStrictlySeparated() {
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCanon.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCanon.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCanon.SUPPORTED_ASSETS.size());

        for (String stable : PaymosCanon.STABLECOINS) {
            assertTrue(PaymosCanon.isStablecoin(stable));
            assertFalse(PaymosCanon.isGoldBackedAsset(stable));
            assertEquals(2, PaymosCanon.getCurrencyDecimals(stable));
        }

        assertFalse(PaymosCanon.isStablecoin("XAUT"), "XAUT must never be classified as a stablecoin");
        assertTrue(PaymosCanon.isGoldBackedAsset("XAUT"));
        assertTrue(PaymosCanon.isCryptoAsset("XAUT"));
        assertEquals(6, PaymosCanon.getCurrencyDecimals("XAUT"));
        assertEquals("0.125000 XAUT", PaymosCanon.formatInvoiceAmount("0.125", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("0.1234567", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("10.123", "USDT"));
    }

    @Test
    void thirteenDepositNetworksVsElevenWithdrawalAndChannelNetworks() {
        assertEquals(13, PaymosCanon.INVOICE_DEPOSIT_NETWORKS.size());
        assertEquals(13, PaymosCanon.SUPPORTED_NETWORKS.size());
        assertEquals(11, PaymosCanon.PAYMENT_CHANNEL_NETWORKS.size());
        assertEquals(11, PaymosCanon.WITHDRAWAL_NETWORKS.size());
        assertEquals(List.of("NEAR", "SUI"), PaymosCanon.DEPOSIT_ONLY_NETWORKS);

        for (String net : PaymosCanon.INVOICE_DEPOSIT_NETWORKS) {
            assertTrue(PaymosCanon.isInvoiceDepositNetwork(net));
        }
        assertTrue(PaymosCanon.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosCanon.isDepositOnlyNetwork("SUI"));
        assertFalse(PaymosCanon.isPaymentChannelNetwork("NEAR"));
        assertFalse(PaymosCanon.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosCanon.isPaymentChannelNetwork("SUI"));
        assertFalse(PaymosCanon.isWithdrawalNetwork("SUI"));
        assertTrue(PaymosCanon.isWithdrawalNetwork("PLASMA"));
        assertTrue(PaymosCanon.isPaymentChannelNetwork("TON"));
    }

    @Test
    void allFortyFiveIso4217FiatsHaveExactMinorUnitPrecision() {
        assertEquals(45, PaymosCanon.FIAT_CURRENCIES.size());

        long zeroDp = PaymosCanon.FIAT_CURRENCIES.values().stream().filter(d -> d == 0).count();
        long twoDp = PaymosCanon.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count();
        long threeDp = PaymosCanon.FIAT_CURRENCIES.values().stream().filter(d -> d == 3).count();

        assertEquals(4, zeroDp);
        assertEquals(2, threeDp);
        assertEquals(39, twoDp);

        for (String zero : List.of("JPY", "KRW", "VND", "CLP")) {
            assertEquals(0, PaymosCanon.getCurrencyDecimals(zero));
            assertEquals("1000 " + zero, PaymosCanon.formatInvoiceAmount("1000", zero));
            assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("10.5", zero));
        }
        for (String three : List.of("BHD", "KWD")) {
            assertEquals(3, PaymosCanon.getCurrencyDecimals(three));
            assertEquals("1.250 " + three, PaymosCanon.formatInvoiceAmount("1.25", three));
            assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("1.2505", three));
        }
        for (Map.Entry<String, Integer> entry : PaymosCanon.FIAT_CURRENCIES.entrySet()) {
            assertTrue(PaymosCanon.isFiatCurrency(entry.getKey()));
            assertTrue(PaymosCanon.isSupportedInvoiceCurrency(entry.getKey()));
        }

        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("010.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("0", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.validateInvoiceAmount("-5.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCanon.getCurrencyDecimals("BTC"));
    }

    @Test
    void exactNineInvoiceStatusesAndEighteenWebhookEvents() {
        assertEquals(9, PaymosCanon.InvoiceStatus.values().length);
        assertEquals(PaymosCanon.InvoiceStatus.PAID, PaymosCanon.InvoiceStatus.fromWireValue("paid"));
        assertEquals(PaymosCanon.InvoiceStatus.PAID_OVER, PaymosCanon.InvoiceStatus.fromWireValue("PAID_OVER"));
        assertTrue(PaymosCanon.InvoiceStatus.PAID.isPaid());
        assertTrue(PaymosCanon.InvoiceStatus.PAID_OVER.isTerminal());
        assertFalse(PaymosCanon.InvoiceStatus.CONFIRMING.isTerminal());
        assertNull(PaymosCanon.InvoiceStatus.fromWireValue("unknown_status"));

        assertEquals(18, PaymosCanon.WebhookEventType.values().length);
        assertEquals(18, PaymosCanon.WEBHOOK_EVENTS.size());
        assertEquals(9, PaymosCanon.INVOICE_WEBHOOK_EVENTS.size());
        assertEquals(6, PaymosCanon.WITHDRAWAL_WEBHOOK_EVENTS.size());
        assertEquals(3, PaymosCanon.PAYMENT_CHANNEL_WEBHOOK_EVENTS.size());

        for (PaymosCanon.WebhookEventType type : PaymosCanon.WebhookEventType.values()) {
            assertTrue(PaymosCanon.isWebhookEventType(type.wireValue()));
            assertEquals(type, PaymosCanon.WebhookEventType.fromWireValue(type.wireValue()));
        }
        assertFalse(PaymosCanon.isWebhookEventType("invoice.unknown"));
        assertNull(PaymosCanon.WebhookEventType.fromWireValue("invoice.PAID"));
    }

    @Test
    void hostedCheckoutUrlStrictAllowlistAndApiOriginLock() {
        assertNotNull(PaymosCheckoutUrl.validate("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"));
        assertNotNull(PaymosCheckoutUrl.validate("https://pay.paymos.io/i/inv_prod_1"));
        assertEquals("inv_prod_1", PaymosCheckoutUrl.extractInvoiceId("https://pay.paymos.io/i/inv_prod_1"));
        assertEquals("https://checkout.paymos.io/invoice/inv_123", PaymosCheckoutUrl.buildInvoiceUrl("inv_123"));
        assertEquals("https://pay.paymos.io/i/inv_123", PaymosCheckoutUrl.buildShortInvoiceUrl("inv_123"));

        List<String> rejectedUrls = List.of(
                "http://checkout.paymos.io/invoice/inv_123",
                "HTTPS://checkout.paymos.io/invoice/inv_123",
                "https://checkout.paymos.io:443/invoice/inv_123",
                "https://checkout.paymos.io./invoice/inv_123",
                "https://user@checkout.paymos.io/invoice/inv_123",
                "https://user:pass@checkout.paymos.io/invoice/inv_123",
                "https://checkout.paymos.io/invoice/inv_123?foo=bar",
                "https://checkout.paymos.io/invoice/inv_123#frag",
                "https://checkout.paymos.io/invoice/inv%5f123",
                "https://checkout.paymos.io/invoice/../admin",
                "https://checkout.paymos.io/invoice/inv_123/extra",
                "https://pay.paymos.io/invoice/inv_123",
                "https://" + "paymos.io" + "/pay/inv_123",
                "https://" + "paymos.io" + "/i/inv_123",
                "https://evil.example/invoice/inv_123",
                "javascript:alert(1)",
                "https://checkout.paymos.io/invoice/sk_live_secret123"
        );
        for (String bad : rejectedUrls) {
            assertFalse(PaymosCheckoutUrl.isValid(bad), "Expected checkout URL to be rejected: " + bad);
        }

        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io"));
        assertEquals("https://api.paymos.io", PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("http://api.paymos.io"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io:443"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("https://api.paymos.io/v1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCheckoutUrl.validateApiOrigin("https://evil.example"));
    }
}
