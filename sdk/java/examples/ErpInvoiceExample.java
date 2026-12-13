import ao.hangalo.acap.AcapClient;
import ao.hangalo.acap.AcapException;
import ao.hangalo.acap.AcapSignResult;
import ao.hangalo.acap.AcapStampResult;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Live end-to-end Java 22+ Foreign Function &amp; Memory API example demonstrating:
 * - Loading {@code libacap.so} directly with zero external JARs
 * - Custom Java {@link AcapClient.StoreBackend} upcall bridge (SQL/S3 adapter pattern)
 * - Signing a PDF and inspecting canonical CBOR {@code generation_record_cbor}
 * - Stamping a compact Level-H QR and verifying both PDF and QR PNG
 * - TrustBundle hot-reload + rollback protection + expired license asymmetry
 */
public final class ErpInvoiceExample {

    private static final class InMemorySqlStore implements AcapClient.StoreBackend {
        private final ConcurrentHashMap<ByteBuffer, byte[]> table = new ConcurrentHashMap<>();
        int putCount = 0;
        int getCount = 0;

        @Override
        public void putRecord(byte[] envelopeSha256, byte[] recordCbor) {
            putCount++;
            table.put(ByteBuffer.wrap(envelopeSha256.clone()), recordCbor.clone());
        }

        @Override
        public Optional<byte[]> getRecord(byte[] envelopeSha256) {
            getCount++;
            return Optional.ofNullable(table.get(ByteBuffer.wrap(envelopeSha256)));
        }

        @Override
        public OptionalLong lastSyncAt() {
            return OptionalLong.of(Instant.now().getEpochSecond());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: java --enable-native-access=ALL-UNNAMED ErpInvoiceExample <fixturesDir> [libacapPath]");
            System.exit(2);
        }

        Path fixtures = Path.of(args[0]);
        Path libPath = args.length >= 2 ? Path.of(args[1]) : null;

        String version = AcapClient.version(libPath);
        System.out.println("Java FFM -> ACAP native version: " + version);

        byte[] distPub = Files.readAllBytes(fixtures.resolve("hangalo.pub"));
        byte[] authorSec = Files.readAllBytes(fixtures.resolve("author.sec"));
        byte[] tbV1 = Files.readAllBytes(fixtures.resolve("tb_v1.acap-tb"));
        byte[] tbV2 = Files.readAllBytes(fixtures.resolve("tb_v2.acap-tb"));
        byte[] mandate = Files.readAllBytes(fixtures.resolve("mandate.acap-mnd"));
        byte[] licValid = Files.readAllBytes(fixtures.resolve("license_valid.acap"));
        byte[] licExpired = Files.readAllBytes(fixtures.resolve("license_expired.acap"));
        byte[] agtPdf = Files.readAllBytes(fixtures.resolve("agt_invoice.pdf"));

        String detectedQrs = AcapClient.detectExistingPageQrs(agtPdf, 1, libPath);
        if (!detectedQrs.contains("\"is_agt_candidate\":true")) {
            throw new AssertionError("Expected AGT QR candidate in agt_invoice.pdf: " + detectedQrs);
        }
        System.out.println("AGT page QR detection OK: " + detectedQrs);

        byte[] samplePdf = AcapClient.createSamplePdf(
                "Fatura Java ERP FT 2026/00142",
                "[\"Cliente: Java ERP Angola SA\",\"Total: 250000.00 AOA\"]",
                libPath
        );
        if (samplePdf.length < 100 || samplePdf[0] != '%' || samplePdf[1] != 'P') {
            throw new AssertionError("Invalid sample PDF generated");
        }

        Path dataDir = Files.createTempDirectory("acap_java_e2e_");
        InMemorySqlStore store = new InMemorySqlStore();

        try (AcapClient client = AcapClient.create(
                distPub,
                dataDir,
                tbV1,
                licValid,
                "org_ao_erp_demo",
                store,
                libPath
        )) {
            AcapSignResult signRes = client.signPdf(
                    samplePdf,
                    authorSec,
                    mandate,
                    "{\"critical_fields\":{\"doc\":\"FT 2026/00142\",\"total\":\"250000.00 AOA\"},"
                            + "\"requested_features\":[\"pdf_sign\",\"service_mandates\"]}"
            );
            byte[] signedPdf = signRes.getSignedPdf();
            byte[] recordCbor = signRes.getGenerationRecordCbor();
            if (signedPdf.length <= samplePdf.length || recordCbor.length == 0 || store.putCount != 1) {
                throw new AssertionError("Unexpected sign output or store callback count");
            }
            System.out.println("Java signPdf OK: signed_pdf=" + signedPdf.length
                    + " B, generation_record_cbor=" + recordCbor.length + " B, meta=" + signRes.getMetadataJson());

            AcapStampResult stampRes = client.stampPdfForPrint(
                    signedPdf,
                    "{\"placement\":{\"anchor\":\"top_center\",\"size_mm\":32.0},"
                            + "\"style\":{\"caption_mode\":\"compact_code\",\"border\":false},"
                            + "\"prevent_qr_collision\":true}",
                    null
            );
            System.out.println("Java stampPdfForPrint OK: stamped_pdf=" + stampRes.getStampedPdf().length
                    + " B, qr_png=" + stampRes.getQrPng().length + " B");

            String verifyPdfJson = client.verify(signedPdf, null);
            String verifyQrJson = client.verify(stampRes.getQrPng(), null);
            if (!verifyPdfJson.contains("\"is_valid\":true")) {
                throw new AssertionError("Expected digital verify is_valid=true: " + verifyPdfJson);
            }
            if (!verifyQrJson.contains("\"is_valid\":true") || !verifyQrJson.contains("\"index_resolved\":true")) {
                throw new AssertionError("Expected optical QR verify valid+resolved: " + verifyQrJson);
            }
            if (store.getCount != 1) {
                throw new AssertionError("Expected StoreBackend.getRecord to be called once, got " + store.getCount);
            }
            System.out.println("Java digital & optical verify OK (store.getCount=" + store.getCount + ")");

            // Hot-reload v1 -> v2, reject rollback v2 -> v1
            String v2Json = client.reloadTrustBundleBytes(tbV2);
            if (!v2Json.contains("\"sequence\":2")) {
                throw new AssertionError("Expected sequence 2 after hot-reload: " + v2Json);
            }
            try {
                client.reloadTrustBundleBytes(tbV1);
                throw new AssertionError("Expected rollback rejection");
            } catch (AcapException ex) {
                if (ex.getStatusCode() != AcapException.ACAP_ERR_TRUST_BUNDLE_ROLLBACK) {
                    throw new AssertionError("Expected ACAP_ERR_TRUST_BUNDLE_ROLLBACK, got " + ex.getStatusCode());
                }
                System.out.println("Java anti-rollback enforced: " + ex.getMessage());
            }

            // Expired license blocks sign(), leaves verify()/inspect()/stamp() unlocked!
            client.reloadLicenseBytes(licExpired);
            try {
                client.signPdf(samplePdf, authorSec, mandate, null);
                throw new AssertionError("Expected ACAP_ERR_LICENSE_EXPIRED on signPdf");
            } catch (AcapException ex) {
                if (ex.getStatusCode() != AcapException.ACAP_ERR_LICENSE_EXPIRED) {
                    throw new AssertionError("Expected ACAP_ERR_LICENSE_EXPIRED, got " + ex.getStatusCode());
                }
                System.out.println("Java expired-license sign block enforced: " + ex.getMessage());
            }

            String postExpVerify = client.verify(signedPdf, null);
            String postExpInspect = client.inspect(signedPdf);
            AcapStampResult postExpStamp = client.stampPdfForPrint(
                    signedPdf,
                    "{\"placement\":{\"anchor\":\"top_center\",\"size_mm\":32.0}}",
                    null
            );
            if (!postExpVerify.contains("\"is_valid\":true")
                    || postExpInspect.isEmpty()
                    || postExpStamp.getQrPng().length == 0) {
                throw new AssertionError("Expected verify/inspect/stamp to stay unlocked after license expiry");
            }
            System.out.println("Java asymmetric degradation verified: verify, inspect, and stamp remain unlocked!");
        } finally {
            deleteRecursively(dataDir);
        }
    }

    private static void deleteRecursively(Path root) {
        try (var stream = Files.walk(root)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }
}
