using System.Collections.Concurrent;
using Hangalo.Acap.Sdk;

namespace Hangalo.Acap.Sdk.Examples;

/// <summary>
/// Example ERP invoice signing, SQL-backed GenerationStore, compact QR stamping,
/// verification, hot-reload rollback protection, and expired-license asymmetry in .NET 8.0.
/// </summary>
public static class ErpInvoiceExample
{
    private sealed class InMemorySqlErpStore : IAcapStoreBackend
    {
        private readonly ConcurrentDictionary<string, byte[]> _rows = new();

        public void PutRecord(ReadOnlySpan<byte> envelopeSha256, ReadOnlySpan<byte> recordCbor)
        {
            _rows[Convert.ToHexString(envelopeSha256)] = recordCbor.ToArray();
        }

        public byte[]? GetRecord(ReadOnlySpan<byte> envelopeSha256)
        {
            return _rows.TryGetValue(Convert.ToHexString(envelopeSha256), out var bytes) ? bytes : null;
        }

        public long? LastSyncAtUnixSeconds() => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    }

    public static void Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: ErpInvoiceExample <fixturesDir>");
            Environment.Exit(2);
        }

        string fixtures = args[0];
        Console.WriteLine($"ACAP .NET SDK -> native version: {AcapClient.Version()}");

        byte[] distPub = File.ReadAllBytes(Path.Combine(fixtures, "hangalo.pub"));
        byte[] authorSec = File.ReadAllBytes(Path.Combine(fixtures, "author.sec"));
        byte[] tbV1 = File.ReadAllBytes(Path.Combine(fixtures, "tb_v1.acap-tb"));
        byte[] tbV2 = File.ReadAllBytes(Path.Combine(fixtures, "tb_v2.acap-tb"));
        byte[] mandate = File.ReadAllBytes(Path.Combine(fixtures, "mandate.acap-mnd"));
        byte[] licValid = File.ReadAllBytes(Path.Combine(fixtures, "license_valid.acap"));
        byte[] licExpired = File.ReadAllBytes(Path.Combine(fixtures, "license_expired.acap"));

        byte[] invoicePdf = AcapClient.CreateSamplePdf(
            "Fatura .NET ERP FT 2026/00142",
            "[\"Cliente: ERP .NET Angola SA\",\"Total: 250000.00 AOA\"]");

        string dataDir = Path.Combine(Path.GetTempPath(), $"acap_dotnet_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dataDir);
        var store = new InMemorySqlErpStore();

        try
        {
            using var client = AcapClient.Create(
                distPub,
                dataDir,
                tbV1,
                licValid,
                localOrgId: "org_ao_erp_demo",
                storeBackend: store);

            AcapSignResult signRes = client.SignPdf(
                invoicePdf,
                authorSec,
                mandate,
                "{\"critical_fields\":{\"doc\":\"FT 2026/00142\",\"total\":\"250000.00 AOA\"}," +
                "\"requested_features\":[\"pdf_sign\",\"service_mandates\"]}");

            Console.WriteLine(
                $"Signed PDF ({signRes.SignedPdf.Length} B), " +
                $"GenerationRecord CBOR ({signRes.GenerationRecordCbor.Length} B), " +
                $"Meta: {signRes.MetadataJson}");

            AcapStampResult stampRes = client.StampPdfForPrint(
                signRes.SignedPdf,
                "{\"placement\":{\"anchor\":\"top_center\",\"size_mm\":32.0}," +
                "\"style\":{\"caption_mode\":\"compact_code\",\"border\":false}," +
                "\"prevent_qr_collision\":true}");

            string verifyPdfJson = client.Verify(signRes.SignedPdf);
            string verifyQrJson = client.Verify(stampRes.QrPng);
            Console.WriteLine($"Digital verify: {verifyPdfJson}");
            Console.WriteLine($"Optical QR verify: {verifyQrJson}");

            client.ReloadTrustBundleBytes(tbV2);
            try
            {
                client.ReloadTrustBundleBytes(tbV1);
                throw new InvalidOperationException("Expected anti-rollback rejection!");
            }
            catch (AcapException ex) when (ex.StatusCode == AcapStatusCode.ErrTrustBundleRollback)
            {
                Console.WriteLine($"Anti-rollback enforced: {ex.Message}");
            }

            client.ReloadLicenseBytes(licExpired);
            try
            {
                client.SignPdf(invoicePdf, authorSec, mandate);
                throw new InvalidOperationException("Expected license expiry block!");
            }
            catch (AcapException ex) when (ex.StatusCode == AcapStatusCode.ErrLicenseExpired)
            {
                Console.WriteLine($"Expired license blocks signing: {ex.Message}");
            }

            // Verification and stamping remain 100% unlocked even with expired license
            Console.WriteLine($"Post-expiry verify still valid: {client.Verify(signRes.SignedPdf).Contains("\"is_valid\":true")}");
        }
        finally
        {
            if (Directory.Exists(dataDir))
            {
                Directory.Delete(dataDir, recursive: true);
            }
        }
    }
}
