<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/AcapException.php';
require_once __DIR__ . '/../src/AcapClient.php';

use Hangalo\Acap\AcapClient;
use Hangalo\Acap\AcapException;

if ($argc < 2) {
    fwrite(STDERR, "Usage: php examples/erp_invoice_flow.php <fixturesDir> [libacapPath]\n");
    exit(2);
}

$fixtures = rtrim($argv[1], '/\\');
$libPath = $argv[2] ?? null;

echo 'ACAP PHP FFI -> native version: ' . AcapClient::version($libPath) . PHP_EOL;

$distPub = file_get_contents($fixtures . '/hangalo.pub');
$authorSec = file_get_contents($fixtures . '/author.sec');
$tbV1 = file_get_contents($fixtures . '/tb_v1.acap-tb');
$tbV2 = file_get_contents($fixtures . '/tb_v2.acap-tb');
$mandate = file_get_contents($fixtures . '/mandate.acap-mnd');
$licValid = file_get_contents($fixtures . '/license_valid.acap');
$licExpired = file_get_contents($fixtures . '/license_expired.acap');

$invoicePdf = AcapClient::createSamplePdf(
    'Fatura PHP ERP FT 2026/00142',
    ['Cliente: PHP ERP Angola SA', 'Total: 250000.00 AOA'],
    $libPath
);

// Pluggable SQL/PDO store callback simulation
$sqlRows = [];
$storeCallbacks = [
    'put' => static function (string $sha256, string $cbor) use (&$sqlRows): void {
        $sqlRows[bin2hex($sha256)] = $cbor;
    },
    'get' => static function (string $sha256) use (&$sqlRows): ?string {
        return $sqlRows[bin2hex($sha256)] ?? null;
    },
    'last_sync' => static fn (): int => time(),
];

$dataDir = sys_get_temp_dir() . '/acap_php_erp_' . bin2hex(random_bytes(6));
mkdir($dataDir, 0700, true);

$client = AcapClient::create(
    distributorPubkey32: $distPub,
    dataDir: $dataDir,
    trustBundleCose: $tbV1,
    licenseCose: $licValid,
    localOrgId: 'org_ao_erp_demo',
    storeCallbacks: $storeCallbacks,
    libPath: $libPath
);

try {
    $signRes = $client->signPdf(
        pdfBytes: $invoicePdf,
        authorSecret32: $authorSec,
        mandateCose: $mandate,
        options: [
            'critical_fields' => ['doc' => 'FT 2026/00142', 'total' => '250000.00 AOA'],
            'requested_features' => ['pdf_sign', 'service_mandates'],
        ]
    );
    printf(
        "Signed PDF (%d B), short_code=%s, CBOR record=%d B, SQL rows=%d\n",
        strlen($signRes['signed_pdf']),
        $signRes['metadata']['short_code'],
        strlen($signRes['generation_record_cbor']),
        count($sqlRows)
    );

    $stampRes = $client->stampPdfForPrint(
        signedPdfBytes: $signRes['signed_pdf'],
        options: [
            'placement' => ['anchor' => 'top_center', 'size_mm' => 32.0],
            'style' => ['caption_mode' => 'compact_code', 'border' => false],
            'prevent_qr_collision' => true,
        ]
    );

    $vPdf = $client->verify($signRes['signed_pdf']);
    $vQr = $client->verify($stampRes['qr_png']);
    printf(
        "Digital verify: valid=%s | Optical QR verify: valid=%s, index_resolved=%s\n",
        $vPdf['is_valid'] ? 'true' : 'false',
        $vQr['is_valid'] ? 'true' : 'false',
        $vQr['source']['index_resolved'] ? 'true' : 'false'
    );

    // Hot-reload v1 -> v2, reject rollback v2 -> v1
    $client->reloadTrustBundleBytes($tbV2);
    try {
        $client->reloadTrustBundleBytes($tbV1);
        throw new RuntimeException('Expected anti-rollback rejection');
    } catch (AcapException $e) {
        if ($e->getStatusCode() !== AcapException::ACAP_ERR_TRUST_BUNDLE_ROLLBACK) {
            throw $e;
        }
        echo 'Anti-rollback enforced: ' . $e->getMessage() . PHP_EOL;
    }

    // Expired license blocks sign(), leaves verify()/stamp() unlocked
    $client->reloadLicenseBytes($licExpired);
    try {
        $client->signPdf($invoicePdf, $authorSec, $mandate);
        throw new RuntimeException('Expected license expiry block');
    } catch (AcapException $e) {
        if ($e->getStatusCode() !== AcapException::ACAP_ERR_LICENSE_EXPIRED) {
            throw $e;
        }
        echo 'Expired license blocks signing: ' . $e->getMessage() . PHP_EOL;
    }
    $postExp = $client->verify($signRes['signed_pdf']);
    echo 'Post-expiry verify still valid: ' . ($postExp['is_valid'] ? 'true' : 'false') . PHP_EOL;
} finally {
    $client->close();
}
