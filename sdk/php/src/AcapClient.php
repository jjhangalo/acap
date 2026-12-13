<?php

declare(strict_types=1);

namespace Hangalo\Acap;

use FFI;
use FFI\CData;

/**
 * Official PHP 8.1+ native FFI client for AuthorityEnvelope (ACAP) C-ABI (`libacap`).
 *
 * Loads C definitions 1:1 from `crates/acap-ffi/include/acap.h` (stripped of preprocessor
 * directives for PHP FFI::cdef) with deterministic `acap_*_free` cleanup on every call.
 */
final class AcapClient
{
    /**
     * Preprocessed C-ABI declarations matching crates/acap-ffi/include/acap.h 1:1.
     */
    private const CDEF = <<<'CDEF'
typedef struct AcapContext AcapContext;

typedef struct AcapBuffer {
    uint8_t *data;
    size_t len;
} AcapBuffer;

typedef struct AcapSignOutput {
    int32_t status_code;
    char *error_message;
    AcapBuffer signed_pdf;
    AcapBuffer generation_record_cbor;
    char *metadata_json;
} AcapSignOutput;

typedef struct AcapStampOutput {
    int32_t status_code;
    char *error_message;
    AcapBuffer stamped_pdf;
    AcapBuffer qr_png;
    char *metadata_json;
} AcapStampOutput;

typedef struct AcapJsonOutput {
    int32_t status_code;
    char *error_message;
    char *json;
} AcapJsonOutput;

typedef int32_t (*AcapStorePutFn)(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    const uint8_t *record_cbor,
    size_t record_cbor_len
);

typedef int32_t (*AcapStoreGetFn)(
    void *user_data,
    const uint8_t *envelope_sha256_32,
    uint8_t **out_data,
    size_t *out_len
);

typedef void (*AcapStoreFreeFn)(
    void *user_data,
    uint8_t *data,
    size_t len
);

typedef int32_t (*AcapStoreLastSyncFn)(
    void *user_data,
    int64_t *out_unix_secs
);

typedef struct AcapStoreCallbacks {
    void *user_data;
    AcapStorePutFn put_fn;
    AcapStoreGetFn get_fn;
    AcapStoreFreeFn free_fn;
    AcapStoreLastSyncFn last_sync_fn;
} AcapStoreCallbacks;

const char *acap_version(void);

int32_t acap_context_create(
    const uint8_t *distributor_pubkey_32,
    const char *data_dir,
    const uint8_t *trust_bundle_cose,
    size_t trust_bundle_len,
    const uint8_t *license_cose,
    size_t license_len,
    const char *local_org_id,
    const AcapStoreCallbacks *callbacks,
    AcapContext **out_ctx,
    char **out_error
);

int32_t acap_context_open(
    const uint8_t *distributor_pubkey_32,
    const char *data_dir,
    const char *local_org_id,
    const AcapStoreCallbacks *callbacks,
    AcapContext **out_ctx,
    char **out_error
);

void acap_context_destroy(AcapContext *ctx);

AcapJsonOutput *acap_reload_trust_bundle_bytes(
    AcapContext *ctx,
    const uint8_t *bundle_cose,
    size_t bundle_len
);

AcapJsonOutput *acap_reload_trust_bundle_from_path(
    AcapContext *ctx,
    const char *path
);

AcapJsonOutput *acap_reload_license_bytes(
    AcapContext *ctx,
    const uint8_t *license_cose,
    size_t license_len
);

AcapSignOutput *acap_sign_pdf(
    const AcapContext *ctx,
    const uint8_t *pdf_bytes,
    size_t pdf_len,
    const uint8_t *author_secret_32,
    const uint8_t *mandate_cose,
    size_t mandate_len,
    const char *options_json
);

AcapJsonOutput *acap_verify(
    const AcapContext *ctx,
    const uint8_t *input_bytes,
    size_t input_len,
    const char *expected_context_json
);

AcapJsonOutput *acap_inspect(
    const AcapContext *ctx,
    const uint8_t *input_bytes,
    size_t input_len
);

AcapStampOutput *acap_stamp_pdf_for_print(
    const AcapContext *ctx,
    const uint8_t *signed_pdf_bytes,
    size_t signed_pdf_len,
    const char *options_json,
    const uint8_t *center_logo_png,
    size_t center_logo_len
);

AcapJsonOutput *acap_detect_existing_page_qrs(
    const uint8_t *pdf_bytes,
    size_t pdf_len,
    uint32_t page_number
);

int32_t acap_create_sample_pdf(
    const char *title,
    const char *body_lines_json,
    AcapBuffer *out_pdf,
    char **out_error
);

void acap_sign_output_free(AcapSignOutput *out);
void acap_stamp_output_free(AcapStampOutput *out);
void acap_json_output_free(AcapJsonOutput *out);
void acap_buffer_free(AcapBuffer *buf);
void acap_string_free(char *s);
CDEF;

    /** @var array<string, FFI> */
    private static array $ffiCache = [];

    private FFI $ffi;
    private ?CData $ctx;
    /** @var ?CData Keep callback struct alive for the lifetime of the native context */
    private ?CData $callbacksStruct;

    private function __construct(FFI $ffi, CData $ctx, ?CData $callbacksStruct = null)
    {
        $this->ffi = $ffi;
        $this->ctx = $ctx;
        $this->callbacksStruct = $callbacksStruct;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function close(): void
    {
        if ($this->ctx !== null) {
            $this->ffi->acap_context_destroy($this->ctx);
            $this->ctx = null;
        }
        $this->callbacksStruct = null;
    }

    public static function loadFfi(?string $libPath = null): FFI
    {
        $resolved = $libPath ?? getenv('ACAP_LIB_PATH') ?: self::defaultLibName();
        if (!isset(self::$ffiCache[$resolved])) {
            self::$ffiCache[$resolved] = FFI::cdef(self::CDEF, $resolved);
        }
        return self::$ffiCache[$resolved];
    }

    public static function version(?string $libPath = null): string
    {
        $ffi = self::loadFfi($libPath);
        return FFI::string($ffi->acap_version());
    }

    /**
     * Generates a minimal valid single-page sample PDF (binary string).
     *
     * @param list<string>|null $bodyLines
     */
    public static function createSamplePdf(
        ?string $title = null,
        ?array $bodyLines = null,
        ?string $libPath = null
    ): string {
        $ffi = self::loadFfi($libPath);
        $outPdf = $ffi->new('AcapBuffer');
        $outErr = $ffi->new('char*');
        $linesJson = $bodyLines !== null ? json_encode($bodyLines, JSON_THROW_ON_ERROR) : null;

        $rc = $ffi->acap_create_sample_pdf($title, $linesJson, FFI::addr($outPdf), FFI::addr($outErr));
        try {
            if ($rc !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($outErr) ? FFI::string($outErr) : 'acap_create_sample_pdf failed';
                throw new AcapException($rc, $msg);
            }
            return self::readBuffer($outPdf);
        } finally {
            $ffi->acap_buffer_free(FFI::addr($outPdf));
            if (!FFI::isNull($outErr)) {
                $ffi->acap_string_free($outErr);
            }
        }
    }

    /**
     * Detects pre-existing QR codes (e.g. Angolan AGT fiscal QR) on a 1-indexed PDF page.
     *
     * @return list<array<string, mixed>>
     */
    public static function detectExistingPageQrs(
        string $pdfBytes,
        int $pageNumber = 1,
        ?string $libPath = null
    ): array {
        $ffi = self::loadFfi($libPath);
        [$buf, $len] = self::toUint8Buf($ffi, $pdfBytes);
        $out = $ffi->acap_detect_existing_page_qrs($buf, $len, $pageNumber);
        /** @var list<array<string, mixed>> */
        return self::consumeJsonOutput($ffi, $out) ?? [];
    }

    /**
     * Creates a new AcapClient context.
     *
     * @param array{put: callable(string, string): void, get: callable(string): ?string, last_sync?: callable(): ?int}|null $storeCallbacks
     */
    public static function create(
        string $distributorPubkey32,
        string $dataDir,
        string $trustBundleCose,
        ?string $licenseCose = null,
        ?string $localOrgId = null,
        ?array $storeCallbacks = null,
        ?string $libPath = null
    ): self {
        if (strlen($distributorPubkey32) !== 32) {
            throw new AcapException(
                AcapException::ACAP_ERR_INVALID_ARG,
                'distributorPubkey32 must be exactly 32 bytes'
            );
        }

        $ffi = self::loadFfi($libPath);
        [$pkBuf] = self::toUint8Buf($ffi, $distributorPubkey32);
        [$tbBuf, $tbLen] = self::toUint8Buf($ffi, $trustBundleCose);
        [$licBuf, $licLen] = ($licenseCose !== null && $licenseCose !== '')
            ? self::toUint8Buf($ffi, $licenseCose)
            : [null, 0];

        $cbStruct = $storeCallbacks !== null ? self::buildCallbacksStruct($ffi, $storeCallbacks) : null;
        $outCtx = $ffi->new('AcapContext*');
        $outErr = $ffi->new('char*');

        $rc = $ffi->acap_context_create(
            $pkBuf,
            $dataDir,
            $tbBuf,
            $tbLen,
            $licBuf,
            $licLen,
            $localOrgId,
            $cbStruct !== null ? FFI::addr($cbStruct) : null,
            FFI::addr($outCtx),
            FFI::addr($outErr)
        );
        try {
            if ($rc !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($outErr) ? FFI::string($outErr) : 'acap_context_create failed';
                throw new AcapException($rc, $msg);
            }
            return new self($ffi, $outCtx, $cbStruct);
        } finally {
            if (!FFI::isNull($outErr)) {
                $ffi->acap_string_free($outErr);
            }
        }
    }

    /**
     * Reopens an existing AcapClient from persisted `<dataDir>/trust/current.acap-tb`.
     *
     * @param array{put: callable(string, string): void, get: callable(string): ?string, last_sync?: callable(): ?int}|null $storeCallbacks
     */
    public static function open(
        string $distributorPubkey32,
        string $dataDir,
        ?string $localOrgId = null,
        ?array $storeCallbacks = null,
        ?string $libPath = null
    ): self {
        if (strlen($distributorPubkey32) !== 32) {
            throw new AcapException(
                AcapException::ACAP_ERR_INVALID_ARG,
                'distributorPubkey32 must be exactly 32 bytes'
            );
        }

        $ffi = self::loadFfi($libPath);
        [$pkBuf] = self::toUint8Buf($ffi, $distributorPubkey32);
        $cbStruct = $storeCallbacks !== null ? self::buildCallbacksStruct($ffi, $storeCallbacks) : null;
        $outCtx = $ffi->new('AcapContext*');
        $outErr = $ffi->new('char*');

        $rc = $ffi->acap_context_open(
            $pkBuf,
            $dataDir,
            $localOrgId,
            $cbStruct !== null ? FFI::addr($cbStruct) : null,
            FFI::addr($outCtx),
            FFI::addr($outErr)
        );
        try {
            if ($rc !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($outErr) ? FFI::string($outErr) : 'acap_context_open failed';
                throw new AcapException($rc, $msg);
            }
            return new self($ffi, $outCtx, $cbStruct);
        } finally {
            if (!FFI::isNull($outErr)) {
                $ffi->acap_string_free($outErr);
            }
        }
    }

    /** @return array<string, mixed> */
    public function reloadTrustBundleBytes(string $bundleCose): array
    {
        $ctx = $this->requireCtx();
        [$buf, $len] = self::toUint8Buf($this->ffi, $bundleCose);
        $out = $this->ffi->acap_reload_trust_bundle_bytes($ctx, $buf, $len);
        /** @var array<string, mixed> */
        return self::consumeJsonOutput($this->ffi, $out) ?? [];
    }

    /** @return array<string, mixed> */
    public function reloadTrustBundleFromPath(string $path): array
    {
        $ctx = $this->requireCtx();
        $out = $this->ffi->acap_reload_trust_bundle_from_path($ctx, $path);
        /** @var array<string, mixed> */
        return self::consumeJsonOutput($this->ffi, $out) ?? [];
    }

    /** @return array<string, mixed> */
    public function reloadLicenseBytes(string $licenseCose): array
    {
        $ctx = $this->requireCtx();
        [$buf, $len] = self::toUint8Buf($this->ffi, $licenseCose);
        $out = $this->ffi->acap_reload_license_bytes($ctx, $buf, $len);
        /** @var array<string, mixed> */
        return self::consumeJsonOutput($this->ffi, $out) ?? [];
    }

    /**
     * Signs a PDF 100% offline, returning archival PDF bytes, canonical CBOR GenerationRecord
     * binary string, and decoded metadata array.
     *
     * @param array<string, mixed>|null $options
     * @return array{signed_pdf: string, generation_record_cbor: string, metadata: array<string, mixed>}
     */
    public function signPdf(
        string $pdfBytes,
        string $authorSecret32,
        string $mandateCose,
        ?array $options = null
    ): array {
        $ctx = $this->requireCtx();
        if (strlen($authorSecret32) !== 32) {
            throw new AcapException(
                AcapException::ACAP_ERR_INVALID_ARG,
                'authorSecret32 must be exactly 32 bytes'
            );
        }

        [$pdfBuf, $pdfLen] = self::toUint8Buf($this->ffi, $pdfBytes);
        [$secBuf] = self::toUint8Buf($this->ffi, $authorSecret32);
        [$mndBuf, $mndLen] = self::toUint8Buf($this->ffi, $mandateCose);
        $optsJson = $options !== null ? json_encode($options, JSON_THROW_ON_ERROR) : null;

        $out = $this->ffi->acap_sign_pdf($ctx, $pdfBuf, $pdfLen, $secBuf, $mndBuf, $mndLen, $optsJson);
        // Zeroize temporary FFI copy of the author private key immediately after signing.
        FFI::memset($secBuf, 0, 32);

        if (FFI::isNull($out)) {
            throw new AcapException(AcapException::ACAP_ERR_INTERNAL, 'acap_sign_pdf returned NULL');
        }
        try {
            $status = (int)$out->status_code;
            if ($status !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($out->error_message) ? FFI::string($out->error_message) : 'acap_sign_pdf failed';
                throw new AcapException($status, $msg);
            }
            $signedPdf = self::readBuffer($out->signed_pdf);
            $recordCbor = self::readBuffer($out->generation_record_cbor);
            $metaJson = !FFI::isNull($out->metadata_json) ? FFI::string($out->metadata_json) : '{}';
            /** @var array<string, mixed> $meta */
            $meta = json_decode($metaJson, true, 512, JSON_THROW_ON_ERROR);

            return [
                'signed_pdf' => $signedPdf,
                'generation_record_cbor' => $recordCbor,
                'metadata' => $meta,
            ];
        } finally {
            $this->ffi->acap_sign_output_free($out);
        }
    }

    /**
     * Verifies a signed PDF or printed QR image 100% offline (NEVER requires license.acap).
     *
     * @param array<string, mixed>|null $expectedContext
     * @return array<string, mixed>
     */
    public function verify(string $inputBytes, ?array $expectedContext = null): array
    {
        $ctx = $this->requireCtx();
        [$buf, $len] = self::toUint8Buf($this->ffi, $inputBytes);
        $expJson = $expectedContext !== null ? json_encode($expectedContext, JSON_THROW_ON_ERROR) : null;
        $out = $this->ffi->acap_verify($ctx, $buf, $len, $expJson);
        /** @var array<string, mixed> */
        return self::consumeJsonOutput($this->ffi, $out) ?? [];
    }

    /**
     * Inspects a signed PDF or printed QR image without cryptographic verification.
     *
     * @return array<string, mixed>|null
     */
    public function inspect(string $inputBytes): ?array
    {
        $ctx = $this->requireCtx();
        [$buf, $len] = self::toUint8Buf($this->ffi, $inputBytes);
        $out = $this->ffi->acap_inspect($ctx, $buf, $len);
        /** @var array<string, mixed>|null */
        return self::consumeJsonOutput($this->ffi, $out);
    }

    /**
     * Stamps a derivative print-ready PDF with a Level-H ACAP QR (zero keys, zero license).
     *
     * @param array<string, mixed>|null $options
     * @return array{stamped_pdf: string, qr_png: string, metadata: array<string, mixed>}
     */
    public function stampPdfForPrint(
        string $signedPdfBytes,
        ?array $options = null,
        ?string $centerLogoPng = null
    ): array {
        $ctx = $this->requireCtx();
        [$pdfBuf, $pdfLen] = self::toUint8Buf($this->ffi, $signedPdfBytes);
        $optsJson = $options !== null ? json_encode($options, JSON_THROW_ON_ERROR) : null;
        [$logoBuf, $logoLen] = ($centerLogoPng !== null && $centerLogoPng !== '')
            ? self::toUint8Buf($this->ffi, $centerLogoPng)
            : [null, 0];

        $out = $this->ffi->acap_stamp_pdf_for_print($ctx, $pdfBuf, $pdfLen, $optsJson, $logoBuf, $logoLen);
        if (FFI::isNull($out)) {
            throw new AcapException(AcapException::ACAP_ERR_INTERNAL, 'acap_stamp_pdf_for_print returned NULL');
        }
        try {
            $status = (int)$out->status_code;
            if ($status !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($out->error_message) ? FFI::string($out->error_message) : 'acap_stamp_pdf_for_print failed';
                throw new AcapException($status, $msg);
            }
            $stampedPdf = self::readBuffer($out->stamped_pdf);
            $qrPng = self::readBuffer($out->qr_png);
            $metaJson = !FFI::isNull($out->metadata_json) ? FFI::string($out->metadata_json) : '{}';
            /** @var array<string, mixed> $meta */
            $meta = json_decode($metaJson, true, 512, JSON_THROW_ON_ERROR);

            return [
                'stamped_pdf' => $stampedPdf,
                'qr_png' => $qrPng,
                'metadata' => $meta,
            ];
        } finally {
            $this->ffi->acap_stamp_output_free($out);
        }
    }

    private function requireCtx(): CData
    {
        if ($this->ctx === null) {
            throw new AcapException(AcapException::ACAP_ERR_INVALID_ARG, 'AcapClient context is closed');
        }
        return $this->ctx;
    }

    private static function defaultLibName(): string
    {
        return match (PHP_OS_FAMILY) {
            'Windows' => 'acap.dll',
            'Darwin' => 'libacap.dylib',
            default => 'libacap.so',
        };
    }

    /** @return array{0: ?CData, 1: int} */
    private static function toUint8Buf(FFI $ffi, string $bytes): array
    {
        $len = strlen($bytes);
        if ($len === 0) {
            return [null, 0];
        }
        $buf = $ffi->new("uint8_t[$len]");
        FFI::memcpy($buf, $bytes, $len);
        return [$buf, $len];
    }

    private static function readBuffer(CData $buf): string
    {
        $len = (int)$buf->len;
        if ($len <= 0 || FFI::isNull($buf->data)) {
            return '';
        }
        return FFI::string($buf->data, $len);
    }

    private static function consumeJsonOutput(FFI $ffi, ?CData $out): mixed
    {
        if ($out === null || FFI::isNull($out)) {
            throw new AcapException(AcapException::ACAP_ERR_INTERNAL, 'ACAP C-ABI returned NULL');
        }
        try {
            $status = (int)$out->status_code;
            if ($status !== AcapException::ACAP_OK) {
                $msg = !FFI::isNull($out->error_message) ? FFI::string($out->error_message) : 'ACAP operation failed';
                throw new AcapException($status, $msg);
            }
            if (FFI::isNull($out->json)) {
                return null;
            }
            return json_decode(FFI::string($out->json), true, 512, JSON_THROW_ON_ERROR);
        } finally {
            $ffi->acap_json_output_free($out);
        }
    }

    /**
     * @param array{put: callable(string, string): void, get: callable(string): ?string, last_sync?: callable(): ?int} $callbacks
     */
    private static function buildCallbacksStruct(FFI $ffi, array $callbacks): CData
    {
        $struct = $ffi->new('AcapStoreCallbacks');
        $struct->user_data = null;

        $putFn = $callbacks['put'];
        $getFn = $callbacks['get'];
        $lastSyncFn = $callbacks['last_sync'] ?? null;

        $struct->put_fn = static function (?CData $ud, CData $shaPtr, CData $recPtr, int $recLen) use ($putFn): int {
            try {
                $sha = FFI::string($shaPtr, 32);
                $cbor = $recLen > 0 ? FFI::string($recPtr, $recLen) : '';
                $putFn($sha, $cbor);
                return 0;
            } catch (\Throwable) {
                return -1;
            }
        };

        $struct->get_fn = static function (?CData $ud, CData $shaPtr, CData $outData, CData $outLen) use ($ffi, $getFn): int {
            try {
                $sha = FFI::string($shaPtr, 32);
                $found = $getFn($sha);
                if ($found === null) {
                    $outData[0] = null;
                    $outLen[0] = 0;
                    return 0;
                }
                $len = strlen($found);
                if ($len === 0) {
                    $outData[0] = null;
                    $outLen[0] = 0;
                    return 1;
                }
                // Allocate unmanaged buffer owned by free_fn (owned=false) so it survives callback exit.
                $native = $ffi->new("uint8_t[$len]", false);
                FFI::memcpy($native, $found, $len);
                $outData[0] = $ffi->cast('uint8_t*', $native);
                $outLen[0] = $len;
                return 1;
            } catch (\Throwable) {
                return -1;
            }
        };

        $struct->free_fn = static function (?CData $ud, ?CData $data, int $len): void {
            if ($data !== null && !FFI::isNull($data)) {
                FFI::free($data);
            }
        };

        $struct->last_sync_fn = $lastSyncFn !== null
            ? static function (?CData $ud, CData $outSecs) use ($lastSyncFn): int {
                try {
                    $ts = $lastSyncFn();
                    if ($ts === null) {
                        return 0;
                    }
                    $outSecs[0] = (int)$ts;
                    return 1;
                } catch (\Throwable) {
                    return -1;
                }
            }
            : null;

        return $struct;
    }
}
