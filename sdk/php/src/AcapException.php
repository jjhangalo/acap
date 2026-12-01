<?php

declare(strict_types=1);

namespace Hangalo\Acap;

use RuntimeException;

/**
 * Typed exception thrown when an ACAP native C-ABI call returns a non-zero AcapStatusCode.
 */
final class AcapException extends RuntimeException
{
    public const ACAP_OK = 0;
    public const ACAP_ERR_INVALID_ARG = 1;

    public const ACAP_ERR_LICENSE_MISSING = 10;
    public const ACAP_ERR_LICENSE_INVALID = 11;
    public const ACAP_ERR_LICENSE_EXPIRED = 12;
    public const ACAP_ERR_LICENSE_NOT_YET_VALID = 13;
    public const ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED = 14;
    public const ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED = 15;

    public const ACAP_ERR_TRUST_BUNDLE_ROLLBACK = 20;
    public const ACAP_ERR_TRUST_BUNDLE_EXPIRED = 21;
    public const ACAP_ERR_CLOCK_ANOMALY = 22;

    public const ACAP_ERR_QR_MODULE_TOO_SMALL = 30;
    public const ACAP_ERR_QR_LOGO_TOO_LARGE = 31;
    public const ACAP_ERR_QR_PREFLIGHT_UNREADABLE = 32;
    public const ACAP_ERR_QR_COLLISION = 33;
    public const ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE = 34;

    public const ACAP_ERR_CRYPTO = 40;
    public const ACAP_ERR_PDF = 41;
    public const ACAP_ERR_STORE = 42;

    public const ACAP_ERR_INTERNAL = 99;

    public function __construct(
        private readonly int $statusCode,
        string $message
    ) {
        parent::__construct(sprintf('[ACAP %d] %s', $statusCode, $message), $statusCode);
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }
}
