package ao.hangalo.acap;

/**
 * Typed exception raised when an ACAP native C-ABI call returns a non-zero {@code AcapStatusCode}.
 */
public final class AcapException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public static final int ACAP_OK = 0;
    public static final int ACAP_ERR_INVALID_ARG = 1;

    public static final int ACAP_ERR_LICENSE_MISSING = 10;
    public static final int ACAP_ERR_LICENSE_INVALID = 11;
    public static final int ACAP_ERR_LICENSE_EXPIRED = 12;
    public static final int ACAP_ERR_LICENSE_NOT_YET_VALID = 13;
    public static final int ACAP_ERR_LICENSE_ORG_NOT_AUTHORIZED = 14;
    public static final int ACAP_ERR_LICENSE_FEATURE_NOT_ENABLED = 15;

    public static final int ACAP_ERR_TRUST_BUNDLE_ROLLBACK = 20;
    public static final int ACAP_ERR_TRUST_BUNDLE_EXPIRED = 21;
    public static final int ACAP_ERR_CLOCK_ANOMALY = 22;

    public static final int ACAP_ERR_QR_MODULE_TOO_SMALL = 30;
    public static final int ACAP_ERR_QR_LOGO_TOO_LARGE = 31;
    public static final int ACAP_ERR_QR_PREFLIGHT_UNREADABLE = 32;
    public static final int ACAP_ERR_QR_COLLISION = 33;
    public static final int ACAP_ERR_CRITICAL_FIELDS_TOO_LARGE = 34;

    public static final int ACAP_ERR_CRYPTO = 40;
    public static final int ACAP_ERR_PDF = 41;
    public static final int ACAP_ERR_STORE = 42;

    public static final int ACAP_ERR_INTERNAL = 99;

    private final int statusCode;

    public AcapException(int statusCode, String message) {
        super("[ACAP " + statusCode + "] " + message);
        this.statusCode = statusCode;
    }

    public int getStatusCode() {
        return statusCode;
    }
}
