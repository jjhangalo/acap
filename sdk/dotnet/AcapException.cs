namespace Hangalo.Acap.Sdk;

/// <summary>
/// Typed status codes matching <c>AcapStatusCode</c> in <c>crates/acap-ffi/include/acap.h</c> 1:1.
/// </summary>
public enum AcapStatusCode : int
{
    Ok = 0,
    ErrInvalidArg = 1,

    ErrLicenseMissing = 10,
    ErrLicenseInvalid = 11,
    ErrLicenseExpired = 12,
    ErrLicenseNotYetValid = 13,
    ErrLicenseOrgNotAuthorized = 14,
    ErrLicenseFeatureNotEnabled = 15,

    ErrTrustBundleRollback = 20,
    ErrTrustBundleExpired = 21,
    ErrClockAnomaly = 22,

    ErrQrModuleTooSmall = 30,
    ErrQrLogoTooLarge = 31,
    ErrQrPreflightUnreadable = 32,
    ErrQrCollision = 33,
    ErrCriticalFieldsTooLarge = 34,

    ErrCrypto = 40,
    ErrPdf = 41,
    ErrStore = 42,

    ErrInternal = 99,
}

/// <summary>
/// Typed exception thrown when an ACAP native C-ABI call returns a non-zero <see cref="AcapStatusCode"/>.
/// </summary>
public sealed class AcapException : Exception
{
    public AcapStatusCode StatusCode { get; }
    public int RawStatusCode { get; }

    public AcapException(int statusCode, string message)
        : base($"[ACAP {statusCode}] {message}")
    {
        RawStatusCode = statusCode;
        StatusCode = Enum.IsDefined(typeof(AcapStatusCode), statusCode)
            ? (AcapStatusCode)statusCode
            : AcapStatusCode.ErrInternal;
    }
}
