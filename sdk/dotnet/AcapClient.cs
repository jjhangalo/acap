using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Hangalo.Acap.Sdk;

/// <summary>
/// Pluggable SQL / NoSQL / S3 backend for ACAP <c>GenerationRecord</c> CBOR blobs (v1.6 §4.3).
/// </summary>
public interface IAcapStoreBackend
{
    void PutRecord(ReadOnlySpan<byte> envelopeSha256, ReadOnlySpan<byte> recordCbor);
    byte[]? GetRecord(ReadOnlySpan<byte> envelopeSha256);
    long? LastSyncAtUnixSeconds() => null;
}

/// <summary>
/// Immutable result of <see cref="AcapClient.SignPdf"/>.
/// </summary>
public sealed record AcapSignResult(
    byte[] SignedPdf,
    byte[] GenerationRecordCbor,
    string MetadataJson);

/// <summary>
/// Immutable result of <see cref="AcapClient.StampPdfForPrint"/>.
/// </summary>
public sealed record AcapStampResult(
    byte[] StampedPdf,
    byte[] QrPng,
    string MetadataJson);

/// <summary>
/// Thread-safe, NativeAOT-compatible .NET 8.0 client wrapping the ACAP C-ABI (<c>libacap</c>).
/// </summary>
public sealed unsafe class AcapClient : IDisposable
{
    private IntPtr _ctx;
    private GCHandle _storeHandle;
    private bool _disposed;

    private AcapClient(IntPtr ctx, GCHandle storeHandle)
    {
        _ctx = ctx;
        _storeHandle = storeHandle;
    }

    ~AcapClient()
    {
        Dispose(disposing: false);
    }

    /// <summary>Returns the compiled ACAP native engine version string.</summary>
    public static string Version()
    {
        byte* ptr = NativeMethods.Version();
        return Marshal.PtrToStringUTF8((IntPtr)ptr) ?? string.Empty;
    }

    /// <summary>Generates a minimal valid single-page PDF via <c>acap_create_sample_pdf</c>.</summary>
    public static byte[] CreateSamplePdf(string? title = null, string? bodyLinesJson = null)
    {
        int rc = NativeMethods.CreateSamplePdf(title, bodyLinesJson, out var buf, out byte* errPtr);
        try
        {
            if (rc != (int)AcapStatusCode.Ok)
            {
                string msg = ReadUtf8(errPtr) ?? "acap_create_sample_pdf failed";
                throw new AcapException(rc, msg);
            }
            return CopyBuffer(buf);
        }
        finally
        {
            NativeMethods.BufferFree(ref buf);
            if (errPtr != null)
            {
                NativeMethods.StringFree(errPtr);
            }
        }
    }

    /// <summary>Detects pre-existing QR codes (e.g. Angolan AGT fiscal QR) on a 1-indexed PDF page.</summary>
    public static string DetectExistingPageQrs(ReadOnlySpan<byte> pdfBytes, uint pageNumber = 1)
    {
        fixed (byte* pdfPtr = pdfBytes)
        {
            NativeMethods.AcapJsonOutput* outPtr =
                NativeMethods.DetectExistingPageQrs(pdfPtr, (nuint)pdfBytes.Length, pageNumber);
            return ConsumeJsonOutput(outPtr);
        }
    }

    /// <summary>
    /// Creates a new <see cref="AcapClient"/>, verifying <paramref name="trustBundleCose"/> (and
    /// optional <paramref name="licenseCose"/>) against <paramref name="distributorPubkey32"/>.
    /// </summary>
    public static AcapClient Create(
        ReadOnlySpan<byte> distributorPubkey32,
        string dataDir,
        ReadOnlySpan<byte> trustBundleCose,
        ReadOnlySpan<byte> licenseCose = default,
        string? localOrgId = null,
        IAcapStoreBackend? storeBackend = null)
    {
        if (distributorPubkey32.Length != 32)
        {
            throw new AcapException(
                (int)AcapStatusCode.ErrInvalidArg,
                $"distributorPubkey32 must be exactly 32 bytes (got {distributorPubkey32.Length})");
        }

        GCHandle storeHandle = default;
        NativeMethods.AcapStoreCallbacks callbacks = default;
        NativeMethods.AcapStoreCallbacks* cbPtr = null;

        if (storeBackend is not null)
        {
            storeHandle = GCHandle.Alloc(storeBackend);
            callbacks = BuildCallbacks(storeHandle);
            cbPtr = &callbacks;
        }

        try
        {
            fixed (byte* pkPtr = distributorPubkey32)
            fixed (byte* tbPtr = trustBundleCose)
            fixed (byte* licPtr = licenseCose)
            {
                int rc = NativeMethods.ContextCreate(
                    pkPtr,
                    dataDir,
                    tbPtr,
                    (nuint)trustBundleCose.Length,
                    licenseCose.IsEmpty ? null : licPtr,
                    (nuint)licenseCose.Length,
                    localOrgId,
                    cbPtr,
                    out IntPtr ctx,
                    out byte* errPtr);
                try
                {
                    if (rc != (int)AcapStatusCode.Ok)
                    {
                        string msg = ReadUtf8(errPtr) ?? "acap_context_create failed";
                        throw new AcapException(rc, msg);
                    }
                    return new AcapClient(ctx, storeHandle);
                }
                finally
                {
                    if (errPtr != null)
                    {
                        NativeMethods.StringFree(errPtr);
                    }
                }
            }
        }
        catch
        {
            if (storeHandle.IsAllocated)
            {
                storeHandle.Free();
            }
            throw;
        }
    }

    /// <summary>Reopens an existing <see cref="AcapClient"/> from persisted <c>&lt;dataDir&gt;/trust/current.acap-tb</c>.</summary>
    public static AcapClient Open(
        ReadOnlySpan<byte> distributorPubkey32,
        string dataDir,
        string? localOrgId = null,
        IAcapStoreBackend? storeBackend = null)
    {
        if (distributorPubkey32.Length != 32)
        {
            throw new AcapException(
                (int)AcapStatusCode.ErrInvalidArg,
                $"distributorPubkey32 must be exactly 32 bytes (got {distributorPubkey32.Length})");
        }

        GCHandle storeHandle = default;
        NativeMethods.AcapStoreCallbacks callbacks = default;
        NativeMethods.AcapStoreCallbacks* cbPtr = null;

        if (storeBackend is not null)
        {
            storeHandle = GCHandle.Alloc(storeBackend);
            callbacks = BuildCallbacks(storeHandle);
            cbPtr = &callbacks;
        }

        try
        {
            fixed (byte* pkPtr = distributorPubkey32)
            {
                int rc = NativeMethods.ContextOpen(
                    pkPtr,
                    dataDir,
                    localOrgId,
                    cbPtr,
                    out IntPtr ctx,
                    out byte* errPtr);
                try
                {
                    if (rc != (int)AcapStatusCode.Ok)
                    {
                        string msg = ReadUtf8(errPtr) ?? "acap_context_open failed";
                        throw new AcapException(rc, msg);
                    }
                    return new AcapClient(ctx, storeHandle);
                }
                finally
                {
                    if (errPtr != null)
                    {
                        NativeMethods.StringFree(errPtr);
                    }
                }
            }
        }
        catch
        {
            if (storeHandle.IsAllocated)
            {
                storeHandle.Free();
            }
            throw;
        }
    }

    public string ReloadTrustBundleBytes(ReadOnlySpan<byte> bundleCose)
    {
        EnsureNotDisposed();
        fixed (byte* ptr = bundleCose)
        {
            return ConsumeJsonOutput(NativeMethods.ReloadTrustBundleBytes(_ctx, ptr, (nuint)bundleCose.Length));
        }
    }

    public string ReloadTrustBundleFromPath(string path)
    {
        EnsureNotDisposed();
        return ConsumeJsonOutput(NativeMethods.ReloadTrustBundleFromPath(_ctx, path));
    }

    public string ReloadLicenseBytes(ReadOnlySpan<byte> licenseCose)
    {
        EnsureNotDisposed();
        fixed (byte* ptr = licenseCose)
        {
            return ConsumeJsonOutput(NativeMethods.ReloadLicenseBytes(_ctx, ptr, (nuint)licenseCose.Length));
        }
    }

    /// <summary>Signs a PDF 100% offline, returning archival PDF + canonical CBOR GenerationRecord.</summary>
    public AcapSignResult SignPdf(
        ReadOnlySpan<byte> pdfBytes,
        ReadOnlySpan<byte> authorSecret32,
        ReadOnlySpan<byte> mandateCose,
        string? optionsJson = null)
    {
        EnsureNotDisposed();
        if (authorSecret32.Length != 32)
        {
            throw new AcapException(
                (int)AcapStatusCode.ErrInvalidArg,
                $"authorSecret32 must be exactly 32 bytes (got {authorSecret32.Length})");
        }

        fixed (byte* pdfPtr = pdfBytes)
        fixed (byte* secPtr = authorSecret32)
        fixed (byte* mndPtr = mandateCose)
        {
            NativeMethods.AcapSignOutput* outPtr = NativeMethods.SignPdf(
                _ctx,
                pdfPtr,
                (nuint)pdfBytes.Length,
                secPtr,
                mndPtr,
                (nuint)mandateCose.Length,
                optionsJson);

            if (outPtr == null)
            {
                throw new AcapException((int)AcapStatusCode.ErrInternal, "acap_sign_pdf returned NULL");
            }
            try
            {
                if (outPtr->StatusCode != (int)AcapStatusCode.Ok)
                {
                    string msg = ReadUtf8(outPtr->ErrorMessage) ?? "acap_sign_pdf failed";
                    throw new AcapException(outPtr->StatusCode, msg);
                }
                return new AcapSignResult(
                    CopyBuffer(outPtr->SignedPdf),
                    CopyBuffer(outPtr->GenerationRecordCbor),
                    ReadUtf8(outPtr->MetadataJson) ?? "{}");
            }
            finally
            {
                NativeMethods.SignOutputFree(outPtr);
            }
        }
    }

    /// <summary>Verifies a signed PDF or printed QR image 100% offline (NEVER requires license.acap).</summary>
    public string Verify(ReadOnlySpan<byte> inputBytes, string? expectedContextJson = null)
    {
        EnsureNotDisposed();
        fixed (byte* ptr = inputBytes)
        {
            return ConsumeJsonOutput(NativeMethods.Verify(_ctx, ptr, (nuint)inputBytes.Length, expectedContextJson));
        }
    }

    /// <summary>Inspects a signed PDF or printed QR image without cryptographic verification.</summary>
    public string Inspect(ReadOnlySpan<byte> inputBytes)
    {
        EnsureNotDisposed();
        fixed (byte* ptr = inputBytes)
        {
            return ConsumeJsonOutput(NativeMethods.Inspect(_ctx, ptr, (nuint)inputBytes.Length));
        }
    }

    /// <summary>Stamps a derivative print-ready PDF with a Level-H ACAP QR (zero keys, zero license).</summary>
    public AcapStampResult StampPdfForPrint(
        ReadOnlySpan<byte> signedPdfBytes,
        string? optionsJson = null,
        ReadOnlySpan<byte> centerLogoPng = default)
    {
        EnsureNotDisposed();
        fixed (byte* pdfPtr = signedPdfBytes)
        fixed (byte* logoPtr = centerLogoPng)
        {
            NativeMethods.AcapStampOutput* outPtr = NativeMethods.StampPdfForPrint(
                _ctx,
                pdfPtr,
                (nuint)signedPdfBytes.Length,
                optionsJson,
                centerLogoPng.IsEmpty ? null : logoPtr,
                (nuint)centerLogoPng.Length);

            if (outPtr == null)
            {
                throw new AcapException(
                    (int)AcapStatusCode.ErrInternal,
                    "acap_stamp_pdf_for_print returned NULL");
            }
            try
            {
                if (outPtr->StatusCode != (int)AcapStatusCode.Ok)
                {
                    string msg = ReadUtf8(outPtr->ErrorMessage) ?? "acap_stamp_pdf_for_print failed";
                    throw new AcapException(outPtr->StatusCode, msg);
                }
                return new AcapStampResult(
                    CopyBuffer(outPtr->StampedPdf),
                    CopyBuffer(outPtr->QrPng),
                    ReadUtf8(outPtr->MetadataJson) ?? "{}");
            }
            finally
            {
                NativeMethods.StampOutputFree(outPtr);
            }
        }
    }

    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    private void Dispose(bool disposing)
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        if (_ctx != IntPtr.Zero)
        {
            NativeMethods.ContextDestroy(_ctx);
            _ctx = IntPtr.Zero;
        }
        if (_storeHandle.IsAllocated)
        {
            _storeHandle.Free();
        }
    }

    private void EnsureNotDisposed()
    {
        if (_disposed || _ctx == IntPtr.Zero)
        {
            throw new ObjectDisposedException(nameof(AcapClient));
        }
    }

    private static string ConsumeJsonOutput(NativeMethods.AcapJsonOutput* outPtr)
    {
        if (outPtr == null)
        {
            throw new AcapException((int)AcapStatusCode.ErrInternal, "ACAP C-ABI returned NULL");
        }
        try
        {
            if (outPtr->StatusCode != (int)AcapStatusCode.Ok)
            {
                string msg = ReadUtf8(outPtr->ErrorMessage) ?? "ACAP operation failed";
                throw new AcapException(outPtr->StatusCode, msg);
            }
            return ReadUtf8(outPtr->Json) ?? string.Empty;
        }
        finally
        {
            NativeMethods.JsonOutputFree(outPtr);
        }
    }

    private static string? ReadUtf8(byte* ptr)
    {
        return ptr == null ? null : Marshal.PtrToStringUTF8((IntPtr)ptr);
    }

    private static byte[] CopyBuffer(NativeMethods.AcapBuffer buf)
    {
        if (buf.Data == null || buf.Len == 0)
        {
            return Array.Empty<byte>();
        }
        int len = checked((int)buf.Len);
        byte[] result = new byte[len];
        new ReadOnlySpan<byte>(buf.Data, len).CopyTo(result);
        return result;
    }

    private static NativeMethods.AcapStoreCallbacks BuildCallbacks(GCHandle storeHandle)
    {
        return new NativeMethods.AcapStoreCallbacks
        {
            UserData = GCHandle.ToIntPtr(storeHandle),
            PutFn = &OnStorePut,
            GetFn = &OnStoreGet,
            FreeFn = &OnStoreFree,
            LastSyncFn = &OnStoreLastSync,
        };
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnStorePut(IntPtr userData, byte* sha256Ptr, byte* recordCborPtr, nuint recordCborLen)
    {
        try
        {
            var backend = (IAcapStoreBackend)GCHandle.FromIntPtr(userData).Target!;
            var sha = new ReadOnlySpan<byte>(sha256Ptr, 32);
            var cbor = recordCborLen == 0
                ? ReadOnlySpan<byte>.Empty
                : new ReadOnlySpan<byte>(recordCborPtr, checked((int)recordCborLen));
            backend.PutRecord(sha, cbor);
            return 0;
        }
        catch
        {
            return -1;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnStoreGet(IntPtr userData, byte* sha256Ptr, byte** outData, nuint* outLen)
    {
        *outData = null;
        *outLen = 0;
        try
        {
            var backend = (IAcapStoreBackend)GCHandle.FromIntPtr(userData).Target!;
            byte[]? found = backend.GetRecord(new ReadOnlySpan<byte>(sha256Ptr, 32));
            if (found is null)
            {
                return 0;
            }
            if (found.Length == 0)
            {
                return 1;
            }
            byte* nativeBuf = (byte*)NativeMemory.Alloc((nuint)found.Length);
            found.AsSpan().CopyTo(new Span<byte>(nativeBuf, found.Length));
            *outData = nativeBuf;
            *outLen = (nuint)found.Length;
            return 1;
        }
        catch
        {
            return -1;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnStoreFree(IntPtr userData, byte* data, nuint len)
    {
        if (data != null)
        {
            NativeMemory.Free(data);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnStoreLastSync(IntPtr userData, long* outUnixSecs)
    {
        try
        {
            var backend = (IAcapStoreBackend)GCHandle.FromIntPtr(userData).Target!;
            long? ts = backend.LastSyncAtUnixSeconds();
            if (!ts.HasValue)
            {
                return 0;
            }
            *outUnixSecs = ts.Value;
            return 1;
        }
        catch
        {
            return -1;
        }
    }
}
