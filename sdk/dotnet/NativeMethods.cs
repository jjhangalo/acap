using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Hangalo.Acap.Sdk;

/// <summary>
/// Low-level .NET 8.0 source-generated <see cref="LibraryImportAttribute"/> P/Invoke declarations
/// matching <c>crates/acap-ffi/include/acap.h</c> 1:1.
/// </summary>
internal static unsafe partial class NativeMethods
{
    private const string LibName = "acap";

    [StructLayout(LayoutKind.Sequential)]
    internal struct AcapBuffer
    {
        public byte* Data;
        public nuint Len;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AcapSignOutput
    {
        public int StatusCode;
        public byte* ErrorMessage;
        public AcapBuffer SignedPdf;
        public AcapBuffer GenerationRecordCbor;
        public byte* MetadataJson;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AcapStampOutput
    {
        public int StatusCode;
        public byte* ErrorMessage;
        public AcapBuffer StampedPdf;
        public AcapBuffer QrPng;
        public byte* MetadataJson;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AcapJsonOutput
    {
        public int StatusCode;
        public byte* ErrorMessage;
        public byte* Json;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AcapStoreCallbacks
    {
        public IntPtr UserData;
        public delegate* unmanaged[Cdecl]<IntPtr, byte*, byte*, nuint, int> PutFn;
        public delegate* unmanaged[Cdecl]<IntPtr, byte*, byte**, nuint*, int> GetFn;
        public delegate* unmanaged[Cdecl]<IntPtr, byte*, nuint, void> FreeFn;
        public delegate* unmanaged[Cdecl]<IntPtr, long*, int> LastSyncFn;
    }

    [LibraryImport(LibName, EntryPoint = "acap_version")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial byte* Version();

    [LibraryImport(LibName, EntryPoint = "acap_context_create", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ContextCreate(
        byte* distributorPubkey32,
        string dataDir,
        byte* trustBundleCose,
        nuint trustBundleLen,
        byte* licenseCose,
        nuint licenseLen,
        string? localOrgId,
        AcapStoreCallbacks* callbacks,
        out IntPtr outCtx,
        out byte* outError);

    [LibraryImport(LibName, EntryPoint = "acap_context_open", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int ContextOpen(
        byte* distributorPubkey32,
        string dataDir,
        string? localOrgId,
        AcapStoreCallbacks* callbacks,
        out IntPtr outCtx,
        out byte* outError);

    [LibraryImport(LibName, EntryPoint = "acap_context_destroy")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void ContextDestroy(IntPtr ctx);

    [LibraryImport(LibName, EntryPoint = "acap_reload_trust_bundle_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* ReloadTrustBundleBytes(
        IntPtr ctx,
        byte* bundleCose,
        nuint bundleLen);

    [LibraryImport(LibName, EntryPoint = "acap_reload_trust_bundle_from_path", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* ReloadTrustBundleFromPath(
        IntPtr ctx,
        string path);

    [LibraryImport(LibName, EntryPoint = "acap_reload_license_bytes")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* ReloadLicenseBytes(
        IntPtr ctx,
        byte* licenseCose,
        nuint licenseLen);

    [LibraryImport(LibName, EntryPoint = "acap_sign_pdf", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapSignOutput* SignPdf(
        IntPtr ctx,
        byte* pdfBytes,
        nuint pdfLen,
        byte* authorSecret32,
        byte* mandateCose,
        nuint mandateLen,
        string? optionsJson);

    [LibraryImport(LibName, EntryPoint = "acap_verify", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* Verify(
        IntPtr ctx,
        byte* inputBytes,
        nuint inputLen,
        string? expectedContextJson);

    [LibraryImport(LibName, EntryPoint = "acap_inspect")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* Inspect(
        IntPtr ctx,
        byte* inputBytes,
        nuint inputLen);

    [LibraryImport(LibName, EntryPoint = "acap_stamp_pdf_for_print", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapStampOutput* StampPdfForPrint(
        IntPtr ctx,
        byte* signedPdfBytes,
        nuint signedPdfLen,
        string? optionsJson,
        byte* centerLogoPng,
        nuint centerLogoLen);

    [LibraryImport(LibName, EntryPoint = "acap_detect_existing_page_qrs")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial AcapJsonOutput* DetectExistingPageQrs(
        byte* pdfBytes,
        nuint pdfLen,
        uint pageNumber);

    [LibraryImport(LibName, EntryPoint = "acap_create_sample_pdf", StringMarshalling = StringMarshalling.Utf8)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int CreateSamplePdf(
        string? title,
        string? bodyLinesJson,
        out AcapBuffer outPdf,
        out byte* outError);

    [LibraryImport(LibName, EntryPoint = "acap_sign_output_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void SignOutputFree(AcapSignOutput* output);

    [LibraryImport(LibName, EntryPoint = "acap_stamp_output_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void StampOutputFree(AcapStampOutput* output);

    [LibraryImport(LibName, EntryPoint = "acap_json_output_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void JsonOutputFree(AcapJsonOutput* output);

    [LibraryImport(LibName, EntryPoint = "acap_buffer_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void BufferFree(ref AcapBuffer buffer);

    [LibraryImport(LibName, EntryPoint = "acap_string_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial void StringFree(byte* str);
}
