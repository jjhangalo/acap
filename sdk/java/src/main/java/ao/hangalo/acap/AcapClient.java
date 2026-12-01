package ao.hangalo.acap;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Official Java 22+ Foreign Function &amp; Memory (FFM) API client for the AuthorityEnvelope (ACAP)
 * native C-ABI library ({@code libacap.so} / {@code acap.dll} / {@code libacap.dylib}).
 *
 * <p>Requires zero external Maven dependencies. Run with {@code --enable-native-access=ALL-UNNAMED}
 * (or the module name of your application).
 */
@SuppressWarnings("restricted")
public final class AcapClient implements AutoCloseable {

    /** Pluggable SQL/NoSQL/S3 persistence backend for {@code GenerationRecord} CBOR blobs (v1.6 §4.3). */
    public interface StoreBackend {
        void putRecord(byte[] envelopeSha256, byte[] recordCbor);

        Optional<byte[]> getRecord(byte[] envelopeSha256);

        default OptionalLong lastSyncAt() {
            return OptionalLong.empty();
        }
    }

    // -----------------------------------------------------------------------
    // Native struct layouts matching crates/acap-ffi/include/acap.h 1:1 (LP64/LLP64)
    // -----------------------------------------------------------------------

    private static final StructLayout ACAP_BUFFER_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("data"),
            ValueLayout.JAVA_LONG.withName("len")
    );

    private static final StructLayout ACAP_SIGN_OUTPUT_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("status_code"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("error_message"),
            ACAP_BUFFER_LAYOUT.withName("signed_pdf"),
            ACAP_BUFFER_LAYOUT.withName("generation_record_cbor"),
            ValueLayout.ADDRESS.withName("metadata_json")
    );

    private static final StructLayout ACAP_STAMP_OUTPUT_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("status_code"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("error_message"),
            ACAP_BUFFER_LAYOUT.withName("stamped_pdf"),
            ACAP_BUFFER_LAYOUT.withName("qr_png"),
            ValueLayout.ADDRESS.withName("metadata_json")
    );

    private static final StructLayout ACAP_JSON_OUTPUT_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("status_code"),
            MemoryLayout.paddingLayout(4),
            ValueLayout.ADDRESS.withName("error_message"),
            ValueLayout.ADDRESS.withName("json")
    );

    private static final StructLayout ACAP_STORE_CALLBACKS_LAYOUT = MemoryLayout.structLayout(
            ValueLayout.ADDRESS.withName("user_data"),
            ValueLayout.ADDRESS.withName("put_fn"),
            ValueLayout.ADDRESS.withName("get_fn"),
            ValueLayout.ADDRESS.withName("free_fn"),
            ValueLayout.ADDRESS.withName("last_sync_fn")
    );

    private static final long OFF_STATUS = 0;
    private static final long OFF_ERROR_MSG = 8;
    private static final long OFF_JSON = 16;

    private static final long OFF_SIGN_PDF_DATA = 16;
    private static final long OFF_SIGN_PDF_LEN = 24;
    private static final long OFF_SIGN_CBOR_DATA = 32;
    private static final long OFF_SIGN_CBOR_LEN = 40;
    private static final long OFF_SIGN_META = 48;

    private static final long OFF_STAMP_PDF_DATA = 16;
    private static final long OFF_STAMP_PDF_LEN = 24;
    private static final long OFF_STAMP_QR_DATA = 32;
    private static final long OFF_STAMP_QR_LEN = 40;
    private static final long OFF_STAMP_META = 48;

    private static final ConcurrentHashMap<String, NativeHandles> LIB_CACHE = new ConcurrentHashMap<>();

    private final NativeHandles handles;
    private final MemorySegment ctxHandle;
    private final Arena callbackArena;
    private final CallbackBridge callbackBridge;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    private AcapClient(
            NativeHandles handles,
            MemorySegment ctxHandle,
            Arena callbackArena,
            CallbackBridge callbackBridge
    ) {
        this.handles = handles;
        this.ctxHandle = ctxHandle;
        this.callbackArena = callbackArena;
        this.callbackBridge = callbackBridge;
    }

    /** Returns the compiled ACAP engine version string (e.g. {@code "0.1.0"}). */
    public static String version(Path libPath) {
        NativeHandles h = loadNative(libPath);
        try {
            MemorySegment ptr = (MemorySegment) h.acapVersion.invokeExact();
            return readCString(ptr);
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    public static String version() {
        return version(null);
    }

    /** Generates a minimal valid single-page sample PDF via {@code acap_create_sample_pdf}. */
    public static byte[] createSamplePdf(String title, String bodyLinesJson, Path libPath) {
        NativeHandles h = loadNative(libPath);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment titleSeg = toCString(arena, title);
            MemorySegment linesSeg = toCString(arena, bodyLinesJson);
            MemorySegment outBuf = arena.allocate(ACAP_BUFFER_LAYOUT);
            MemorySegment outErr = arena.allocate(ValueLayout.ADDRESS);

            int rc = (int) h.acapCreateSamplePdf.invokeExact(titleSeg, linesSeg, outBuf, outErr);
            MemorySegment errPtr = outErr.get(ValueLayout.ADDRESS, 0);
            try {
                if (rc != AcapException.ACAP_OK) {
                    String msg = readCString(errPtr);
                    throw new AcapException(rc, msg.isEmpty() ? "acap_create_sample_pdf failed" : msg);
                }
                MemorySegment dataPtr = outBuf.get(ValueLayout.ADDRESS, 0);
                long len = outBuf.get(ValueLayout.JAVA_LONG, 8);
                return readBytes(dataPtr, len);
            } finally {
                h.acapBufferFree.invokeExact(outBuf);
                if (!errPtr.equals(MemorySegment.NULL)) {
                    h.acapStringFree.invokeExact(errPtr);
                }
            }
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Detects pre-existing QR codes (e.g. Angolan AGT fiscal QRs) on a 1-indexed PDF page. */
    public static String detectExistingPageQrs(byte[] pdfBytes, int pageNumber, Path libPath) {
        NativeHandles h = loadNative(libPath);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pdfSeg = toByteSegment(arena, pdfBytes);
            long pdfLen = pdfBytes == null ? 0L : pdfBytes.length;
            MemorySegment outPtr = (MemorySegment) h.acapDetectExistingPageQrs.invokeExact(
                    pdfSeg, pdfLen, pageNumber
            );
            return consumeJsonOutput(h, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /**
     * Creates a new {@link AcapClient}, verifying {@code trustBundleCose} (and optional
     * {@code licenseCose}) against {@code distributorPubkey32}.
     */
    public static AcapClient create(
            byte[] distributorPubkey32,
            Path dataDir,
            byte[] trustBundleCose,
            byte[] licenseCose,
            String localOrgId,
            StoreBackend storeBackend,
            Path libPath
    ) {
        if (distributorPubkey32 == null || distributorPubkey32.length != 32) {
            throw new AcapException(
                    AcapException.ACAP_ERR_INVALID_ARG,
                    "distributorPubkey32 must be exactly 32 bytes"
            );
        }
        NativeHandles h = loadNative(libPath);
        Arena cbArena = storeBackend != null ? Arena.ofShared() : null;
        CallbackBridge bridge = null;
        try (Arena callArena = Arena.ofConfined()) {
            MemorySegment pkSeg = toByteSegment(callArena, distributorPubkey32);
            MemorySegment dirSeg = toCString(callArena, dataDir.toString());
            MemorySegment tbSeg = toByteSegment(callArena, trustBundleCose);
            long tbLen = trustBundleCose == null ? 0L : trustBundleCose.length;
            MemorySegment licSeg = toByteSegment(callArena, licenseCose);
            long licLen = licenseCose == null ? 0L : licenseCose.length;
            MemorySegment orgSeg = toCString(callArena, localOrgId);

            MemorySegment cbSeg = MemorySegment.NULL;
            if (storeBackend != null) {
                bridge = new CallbackBridge(storeBackend);
                cbSeg = bridge.allocateStruct(cbArena);
            }

            MemorySegment outCtx = callArena.allocate(ValueLayout.ADDRESS);
            MemorySegment outErr = callArena.allocate(ValueLayout.ADDRESS);

            int rc = (int) h.acapContextCreate.invokeExact(
                    pkSeg, dirSeg, tbSeg, tbLen, licSeg, licLen, orgSeg, cbSeg, outCtx, outErr
            );
            MemorySegment errPtr = outErr.get(ValueLayout.ADDRESS, 0);
            try {
                if (rc != AcapException.ACAP_OK) {
                    if (cbArena != null) {
                        cbArena.close();
                    }
                    String msg = readCString(errPtr);
                    throw new AcapException(rc, msg.isEmpty() ? "acap_context_create failed" : msg);
                }
                MemorySegment ctx = outCtx.get(ValueLayout.ADDRESS, 0);
                return new AcapClient(h, ctx, cbArena, bridge);
            } finally {
                if (!errPtr.equals(MemorySegment.NULL)) {
                    h.acapStringFree.invokeExact(errPtr);
                }
            }
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            if (cbArena != null) {
                cbArena.close();
            }
            throw wrapThrowable(t);
        }
    }

    /** Reopens an existing {@link AcapClient} from persisted {@code <dataDir>/trust/current.acap-tb}. */
    public static AcapClient open(
            byte[] distributorPubkey32,
            Path dataDir,
            String localOrgId,
            StoreBackend storeBackend,
            Path libPath
    ) {
        if (distributorPubkey32 == null || distributorPubkey32.length != 32) {
            throw new AcapException(
                    AcapException.ACAP_ERR_INVALID_ARG,
                    "distributorPubkey32 must be exactly 32 bytes"
            );
        }
        NativeHandles h = loadNative(libPath);
        Arena cbArena = storeBackend != null ? Arena.ofShared() : null;
        CallbackBridge bridge = null;
        try (Arena callArena = Arena.ofConfined()) {
            MemorySegment pkSeg = toByteSegment(callArena, distributorPubkey32);
            MemorySegment dirSeg = toCString(callArena, dataDir.toString());
            MemorySegment orgSeg = toCString(callArena, localOrgId);

            MemorySegment cbSeg = MemorySegment.NULL;
            if (storeBackend != null) {
                bridge = new CallbackBridge(storeBackend);
                cbSeg = bridge.allocateStruct(cbArena);
            }

            MemorySegment outCtx = callArena.allocate(ValueLayout.ADDRESS);
            MemorySegment outErr = callArena.allocate(ValueLayout.ADDRESS);

            int rc = (int) h.acapContextOpen.invokeExact(pkSeg, dirSeg, orgSeg, cbSeg, outCtx, outErr);
            MemorySegment errPtr = outErr.get(ValueLayout.ADDRESS, 0);
            try {
                if (rc != AcapException.ACAP_OK) {
                    if (cbArena != null) {
                        cbArena.close();
                    }
                    String msg = readCString(errPtr);
                    throw new AcapException(rc, msg.isEmpty() ? "acap_context_open failed" : msg);
                }
                MemorySegment ctx = outCtx.get(ValueLayout.ADDRESS, 0);
                return new AcapClient(h, ctx, cbArena, bridge);
            } finally {
                if (!errPtr.equals(MemorySegment.NULL)) {
                    h.acapStringFree.invokeExact(errPtr);
                }
            }
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            if (cbArena != null) {
                cbArena.close();
            }
            throw wrapThrowable(t);
        }
    }

    /** Atomically verifies and hot-reloads a newer {@code .acap-tb} TrustBundle from raw bytes. */
    public String reloadTrustBundleBytes(byte[] bundleCose) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seg = toByteSegment(arena, bundleCose);
            long len = bundleCose == null ? 0L : bundleCose.length;
            MemorySegment outPtr = (MemorySegment) handles.acapReloadTrustBundleBytes.invokeExact(
                    ctxHandle, seg, len
            );
            return consumeJsonOutput(handles, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Atomically verifies and hot-reloads a newer {@code .acap-tb} TrustBundle from disk. */
    public String reloadTrustBundleFromPath(Path path) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pathSeg = toCString(arena, path.toString());
            MemorySegment outPtr = (MemorySegment) handles.acapReloadTrustBundleFromPath.invokeExact(
                    ctxHandle, pathSeg
            );
            return consumeJsonOutput(handles, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Atomically verifies and hot-reloads {@code license.acap} commercial license bytes. */
    public String reloadLicenseBytes(byte[] licenseCose) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seg = toByteSegment(arena, licenseCose);
            long len = licenseCose == null ? 0L : licenseCose.length;
            MemorySegment outPtr = (MemorySegment) handles.acapReloadLicenseBytes.invokeExact(
                    ctxHandle, seg, len
            );
            return consumeJsonOutput(handles, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Signs a PDF 100% offline, returning archival PDF + canonical CBOR GenerationRecord. */
    public AcapSignResult signPdf(
            byte[] pdfBytes,
            byte[] authorSecret32,
            byte[] mandateCose,
            String optionsJson
    ) {
        ensureOpen();
        if (authorSecret32 == null || authorSecret32.length != 32) {
            throw new AcapException(
                    AcapException.ACAP_ERR_INVALID_ARG,
                    "authorSecret32 must be exactly 32 bytes"
            );
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pdfSeg = toByteSegment(arena, pdfBytes);
            long pdfLen = pdfBytes == null ? 0L : pdfBytes.length;
            MemorySegment secSeg = toByteSegment(arena, authorSecret32);
            MemorySegment mndSeg = toByteSegment(arena, mandateCose);
            long mndLen = mandateCose == null ? 0L : mandateCose.length;
            MemorySegment optsSeg = toCString(arena, optionsJson);

            MemorySegment outPtr = (MemorySegment) handles.acapSignPdf.invokeExact(
                    ctxHandle, pdfSeg, pdfLen, secSeg, mndSeg, mndLen, optsSeg
            );
            // Zeroize temporary native copy of authorSecret32 before leaving arena.
            secSeg.fill((byte) 0);

            if (outPtr.equals(MemorySegment.NULL)) {
                throw new AcapException(AcapException.ACAP_ERR_INTERNAL, "acap_sign_pdf returned NULL");
            }
            try {
                MemorySegment out = outPtr.reinterpret(ACAP_SIGN_OUTPUT_LAYOUT.byteSize());
                int status = out.get(ValueLayout.JAVA_INT, OFF_STATUS);
                if (status != AcapException.ACAP_OK) {
                    String err = readCString(out.get(ValueLayout.ADDRESS, OFF_ERROR_MSG));
                    throw new AcapException(status, err.isEmpty() ? "acap_sign_pdf failed" : err);
                }
                byte[] signedPdf = readBytes(
                        out.get(ValueLayout.ADDRESS, OFF_SIGN_PDF_DATA),
                        out.get(ValueLayout.JAVA_LONG, OFF_SIGN_PDF_LEN)
                );
                byte[] recordCbor = readBytes(
                        out.get(ValueLayout.ADDRESS, OFF_SIGN_CBOR_DATA),
                        out.get(ValueLayout.JAVA_LONG, OFF_SIGN_CBOR_LEN)
                );
                String metaJson = readCString(out.get(ValueLayout.ADDRESS, OFF_SIGN_META));
                return new AcapSignResult(signedPdf, recordCbor, metaJson);
            } finally {
                handles.acapSignOutputFree.invokeExact(outPtr);
            }
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Verifies a signed PDF or printed QR image 100% offline (NEVER requires {@code license.acap}). */
    public String verify(byte[] inputBytes, String expectedContextJson) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = toByteSegment(arena, inputBytes);
            long inLen = inputBytes == null ? 0L : inputBytes.length;
            MemorySegment expSeg = toCString(arena, expectedContextJson);
            MemorySegment outPtr = (MemorySegment) handles.acapVerify.invokeExact(
                    ctxHandle, inSeg, inLen, expSeg
            );
            return consumeJsonOutput(handles, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Inspects a signed PDF or printed QR image without cryptographic verification. */
    public String inspect(byte[] inputBytes) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = toByteSegment(arena, inputBytes);
            long inLen = inputBytes == null ? 0L : inputBytes.length;
            MemorySegment outPtr = (MemorySegment) handles.acapInspect.invokeExact(
                    ctxHandle, inSeg, inLen
            );
            return consumeJsonOutput(handles, outPtr);
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    /** Stamps a derivative print-ready PDF with a Level-H ACAP QR (zero keys, zero license). */
    public AcapStampResult stampPdfForPrint(
            byte[] signedPdfBytes,
            String optionsJson,
            byte[] centerLogoPng
    ) {
        ensureOpen();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pdfSeg = toByteSegment(arena, signedPdfBytes);
            long pdfLen = signedPdfBytes == null ? 0L : signedPdfBytes.length;
            MemorySegment optsSeg = toCString(arena, optionsJson);
            MemorySegment logoSeg = toByteSegment(arena, centerLogoPng);
            long logoLen = centerLogoPng == null ? 0L : centerLogoPng.length;

            MemorySegment outPtr = (MemorySegment) handles.acapStampPdfForPrint.invokeExact(
                    ctxHandle, pdfSeg, pdfLen, optsSeg, logoSeg, logoLen
            );
            if (outPtr.equals(MemorySegment.NULL)) {
                throw new AcapException(
                        AcapException.ACAP_ERR_INTERNAL,
                        "acap_stamp_pdf_for_print returned NULL"
                );
            }
            try {
                MemorySegment out = outPtr.reinterpret(ACAP_STAMP_OUTPUT_LAYOUT.byteSize());
                int status = out.get(ValueLayout.JAVA_INT, OFF_STATUS);
                if (status != AcapException.ACAP_OK) {
                    String err = readCString(out.get(ValueLayout.ADDRESS, OFF_ERROR_MSG));
                    throw new AcapException(
                            status,
                            err.isEmpty() ? "acap_stamp_pdf_for_print failed" : err
                    );
                }
                byte[] stampedPdf = readBytes(
                        out.get(ValueLayout.ADDRESS, OFF_STAMP_PDF_DATA),
                        out.get(ValueLayout.JAVA_LONG, OFF_STAMP_PDF_LEN)
                );
                byte[] qrPng = readBytes(
                        out.get(ValueLayout.ADDRESS, OFF_STAMP_QR_DATA),
                        out.get(ValueLayout.JAVA_LONG, OFF_STAMP_QR_LEN)
                );
                String metaJson = readCString(out.get(ValueLayout.ADDRESS, OFF_STAMP_META));
                return new AcapStampResult(stampedPdf, qrPng, metaJson);
            } finally {
                handles.acapStampOutputFree.invokeExact(outPtr);
            }
        } catch (AcapException e) {
            throw e;
        } catch (Throwable t) {
            throw wrapThrowable(t);
        }
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            try {
                handles.acapContextDestroy.invokeExact(ctxHandle);
            } catch (Throwable ignored) {
                // Best-effort native destroy
            } finally {
                if (callbackBridge != null) {
                    callbackBridge.closePendingBuffers();
                }
                if (callbackArena != null) {
                    callbackArena.close();
                }
            }
        }
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new AcapException(AcapException.ACAP_ERR_INVALID_ARG, "AcapClient is closed");
        }
    }

    // -----------------------------------------------------------------------
    // Internal FFM helpers & upcall bridge
    // -----------------------------------------------------------------------

    private static String consumeJsonOutput(NativeHandles h, MemorySegment outPtr) throws Throwable {
        if (outPtr.equals(MemorySegment.NULL)) {
            throw new AcapException(AcapException.ACAP_ERR_INTERNAL, "ACAP C-ABI returned NULL");
        }
        try {
            MemorySegment out = outPtr.reinterpret(ACAP_JSON_OUTPUT_LAYOUT.byteSize());
            int status = out.get(ValueLayout.JAVA_INT, OFF_STATUS);
            if (status != AcapException.ACAP_OK) {
                String err = readCString(out.get(ValueLayout.ADDRESS, OFF_ERROR_MSG));
                throw new AcapException(status, err.isEmpty() ? "ACAP operation failed" : err);
            }
            return readCString(out.get(ValueLayout.ADDRESS, OFF_JSON));
        } finally {
            h.acapJsonOutputFree.invokeExact(outPtr);
        }
    }

    private static MemorySegment toCString(Arena arena, String value) {
        if (value == null) {
            return MemorySegment.NULL;
        }
        return arena.allocateFrom(value, StandardCharsets.UTF_8);
    }

    private static MemorySegment toByteSegment(Arena arena, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return MemorySegment.NULL;
        }
        return arena.allocateFrom(ValueLayout.JAVA_BYTE, bytes);
    }

    private static String readCString(MemorySegment ptr) {
        if (ptr == null || ptr.equals(MemorySegment.NULL)) {
            return "";
        }
        return ptr.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
    }

    private static byte[] readBytes(MemorySegment ptr, long len) {
        if (ptr == null || ptr.equals(MemorySegment.NULL) || len <= 0) {
            return new byte[0];
        }
        return ptr.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
    }

    private static RuntimeException wrapThrowable(Throwable t) {
        if (t instanceof RuntimeException re) {
            return re;
        }
        return new AcapException(AcapException.ACAP_ERR_INTERNAL, t.toString());
    }

    private static String resolveLibraryKey(Path libPath) {
        if (libPath != null) {
            return libPath.toAbsolutePath().normalize().toString();
        }
        String env = System.getenv("ACAP_LIB_PATH");
        if (env != null && !env.isBlank()) {
            return Path.of(env).toAbsolutePath().normalize().toString();
        }
        String os = System.getProperty("os.name", "").toLowerCase();
        String name = os.contains("win") ? "acap.dll" : (os.contains("mac") ? "libacap.dylib" : "libacap.so");
        Path localRelease = Path.of("target", "release", name).toAbsolutePath().normalize();
        if (Files.isRegularFile(localRelease)) {
            return localRelease.toString();
        }
        return name;
    }

    private static NativeHandles loadNative(Path libPath) {
        String key = resolveLibraryKey(libPath);
        return LIB_CACHE.computeIfAbsent(key, NativeHandles::load);
    }

    private static final class NativeHandles {
        final MethodHandle acapVersion;
        final MethodHandle acapContextCreate;
        final MethodHandle acapContextOpen;
        final MethodHandle acapContextDestroy;
        final MethodHandle acapReloadTrustBundleBytes;
        final MethodHandle acapReloadTrustBundleFromPath;
        final MethodHandle acapReloadLicenseBytes;
        final MethodHandle acapSignPdf;
        final MethodHandle acapVerify;
        final MethodHandle acapInspect;
        final MethodHandle acapStampPdfForPrint;
        final MethodHandle acapDetectExistingPageQrs;
        final MethodHandle acapCreateSamplePdf;
        final MethodHandle acapSignOutputFree;
        final MethodHandle acapStampOutputFree;
        final MethodHandle acapJsonOutputFree;
        final MethodHandle acapBufferFree;
        final MethodHandle acapStringFree;

        private NativeHandles(SymbolLookup lookup) {
            Linker linker = Linker.nativeLinker();
            this.acapVersion = downcall(linker, lookup, "acap_version",
                    FunctionDescriptor.of(ValueLayout.ADDRESS));
            this.acapContextCreate = downcall(linker, lookup, "acap_context_create",
                    FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS
                    ));
            this.acapContextOpen = downcall(linker, lookup, "acap_context_open",
                    FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS
                    ));
            this.acapContextDestroy = downcall(linker, lookup, "acap_context_destroy",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            this.acapReloadTrustBundleBytes = downcall(linker, lookup, "acap_reload_trust_bundle_bytes",
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
            this.acapReloadTrustBundleFromPath = downcall(linker, lookup, "acap_reload_trust_bundle_from_path",
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            this.acapReloadLicenseBytes = downcall(linker, lookup, "acap_reload_license_bytes",
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
            this.acapSignPdf = downcall(linker, lookup, "acap_sign_pdf",
                    FunctionDescriptor.of(
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS
                    ));
            this.acapVerify = downcall(linker, lookup, "acap_verify",
                    FunctionDescriptor.of(
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS
                    ));
            this.acapInspect = downcall(linker, lookup, "acap_inspect",
                    FunctionDescriptor.of(
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
                    ));
            this.acapStampPdfForPrint = downcall(linker, lookup, "acap_stamp_pdf_for_print",
                    FunctionDescriptor.of(
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
                    ));
            this.acapDetectExistingPageQrs = downcall(linker, lookup, "acap_detect_existing_page_qrs",
                    FunctionDescriptor.of(
                            ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT
                    ));
            this.acapCreateSamplePdf = downcall(linker, lookup, "acap_create_sample_pdf",
                    FunctionDescriptor.of(
                            ValueLayout.JAVA_INT,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS
                    ));
            this.acapSignOutputFree = downcall(linker, lookup, "acap_sign_output_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            this.acapStampOutputFree = downcall(linker, lookup, "acap_stamp_output_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            this.acapJsonOutputFree = downcall(linker, lookup, "acap_json_output_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            this.acapBufferFree = downcall(linker, lookup, "acap_buffer_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            this.acapStringFree = downcall(linker, lookup, "acap_string_free",
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        }

        static NativeHandles load(String pathOrName) {
            Arena global = Arena.global();
            Path p = Path.of(pathOrName);
            SymbolLookup lookup = Files.isRegularFile(p)
                    ? SymbolLookup.libraryLookup(p, global)
                    : SymbolLookup.libraryLookup(pathOrName, global);
            return new NativeHandles(lookup);
        }

        private static MethodHandle downcall(
                Linker linker,
                SymbolLookup lookup,
                String name,
                FunctionDescriptor desc
        ) {
            MemorySegment sym = lookup.find(name)
                    .orElseThrow(() -> new UnsatisfiedLinkError("Missing native symbol: " + name));
            return linker.downcallHandle(sym, desc);
        }
    }

    private static final class CallbackBridge {
        private final StoreBackend backend;
        private final ConcurrentHashMap<Long, Arena> liveBuffers = new ConcurrentHashMap<>();

        CallbackBridge(StoreBackend backend) {
            this.backend = backend;
        }

        MemorySegment allocateStruct(Arena arena) throws ReflectiveOperationException {
            Linker linker = Linker.nativeLinker();
            MethodHandles.Lookup lookup = MethodHandles.lookup();

            MethodHandle putMh = lookup.findVirtual(
                    CallbackBridge.class,
                    "onPut",
                    MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class, MemorySegment.class, long.class)
            ).bindTo(this);
            MethodHandle getMh = lookup.findVirtual(
                    CallbackBridge.class,
                    "onGet",
                    MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class, MemorySegment.class, MemorySegment.class)
            ).bindTo(this);
            MethodHandle freeMh = lookup.findVirtual(
                    CallbackBridge.class,
                    "onFree",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class, long.class)
            ).bindTo(this);
            MethodHandle syncMh = lookup.findVirtual(
                    CallbackBridge.class,
                    "onLastSync",
                    MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class)
            ).bindTo(this);

            MemorySegment putStub = linker.upcallStub(
                    putMh,
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
                    arena
            );
            MemorySegment getStub = linker.upcallStub(
                    getMh,
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
                    arena
            );
            MemorySegment freeStub = linker.upcallStub(
                    freeMh,
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
                    arena
            );
            MemorySegment syncStub = linker.upcallStub(
                    syncMh,
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
                    arena
            );

            MemorySegment struct = arena.allocate(ACAP_STORE_CALLBACKS_LAYOUT);
            struct.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
            struct.set(ValueLayout.ADDRESS, 8, putStub);
            struct.set(ValueLayout.ADDRESS, 16, getStub);
            struct.set(ValueLayout.ADDRESS, 24, freeStub);
            struct.set(ValueLayout.ADDRESS, 32, syncStub);
            return struct;
        }

        private int onPut(MemorySegment ud, MemorySegment shaPtr, MemorySegment cborPtr, long cborLen) {
            try {
                byte[] sha = readBytes(shaPtr, 32);
                byte[] cbor = readBytes(cborPtr, cborLen);
                backend.putRecord(sha, cbor);
                return 0;
            } catch (Throwable ignored) {
                return -1;
            }
        }

        private int onGet(MemorySegment ud, MemorySegment shaPtr, MemorySegment outDataPtr, MemorySegment outLenPtr) {
            try {
                byte[] sha = readBytes(shaPtr, 32);
                Optional<byte[]> found = backend.getRecord(sha);
                MemorySegment outData = outDataPtr.reinterpret(ValueLayout.ADDRESS.byteSize());
                MemorySegment outLen = outLenPtr.reinterpret(ValueLayout.JAVA_LONG.byteSize());
                if (found.isEmpty()) {
                    outData.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
                    outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
                    return 0;
                }
                byte[] bytes = found.get();
                if (bytes.length == 0) {
                    outData.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
                    outLen.set(ValueLayout.JAVA_LONG, 0, 0L);
                    return 1;
                }
                Arena bufArena = Arena.ofShared();
                MemorySegment nativeBuf = bufArena.allocateFrom(ValueLayout.JAVA_BYTE, bytes);
                liveBuffers.put(nativeBuf.address(), bufArena);
                outData.set(ValueLayout.ADDRESS, 0, nativeBuf);
                outLen.set(ValueLayout.JAVA_LONG, 0, bytes.length);
                return 1;
            } catch (Throwable ignored) {
                return -1;
            }
        }

        private void onFree(MemorySegment ud, MemorySegment dataPtr, long len) {
            if (dataPtr == null || dataPtr.equals(MemorySegment.NULL)) {
                return;
            }
            Arena bufArena = liveBuffers.remove(dataPtr.address());
            if (bufArena != null) {
                bufArena.close();
            }
        }

        private int onLastSync(MemorySegment ud, MemorySegment outSecsPtr) {
            try {
                OptionalLong ts = backend.lastSyncAt();
                if (ts.isEmpty()) {
                    return 0;
                }
                outSecsPtr.reinterpret(ValueLayout.JAVA_LONG.byteSize())
                        .set(ValueLayout.JAVA_LONG, 0, ts.getAsLong());
                return 1;
            } catch (Throwable ignored) {
                return -1;
            }
        }

        void closePendingBuffers() {
            for (Arena a : liveBuffers.values()) {
                try {
                    a.close();
                } catch (Throwable ignored) {
                    // ignore
                }
            }
            liveBuffers.clear();
        }
    }
}
