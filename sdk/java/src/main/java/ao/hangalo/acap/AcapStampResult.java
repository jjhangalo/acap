package ao.hangalo.acap;

import java.util.Arrays;

/**
 * Immutable result returned by {@link AcapClient#stampPdfForPrint(byte[], String, byte[])}.
 */
public final class AcapStampResult {

    private final byte[] stampedPdf;
    private final byte[] qrPng;
    private final String metadataJson;

    public AcapStampResult(byte[] stampedPdf, byte[] qrPng, String metadataJson) {
        this.stampedPdf = Arrays.copyOf(stampedPdf, stampedPdf.length);
        this.qrPng = Arrays.copyOf(qrPng, qrPng.length);
        this.metadataJson = metadataJson;
    }

    /** Derivative print-ready PDF bytes with visible Level-H ACAP QR overlay. */
    public byte[] getStampedPdf() {
        return Arrays.copyOf(stampedPdf, stampedPdf.length);
    }

    /** Standalone PNG image of the Level-H ACAP QR code. */
    public byte[] getQrPng() {
        return Arrays.copyOf(qrPng, qrPng.length);
    }

    /** JSON metadata summary ({@code payload_string}, {@code short_code}, {@code readability_report}). */
    public String getMetadataJson() {
        return metadataJson;
    }
}
