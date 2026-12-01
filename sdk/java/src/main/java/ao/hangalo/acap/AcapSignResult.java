package ao.hangalo.acap;

import java.util.Arrays;

/**
 * Immutable result returned by {@link AcapClient#signPdf(byte[], byte[], byte[], String)}.
 */
public final class AcapSignResult {

    private final byte[] signedPdf;
    private final byte[] generationRecordCbor;
    private final String metadataJson;

    public AcapSignResult(byte[] signedPdf, byte[] generationRecordCbor, String metadataJson) {
        this.signedPdf = Arrays.copyOf(signedPdf, signedPdf.length);
        this.generationRecordCbor = Arrays.copyOf(generationRecordCbor, generationRecordCbor.length);
        this.metadataJson = metadataJson;
    }

    /** Archival signed PDF bytes containing the incremental JUMBF AuthorityEnvelope. */
    public byte[] getSignedPdf() {
        return Arrays.copyOf(signedPdf, signedPdf.length);
    }

    /**
     * Canonical deterministic CBOR bytes of {@code GenerationRecord} (with RFC 8949 Major Type 2
     * {@code bstr} COSE blobs) ready for ACID database persistence.
     */
    public byte[] getGenerationRecordCbor() {
        return Arrays.copyOf(generationRecordCbor, generationRecordCbor.length);
    }

    /** JSON metadata summary ({@code envelope_sha256}, {@code short_code}, {@code signed_at}, etc.). */
    public String getMetadataJson() {
        return metadataJson;
    }
}
