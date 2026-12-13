//! Integration tests for ACAP PDF hard-binding, visual print stamping, and EU-DCC QR optical pipeline.

use std::io::Write;

use acap_core::error::AcapError;
use acap_core::model::ByteRegion;
use acap_core::pdf::{
    create_sample_pdf, detect_format, embed_jumbf_incremental, extract_jumbf, is_valid_pdf_format,
    stamp_pdf_for_print, verify_exhaustive_coverage, PrintStampCaption, PDF_MIME,
};
use acap_core::qr::{
    decode_print_qr_image, decode_qr_string, encode_print_qr, format_short_code,
    MAX_DECOMPRESSED_QR_BYTES, QR_PREFIX,
};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::{GrayImage, Luma};
use lopdf::{dictionary, Document, Object, Stream};
use sha2::{Digest, Sha256};

/// Builds a synthetic variable-length JUMBF-like blob whose serialized byte length depends
/// on the decimal/CBOR magnitude of `regions` (to exercise convergence loop stabilization)
/// and embeds the fixed 32-byte `content_hash`.
fn mock_jumbf_builder(
    regions: &[ByteRegion],
    content_hash: [u8; 32],
) -> acap_core::error::Result<Vec<u8>> {
    // Encode regions + fixed-width 32-byte CBOR bstr (matching ACAP v1.5 wire format).
    let region_vals: Vec<ciborium::Value> = regions
        .iter()
        .map(|r| {
            ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("offset".into()),
                    ciborium::Value::Integer(r.offset.into()),
                ),
                (
                    ciborium::Value::Text("length".into()),
                    ciborium::Value::Integer(r.length.into()),
                ),
            ])
        })
        .collect();
    let payload = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("coverage_index".into()),
            ciborium::Value::Array(region_vals),
        ),
        (
            ciborium::Value::Text("content_hash".into()),
            ciborium::Value::Bytes(content_hash.to_vec()),
        ),
    ]);

    let mut cbor = Vec::new();
    ciborium::into_writer(&payload, &mut cbor).map_err(|e| AcapError::Cbor(e.to_string()))?;

    // Minimal JUMBF-like framing header + CBOR payload + fixed 64-byte mock Ed25519 signature.
    let mut out = Vec::with_capacity(16 + cbor.len() + 64);
    out.extend_from_slice(b"jumbACAP");
    out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    out.extend_from_slice(&cbor);
    out.extend_from_slice(&[0xABu8; 64]);
    Ok(out)
}

#[test]
fn test_sample_pdf_incremental_jumbf_and_exhaustive_coverage() {
    let original_pdf = create_sample_pdf(
        "Contrato de Prestação de Serviços — Hangalo",
        &[
            "Referência: CTR-2026-00812",
            "Valor: 500.000,00 AOA",
            "Decisão: Aprovado (Luanda)",
        ],
    )
    .expect("sample PDF generation should succeed");

    assert!(is_valid_pdf_format(&original_pdf));
    assert_eq!(detect_format(&original_pdf), PDF_MIME);
    assert!(Document::load_mem(&original_pdf).is_ok());

    let captured_regions = std::cell::RefCell::new(Vec::<ByteRegion>::new());
    let captured_hash = std::cell::RefCell::new([0u8; 32]);

    let (signed_pdf, final_jumbf) = embed_jumbf_incremental(&original_pdf, |regions, hash| {
        *captured_regions.borrow_mut() = regions.to_vec();
        *captured_hash.borrow_mut() = hash;
        mock_jumbf_builder(regions, hash)
    })
    .expect("incremental JUMBF embedding should succeed");

    // Signed PDF remains valid, opens in lopdf, and preserves original bytes untouched.
    assert!(is_valid_pdf_format(&signed_pdf));
    assert_eq!(&signed_pdf[..original_pdf.len()], original_pdf.as_slice());

    let parsed = Document::load_mem(&signed_pdf).expect("lopdf must load incrementally signed PDF");
    assert_eq!(parsed.get_pages().len(), 1);
    assert!(
        parsed.trailer.get(b"ACAPEnvelope").is_ok(),
        "trailer must carry /ACAPEnvelope reference"
    );

    // Extract raw JUMBF and confirm exact byte-for-byte match and exhaustive coverage.
    let extracted = extract_jumbf(&signed_pdf).expect("extract_jumbf must locate embedded stream");
    assert_eq!(extracted.jumbf_bytes, final_jumbf);
    assert_eq!(extracted.jumbf_length, final_jumbf.len() as u64);
    assert_eq!(extracted.total_file_length, signed_pdf.len() as u64);

    let regions = captured_regions.into_inner();
    let expected_hash = captured_hash.into_inner();
    assert_eq!(regions.len(), 2);

    let (exhaustive, computed_hash) = verify_exhaustive_coverage(
        &signed_pdf,
        &regions,
        extracted.jumbf_offset,
        extracted.jumbf_length,
    );
    assert!(exhaustive, "coverage must be 100% exhaustive");
    assert_eq!(computed_hash, expected_hash);
}

#[test]
fn test_one_byte_flip_in_pdf_body_changes_sha256() {
    let original_pdf = create_sample_pdf("Relatório Interno", &["Linha 1: Íntegro"]).unwrap();
    let regions_cell = std::cell::RefCell::new(Vec::new());
    let hash_cell = std::cell::RefCell::new([0u8; 32]);

    let (signed_pdf, _) = embed_jumbf_incremental(&original_pdf, |regions, hash| {
        *regions_cell.borrow_mut() = regions.to_vec();
        *hash_cell.borrow_mut() = hash;
        mock_jumbf_builder(regions, hash)
    })
    .unwrap();

    let regions = regions_cell.into_inner();
    let original_hash = hash_cell.into_inner();
    let extracted = extract_jumbf(&signed_pdf).unwrap();

    // Flip 1 byte in region 0 (original PDF body).
    let mut tampered_body = signed_pdf.clone();
    let flip_idx = (original_pdf.len() / 2).max(16);
    tampered_body[flip_idx] ^= 0x01;

    let (exhaustive, tampered_hash) = verify_exhaustive_coverage(
        &tampered_body,
        &regions,
        extracted.jumbf_offset,
        extracted.jumbf_length,
    );
    assert!(exhaustive);
    assert_ne!(
        tampered_hash, original_hash,
        "1-byte body mutation must change SHA-256"
    );

    // Flip 1 byte in region 1 (incremental trailer/xref after JUMBF).
    let mut tampered_trailer = signed_pdf.clone();
    let region1_idx = (extracted.jumbf_offset + extracted.jumbf_length + 1) as usize;
    tampered_trailer[region1_idx] ^= 0x01;
    let (_, trailer_hash) = verify_exhaustive_coverage(
        &tampered_trailer,
        &regions,
        extracted.jumbf_offset,
        extracted.jumbf_length,
    );
    assert_ne!(
        trailer_hash, original_hash,
        "1-byte trailer mutation must change SHA-256"
    );
}

#[test]
fn test_shadow_attack_trailing_byte_after_eof_fails_exhaustive_coverage() {
    let original_pdf = create_sample_pdf("Autorização", &["Montante: 100.000 AOA"]).unwrap();
    let regions_cell = std::cell::RefCell::new(Vec::new());

    let (signed_pdf, _) = embed_jumbf_incremental(&original_pdf, |regions, hash| {
        *regions_cell.borrow_mut() = regions.to_vec();
        mock_jumbf_builder(regions, hash)
    })
    .unwrap();

    let regions = regions_cell.into_inner();

    // Append a single unaccounted byte after %%EOF (Shadow Attack vector).
    let mut shadow_pdf = signed_pdf.clone();
    shadow_pdf.push(b'X');

    let extracted = extract_jumbf(&shadow_pdf).expect("extract_jumbf should still inspect shadow PDF");
    assert_eq!(extracted.total_file_length, (signed_pdf.len() + 1) as u64);

    let (exhaustive, _) = verify_exhaustive_coverage(
        &shadow_pdf,
        &regions,
        extracted.jumbf_offset,
        extracted.jumbf_length,
    );
    assert!(
        !exhaustive,
        "1 byte appended after %%EOF must fail verify_exhaustive_coverage"
    );

    // Additional coverage violation cases: gap before JUMBF, overlap, unsorted, missing prefix.
    let gap_regions = vec![
        ByteRegion {
            offset: 0,
            length: extracted.jumbf_offset - 1,
        },
        regions[1].clone(),
    ];
    assert!(
        !verify_exhaustive_coverage(
            &signed_pdf,
            &gap_regions,
            extracted.jumbf_offset,
            extracted.jumbf_length
        )
        .0
    );

    let unsorted_regions = vec![regions[1].clone(), regions[0].clone()];
    assert!(
        !verify_exhaustive_coverage(
            &signed_pdf,
            &unsorted_regions,
            extracted.jumbf_offset,
            extracted.jumbf_length
        )
        .0
    );

    let overlapping_regions = vec![
        ByteRegion {
            offset: 0,
            length: extracted.jumbf_offset + 4,
        },
        regions[1].clone(),
    ];
    assert!(
        !verify_exhaustive_coverage(
            &signed_pdf,
            &overlapping_regions,
            extracted.jumbf_offset,
            extracted.jumbf_length
        )
        .0
    );

    let missing_prefix = vec![
        ByteRegion {
            offset: 1,
            length: extracted.jumbf_offset - 1,
        },
        regions[1].clone(),
    ];
    assert!(
        !verify_exhaustive_coverage(
            &signed_pdf,
            &missing_prefix,
            extracted.jumbf_offset,
            extracted.jumbf_length
        )
        .0
    );
}

#[test]
fn test_polyglot_prepended_bytes_and_format_detection() {
    let original_pdf = create_sample_pdf("Poliglota Teste", &["Conteúdo"]).unwrap();

    // Prepending ANY bytes before %PDF- must fail anti-polyglot validation.
    for prefix in [b" ".as_slice(), b"GIF89a", b"PK\x03\x04fakezip", b"<html>"] {
        let mut polyglot = Vec::with_capacity(prefix.len() + original_pdf.len());
        polyglot.extend_from_slice(prefix);
        polyglot.extend_from_slice(&original_pdf);

        assert!(
            !is_valid_pdf_format(&polyglot),
            "polyglot prefix {:?} must be rejected",
            prefix
        );
        assert_eq!(detect_format(&polyglot), "application/octet-stream");

        let err = embed_jumbf_incremental(&polyglot, mock_jumbf_builder).unwrap_err();
        assert!(matches!(err, AcapError::InvalidFormat(_)));
    }

    // Truncated PDF without %%EOF / startxref must also be rejected.
    assert!(!is_valid_pdf_format(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"));

    // Magic detection for PNG and JPEG.
    assert_eq!(detect_format(b"\x89PNG\r\n\x1a\nrest"), "image/png");
    assert_eq!(detect_format(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00]), "image/jpeg");
    assert_eq!(detect_format(b"plain text"), "application/octet-stream");
}

#[test]
fn test_stamp_pdf_for_print_valid_structure_and_inherited_resources() {
    let original_pdf = create_sample_pdf(
        "Declaração Oficial",
        &["Emitido em Luanda", "Documento sujeito a verificação offline."],
    )
    .unwrap();
    let (signed_pdf, final_jumbf) =
        embed_jumbf_incremental(&original_pdf, mock_jumbf_builder).unwrap();

    let env_hash: [u8; 32] = Sha256::digest(&final_jumbf).into();
    let qr_artifact = encode_print_qr(b"mock-cose-sign1-print-projection-payload", &env_hash)
        .expect("QR encoding should succeed");

    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: "Hangalo Tecnologias — Certificação".to_string(),
        author_role: "Diretor Operacional".to_string(),
        issued_at_iso: "2026-11-26T12:30:00Z".to_string(),
    };

    let stamped_pdf = stamp_pdf_for_print(&signed_pdf, &qr_artifact.png_bytes, &caption)
        .expect("stamp_pdf_for_print must succeed");

    assert!(is_valid_pdf_format(&stamped_pdf));

    let doc = Document::load_mem(&stamped_pdf).expect("lopdf must load stamped PDF cleanly");
    let pages = doc.get_pages();
    assert_eq!(pages.len(), 1);
    let page1_id = *pages.values().next().unwrap();
    let page_dict = doc.get_dictionary(page1_id).unwrap();

    // Verify /Resources -> /XObject -> /ACAPQr is a crisp lossless DeviceGray Image XObject.
    let res_dict = match page_dict.get(b"Resources").unwrap() {
        Object::Reference(id) => doc.get_dictionary(*id).unwrap(),
        Object::Dictionary(d) => d,
        other => panic!("unexpected Resources type: {other:?}"),
    };
    let xobj_dict = match res_dict.get(b"XObject").unwrap() {
        Object::Reference(id) => doc.get_dictionary(*id).unwrap(),
        Object::Dictionary(d) => d,
        other => panic!("unexpected XObject type: {other:?}"),
    };
    let qr_ref = xobj_dict.get(b"ACAPQr").unwrap().as_reference().unwrap();
    let qr_stream = doc.get_object(qr_ref).unwrap().as_stream().unwrap();
    assert_eq!(
        qr_stream.dict.get(b"Subtype").unwrap().as_name().unwrap(),
        b"Image"
    );
    assert_eq!(
        qr_stream.dict.get(b"ColorSpace").unwrap().as_name().unwrap(),
        b"DeviceGray"
    );
    assert_eq!(
        qr_stream.dict.get(b"Interpolate").unwrap().as_bool().unwrap(),
        false
    );

    // Decompress Flate stream and verify pixel buffer matches Width * Height.
    let w = qr_stream.dict.get(b"Width").unwrap().as_i64().unwrap() as usize;
    let h = qr_stream.dict.get(b"Height").unwrap().as_i64().unwrap() as usize;
    let mut decoder = ZlibDecoder::new(qr_stream.content.as_slice());
    let mut pixels = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut pixels).unwrap();
    assert_eq!(pixels.len(), w * h);

    // Verify Page 1 contents invoke /ACAPQr Do and render the manual short code.
    let page_content = doc.get_page_content(page1_id);
    let content_text = String::from_utf8_lossy(&page_content);
    assert!(content_text.contains("/ACAPQr Do"));
    assert!(content_text.contains(&caption.short_code));

    // Also test a minimal PDF whose /Resources and /MediaBox are inherited from /Pages.
    let mut inherited_doc = Document::with_version("1.5");
    let pages_id = inherited_doc.new_object_id();
    let font_id = inherited_doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Courier",
    });
    let res_id = inherited_doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let c_id = inherited_doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Inherited) Tj ET".to_vec(),
    ));
    let p_id = inherited_doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => c_id,
    });
    inherited_doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![p_id.into()],
            "Count" => 1,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            "Resources" => res_id,
        }),
    );
    let cat_id = inherited_doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    inherited_doc.trailer.set("Root", cat_id);
    let mut inherited_bytes = Vec::new();
    inherited_doc.save_to(&mut inherited_bytes).unwrap();

    let stamped_inherited =
        stamp_pdf_for_print(&inherited_bytes, &qr_artifact.png_bytes, &caption)
            .expect("stamping PDF with inherited resources must succeed");
    assert!(Document::load_mem(&stamped_inherited).is_ok());
}

#[test]
fn test_format_short_code_crockford_base32() {
    assert_eq!(format_short_code(&[0x00; 32]), "ACAP-0000-0000");
    assert_eq!(format_short_code(&[0xFF; 32]), "ACAP-ZZZZ-ZZZZ");

    // Known 40-bit pattern: 0x01 0x23 0x45 0x67 0x89
    // Binary: 00000 00100 10001 10100 01010 11001 11100 01001
    // Indices: 0, 4, 17(H), 20(M), 10(A), 25(S), 28(W), 9
    let mut hash = [0u8; 32];
    hash[..5].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89]);
    let code = format_short_code(&hash);
    assert_eq!(code, "ACAP-04HM-ASW9");

    // Crockford Base32 never emits ambiguous I, L, O, U characters in the encoded suffix.
    for seed in 0u8..=255 {
        let mut h = [0u8; 32];
        h[0] = seed;
        h[1] = seed.wrapping_mul(37);
        h[2] = seed.wrapping_mul(91);
        h[3] = seed.wrapping_add(17);
        h[4] = !seed;
        let sc = format_short_code(&h);
        assert!(sc.starts_with("ACAP-"));
        assert_eq!(sc.len(), 14);
        let body = &sc[5..];
        assert!(!body.contains(['I', 'L', 'O', 'U']));
    }
}

#[test]
fn test_qr_optical_round_trip_png_and_simulated_camera_jpeg() {
    // Realistic ~380-byte COSE_Sign1 print projection payload (headers + CBOR map + 64B Ed25519 sig).
    let mut print_cose = Vec::with_capacity(380);
    print_cose.extend_from_slice(b"\xD2\x84\x43\xA1\x01\x27\xA1\x04\x58\x1Dorg_ao_5412093:usr_948201:26");
    print_cose.extend_from_slice(
        b"org_ao_5412093|Hangalo Tecnologias Lda|usr_948201|Diretor Operacional|mnd_7f2a19|CTR-2026-00812|500000.00 AOA|Aprovado|dev_pc_luanda_01|",
    );
    // Append realistic incompressible cryptographic bytes (32B envelope_sha256 + 64B Ed25519 signature).
    let sha_a = Sha256::digest(b"envelope-attestation-cose-seed");
    let sha_b = Sha256::digest(b"ed25519-signature-half-1");
    let sha_c = Sha256::digest(b"ed25519-signature-half-2");
    print_cose.extend_from_slice(&sha_a);
    print_cose.extend_from_slice(&sha_b);
    print_cose.extend_from_slice(&sha_c);

    let env_hash: [u8; 32] = sha_a.into();
    let artifact = encode_print_qr(&print_cose, &env_hash).expect("encode_print_qr should succeed");

    assert!(artifact.payload_string.starts_with(QR_PREFIX));
    assert_eq!(artifact.short_code, format_short_code(&env_hash));
    assert!(artifact.qr_version >= 1 && artifact.qr_version <= 40);
    assert_eq!(detect_format(&artifact.png_bytes), "image/png");

    // 1. Clean PNG round-trip.
    let (decoded_png, raw_text_png) =
        decode_print_qr_image(&artifact.png_bytes).expect("PNG QR decode must succeed");
    assert_eq!(decoded_png, print_cose);
    assert_eq!(raw_text_png, artifact.payload_string);

    // 2. Simulated phone camera photo of printed A4 page:
    //    Place dimmed QR onto off-white paper canvas, resize, and JPEG-compress at quality 70.
    let qr_luma = image::load_from_memory(&artifact.png_bytes)
        .unwrap()
        .to_luma8();
    let (qw, qh) = qr_luma.dimensions();

    let mut page_photo = GrayImage::from_pixel(1200, 1600, Luma([236u8]));
    // Draw a subtle border simulating printed document text lines at top of page.
    for y in 100..112 {
        for x in 100..900 {
            page_photo.put_pixel(x, y, Luma([60u8]));
        }
    }
    // Paste QR in bottom-right region with reduced paper contrast (ink=35, paper=232).
    let paste_x = 1200 - qw - 60;
    let paste_y = 1600 - qh - 60;
    for y in 0..qh {
        for x in 0..qw {
            let v = if qr_luma.get_pixel(x, y)[0] < 128 {
                35u8
            } else {
                232u8
            };
            page_photo.put_pixel(paste_x + x, paste_y + y, Luma([v]));
        }
    }

    // Slightly resize to simulate non-integer camera scaling, then JPEG encode at quality 70.
    let resized = image::imageops::resize(
        &page_photo,
        1080,
        1440,
        image::imageops::FilterType::Triangle,
    );
    let mut jpeg_bytes = Vec::new();
    let mut jpeg_enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, 70);
    jpeg_enc
        .encode(
            resized.as_raw(),
            resized.width(),
            resized.height(),
            image::ExtendedColorType::L8,
        )
        .expect("JPEG encoding should succeed");

    assert_eq!(detect_format(&jpeg_bytes), "image/jpeg");

    let (decoded_jpg, raw_text_jpg) =
        decode_print_qr_image(&jpeg_bytes).expect("JPEG camera-photo QR decode must succeed");
    assert_eq!(decoded_jpg, print_cose);
    assert_eq!(raw_text_jpg, artifact.payload_string);

    // 3. Low-contrast washed-out camera photo (tests contrast stretching fallback).
    let mut washed = GrayImage::new(qw + 80, qh + 80);
    for p in washed.pixels_mut() {
        *p = Luma([182u8]);
    }
    for y in 0..qh {
        for x in 0..qw {
            let v = if qr_luma.get_pixel(x, y)[0] < 128 {
                105u8
            } else {
                182u8
            };
            washed.put_pixel(x + 40, y + 40, Luma([v]));
        }
    }
    let mut washed_jpg = Vec::new();
    let mut enc2 = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut washed_jpg, 70);
    enc2.encode(
        washed.as_raw(),
        washed.width(),
        washed.height(),
        image::ExtendedColorType::L8,
    )
    .unwrap();

    let (decoded_washed, _) =
        decode_print_qr_image(&washed_jpg).expect("low-contrast JPEG QR decode must succeed");
    assert_eq!(decoded_washed, print_cose);
}

#[test]
fn test_qr_decompression_bomb_and_invalid_inputs_rejected() {
    // 1. Decompression bomb: 1 byte over the 8192-byte limit.
    let over_limit = vec![b'A'; MAX_DECOMPRESSED_QR_BYTES + 1];
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&over_limit).unwrap();
    let compressed_over = enc.finish().unwrap();
    let bomb_qr = format!("{QR_PREFIX}{}", base45::encode(&compressed_over));

    let err = decode_qr_string(&bomb_qr).unwrap_err();
    assert!(matches!(err, AcapError::Qr(_)));

    // 2. Massive 2 MB zero-filled decompression bomb (compresses to ~2 KB).
    let huge_bomb = vec![0u8; 2 * 1024 * 1024];
    let mut enc_huge = ZlibEncoder::new(Vec::new(), Compression::best());
    enc_huge.write_all(&huge_bomb).unwrap();
    let compressed_huge = enc_huge.finish().unwrap();
    let huge_qr = format!("{QR_PREFIX}{}", base45::encode(&compressed_huge));
    assert!(matches!(decode_qr_string(&huge_qr), Err(AcapError::Qr(_))));

    // 3. Exact boundary (8192 bytes) must succeed.
    let exact_limit = vec![b'B'; MAX_DECOMPRESSED_QR_BYTES];
    let mut enc_ok = ZlibEncoder::new(Vec::new(), Compression::best());
    enc_ok.write_all(&exact_limit).unwrap();
    let compressed_ok = enc_ok.finish().unwrap();
    let ok_qr = format!("{QR_PREFIX}{}", base45::encode(&compressed_ok));
    assert_eq!(decode_qr_string(&ok_qr).unwrap(), exact_limit);

    // 4. Invalid prefix / invalid Base45 / invalid zlib.
    assert!(matches!(
        decode_qr_string("HC1:INVALID"),
        Err(AcapError::Qr(_))
    ));
    assert!(matches!(
        decode_qr_string("AC1:!!!invalid-base45!!!"),
        Err(AcapError::Qr(_))
    ));
    let bad_zlib = format!("{QR_PREFIX}{}", base45::encode(b"not valid zlib bytes"));
    assert!(matches!(decode_qr_string(&bad_zlib), Err(AcapError::Qr(_))));
}

#[test]
fn test_spoofed_acap_envelope_text_ambiguous_streams_and_resign() {
    // (a) Spoofed /ACAPEnvelope markers in page text/content streams & PDF comments must be ignored.
    let spoofed_pdf = create_sample_pdf(
        "Spoof Test /ACAPEnvelope true",
        &[
            "/ACAPEnvelope true << /Length 10 >> stream FAKE_JUMBF endstream",
            "% /ACAPEnvelope 99 0 R",
        ],
    )
    .unwrap();

    // Inject a PDF comment line containing spoofed /ACAPEnvelope markers right after %PDF-1.7\n
    // using an uncompressed sample document so raw spoofed text exists directly in the file bytes.
    let mut raw_spoof_doc = Document::with_version("1.7");
    let pages_id = raw_spoof_doc.new_object_id();
    let font_id = raw_spoof_doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let res_id = raw_spoof_doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let c_id = raw_spoof_doc.add_object(Stream::new(
        dictionary! {},
        b"% /ACAPEnvelope true\nBT /F1 12 Tf 50 750 Td (/ACAPEnvelope true stream FAKE endstream) Tj ET\n".to_vec(),
    ));
    let p_id = raw_spoof_doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => res_id,
        "Contents" => c_id,
    });
    raw_spoof_doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![p_id.into()],
            "Count" => 1,
        }),
    );
    let cat_id = raw_spoof_doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    raw_spoof_doc.trailer.set("Root", cat_id);
    let mut raw_spoof_bytes = Vec::new();
    raw_spoof_doc.save_to(&mut raw_spoof_bytes).unwrap();
    assert!(
        raw_spoof_bytes
            .windows(b"/ACAPEnvelope".len())
            .any(|w| w == b"/ACAPEnvelope"),
        "raw test PDF must contain literal spoofed /ACAPEnvelope text"
    );

    // Before signing, neither spoofed PDF contains a real /ACAPEnvelope stream.
    assert!(matches!(extract_jumbf(&spoofed_pdf), Err(AcapError::Pdf(_))));
    assert!(matches!(
        extract_jumbf(&raw_spoof_bytes),
        Err(AcapError::Pdf(_))
    ));

    // After signing, extract_jumbf resolves the authentic JUMBF stream and passes exhaustive coverage.
    let regions_1 = std::cell::RefCell::new(Vec::new());
    let hash_1 = std::cell::RefCell::new([0u8; 32]);
    let (signed_once, jumbf_1) = embed_jumbf_incremental(&raw_spoof_bytes, |regions, hash| {
        *regions_1.borrow_mut() = regions.to_vec();
        *hash_1.borrow_mut() = hash;
        mock_jumbf_builder(regions, hash)
    })
    .unwrap();

    let extracted_1 = extract_jumbf(&signed_once).unwrap();
    assert_eq!(extracted_1.jumbf_bytes, jumbf_1);
    let (ok_1, digest_1) = verify_exhaustive_coverage(
        &signed_once,
        &regions_1.into_inner(),
        extracted_1.jumbf_offset,
        extracted_1.jumbf_length,
    );
    assert!(ok_1);
    assert_eq!(digest_1, hash_1.into_inner());

    // (b) Incremental re-signing with an authoritative trailer /ACAPEnvelope ref resolves the newest envelope.
    let regions_2 = std::cell::RefCell::new(Vec::new());
    let hash_2 = std::cell::RefCell::new([0u8; 32]);
    let (signed_twice, jumbf_2) = embed_jumbf_incremental(&signed_once, |regions, hash| {
        *regions_2.borrow_mut() = regions.to_vec();
        *hash_2.borrow_mut() = hash;
        let mut out = mock_jumbf_builder(regions, hash)?;
        out.extend_from_slice(b"RESIGN_REV2");
        Ok(out)
    })
    .unwrap();

    assert_ne!(jumbf_1, jumbf_2);
    let extracted_2 = extract_jumbf(&signed_twice).unwrap();
    assert_eq!(extracted_2.jumbf_bytes, jumbf_2);
    let (ok_2, digest_2) = verify_exhaustive_coverage(
        &signed_twice,
        &regions_2.into_inner(),
        extracted_2.jumbf_offset,
        extracted_2.jumbf_length,
    );
    assert!(ok_2);
    assert_eq!(digest_2, hash_2.into_inner());

    // (c) Multiple /ACAPEnvelope true streams WITHOUT an authoritative trailer or Catalog ref must be rejected.
    let mut ambiguous_doc = Document::load_mem(&raw_spoof_bytes).unwrap();
    ambiguous_doc.add_object(Stream::new(
        dictionary! {
            "Type" => "EmbeddedFile",
            "Subtype" => "application/jumbf",
            "ACAPEnvelope" => true,
        },
        b"jumb_envelope_one".to_vec(),
    ));
    ambiguous_doc.add_object(Stream::new(
        dictionary! {
            "Type" => "EmbeddedFile",
            "Subtype" => "application/jumbf",
            "ACAPEnvelope" => true,
        },
        b"jumb_envelope_two".to_vec(),
    ));
    let mut ambiguous_bytes = Vec::new();
    ambiguous_doc.save_to(&mut ambiguous_bytes).unwrap();

    let err = extract_jumbf(&ambiguous_bytes).unwrap_err();
    assert!(
        matches!(err, AcapError::Pdf(ref msg) if msg.contains("Ambiguous")),
        "expected Ambiguous PDF error, got: {err:?}"
    );
}

#[test]
fn test_stamp_pdf_for_print_indirect_contents_array() {
    // Legal per ISO 32000-1 §7.7.3.3: Page 1 /Contents is an indirect reference to an Array of streams.
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let res_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let stream_a = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 740 Td (Part A) Tj ET\n".to_vec(),
    ));
    let stream_b = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Part B) Tj ET\n".to_vec(),
    ));
    let indirect_contents_arr = doc.add_object(Object::Array(vec![
        Object::Reference(stream_a),
        Object::Reference(stream_b),
    ]));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => res_id,
        "Contents" => Object::Reference(indirect_contents_arr),
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let cat_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", cat_id);

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).unwrap();

    let env_hash: [u8; 32] = Sha256::digest(b"indirect-contents-array-test").into();
    let qr = encode_print_qr(b"mock-print-cose-for-indirect-array", &env_hash).unwrap();
    let caption = PrintStampCaption {
        short_code: qr.short_code.clone(),
        org_name: "Hangalo Tecnologias".to_string(),
        author_role: "Auditor".to_string(),
        issued_at_iso: "2026-11-26T13:00:00Z".to_string(),
    };

    let stamped = stamp_pdf_for_print(&pdf_bytes, &qr.png_bytes, &caption)
        .expect("stamping PDF with indirect /Contents array must succeed");

    let parsed = Document::load_mem(&stamped).expect("stamped PDF must load cleanly");
    let p1 = *parsed.get_pages().values().next().unwrap();
    let p1_dict = parsed.get_dictionary(p1).unwrap();
    let contents_arr = p1_dict
        .get(b"Contents")
        .unwrap()
        .as_array()
        .expect("/Contents must be a flat Array of stream references");
    assert_eq!(
        contents_arr.len(),
        4,
        "expected [open_q, stream_a, stream_b, stamp_stream]"
    );
    for elem in contents_arr {
        let ref_id = elem.as_reference().expect("each entry must be an indirect ref");
        assert!(
            parsed.get_object(ref_id).unwrap().as_stream().is_ok(),
            "every entry in /Contents array must resolve directly to a Stream, not a nested Array"
        );
    }

    let rendered = String::from_utf8_lossy(&parsed.get_page_content(p1)).into_owned();
    assert!(rendered.contains("Part A"));
    assert!(rendered.contains("Part B"));
    assert!(rendered.contains("/ACAPQr Do"));
    assert!(rendered.contains(&caption.short_code));
}


// ===========================================================================
// Milestone 2A (v1.6): Compact QR, Center Logo, Pre-Flight Guard, Free PDF
// Placement, Rotated Pages & Angolan AGT Fiscal QR Coexistence Tests
// ===========================================================================

use acap_core::pdf::{
    create_sample_invoice_pdf_with_agt_qr, detect_existing_page_qrs, extract_agt_portal_url,
    stamp_pdf_with_options, PageSelection, QrAnchor, QrPlacement, StampPdfOptions, PT_PER_MM,
};
use acap_core::qr::{
    decode_all_qr_texts_from_image, encode_print_qr_with_style,
    normalize_and_validate_company_logo, QrCaptionMode, QrVisualStyle, MAX_COMPANY_LOGO_PNG_BYTES,
    MAX_LOGO_AREA_RATIO, MIN_MODULE_SIZE_MM, RECOMMENDED_LOGO_AREA_RATIO,
};
use image::{ExtendedColorType, ImageEncoder, Rgba, RgbaImage};

fn realistic_v15_print_cose() -> (Vec<u8>, [u8; 32]) {
    // 196 incompressible bytes -> Version 15 Level-H QR (M=77, M_total=85).
    let mut payload = Vec::with_capacity(196);
    payload.extend_from_slice(b"\xD2\x84\x43\xA1");
    let mut seed: [u8; 32] = Sha256::digest(b"acap-v1.6-integration-print-cose").into();
    for _ in 0..6 {
        payload.extend_from_slice(&seed);
        seed = Sha256::digest(seed).into();
    }
    let env_hash: [u8; 32] = Sha256::digest(&payload).into();
    (payload, env_hash)
}

fn build_rgba_company_logo_png(width: u32, height: u32) -> Vec<u8> {
    let mut rgba = RgbaImage::from_pixel(width, height, Rgba([0, 0, 0, 0]));
    let mx = width / 8;
    let my = height / 8;
    for y in my..(height - my) {
        for x in mx..(width - mx) {
            let center_band = x > width / 3 && x < (2 * width) / 3 && y > height / 3 && y < (2 * height) / 3;
            let px = if center_band {
                Rgba([210, 45, 35, 255])
            } else {
                Rgba([15, 70, 155, 220])
            };
            rgba.put_pixel(x, y, px);
        }
    }
    let mut out = Vec::new();
    let enc = image::codecs::png::PngEncoder::new(&mut out);
    enc.write_image(rgba.as_raw(), width, height, ExtendedColorType::Rgba8)
        .unwrap();
    out
}

fn create_multipage_sample_pdf(num_pages: u32, rotate: Option<i64>) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });

    let page_w_pt = (210.0 * PT_PER_MM) as f32;
    let page_h_pt = (297.0 * PT_PER_MM) as f32;
    let mut kids = Vec::new();
    for p in 1..=num_pages {
        let res_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
        });
        let content_id = doc.add_object(Stream::new(
            dictionary! {},
            format!("BT /F1 12 Tf 40 780 Td (Page {p} of {num_pages}) Tj ET\n").into_bytes(),
        ));
        let mut page_dict = dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), page_w_pt.into(), page_h_pt.into()],
            "Resources" => res_id,
            "Contents" => content_id,
        };
        if let Some(rot) = rotate {
            page_dict.set("Rotate", rot);
        }
        let page_id = doc.add_object(page_dict);
        kids.push(page_id.into());
    }

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => num_pages as i64,
        }),
    );
    let cat_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", cat_id);

    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn test_v16_qr_caption_modes_and_free_page_placement() {
    let (print_cose, env_hash) = realistic_v15_print_cose();
    let style = QrVisualStyle {
        caption_mode: QrCaptionMode::CompactCode,
        use_company_logo: false,
        logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
        border: true,
    };
    let (qr_artifact, report) =
        encode_print_qr_with_style(&print_cose, &env_hash, &style, 24.0, None)
            .expect("24 mm V15 QR must pass 2-stage pre-flight");
    assert!(report.passed);
    assert!(report.decoded_roundtrip_ok);
    assert_eq!(report.logo_area_ratio, 0.0);

    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: "Hangalo Tecnologias Lda".to_string(),
        author_role: "Sistema de Faturação".to_string(),
        issued_at_iso: "2026-11-26T16:00:00Z".to_string(),
    };

    let pdf_3p = create_multipage_sample_pdf(3, None);

    // 1. CompactCode at TopCenter on First page
    let opts_compact = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::First,
            anchor: QrAnchor::TopCenter,
            x_mm: None,
            y_mm: None,
            size_mm: 24.0,
        },
        style: style.clone(),
        prevent_qr_collision: true,
    };
    let stamped_compact =
        stamp_pdf_with_options(&pdf_3p, &qr_artifact.png_bytes, &caption, &opts_compact)
            .expect("CompactCode TopCenter stamping must succeed");
    let doc_c = Document::load_mem(&stamped_compact).unwrap();
    let pages_c = doc_c.get_pages();
    let p1_txt = String::from_utf8_lossy(&doc_c.get_page_content(pages_c[&1])).into_owned();
    let p2_txt = String::from_utf8_lossy(&doc_c.get_page_content(pages_c[&2])).into_owned();
    assert!(p1_txt.contains("/ACAPQr Do"));
    assert!(p1_txt.contains(&caption.short_code));
    assert!(
        !p1_txt.contains("ACAP VERIFICACAO IMPRESSA"),
        "CompactCode must not render expanded banner header"
    );
    assert!(!p2_txt.contains("/ACAPQr Do"));

    // Verify detected bbox on Page 1 matches TopCenter: x = (210-24)/2 = 93 mm, y = 10 mm
    let qrs_p1 = detect_existing_page_qrs(&stamped_compact, 1).unwrap();
    assert_eq!(qrs_p1.len(), 1);
    assert!(qrs_p1[0].is_acap);
    assert!(!qrs_p1[0].is_agt_candidate);
    assert!((qrs_p1[0].bbox_mm[0] - 93.0).abs() < 0.5);
    assert!((qrs_p1[0].bbox_mm[1] - 10.0).abs() < 0.5);
    assert!((qrs_p1[0].bbox_mm[2] - 24.0).abs() < 0.5);
    assert!((qrs_p1[0].bbox_mm[3] - 24.0).abs() < 0.5);

    // 2. QrOnly at CustomXy (42.5, 115.0) on Last page (Page 3)
    let opts_qronly = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::Last,
            anchor: QrAnchor::CustomXy,
            x_mm: Some(42.5),
            y_mm: Some(115.0),
            size_mm: 24.0,
        },
        style: QrVisualStyle {
            caption_mode: QrCaptionMode::QrOnly,
            use_company_logo: false,
            logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
            border: false,
        },
        prevent_qr_collision: true,
    };
    let stamped_qronly =
        stamp_pdf_with_options(&pdf_3p, &qr_artifact.png_bytes, &caption, &opts_qronly)
            .expect("QrOnly Last page CustomXy stamping must succeed");
    let doc_q = Document::load_mem(&stamped_qronly).unwrap();
    let pages_q = doc_q.get_pages();
    let p3_txt = String::from_utf8_lossy(&doc_q.get_page_content(pages_q[&3])).into_owned();
    assert!(p3_txt.contains("/ACAPQr Do"));
    assert!(
        !p3_txt.contains(&caption.short_code),
        "QrOnly must emit zero text lines"
    );
    assert!(detect_existing_page_qrs(&stamped_qronly, 1).unwrap().is_empty());
    let qrs_p3 = detect_existing_page_qrs(&stamped_qronly, 3).unwrap();
    assert_eq!(qrs_p3.len(), 1);
    assert!((qrs_p3[0].bbox_mm[0] - 42.5).abs() < 0.5);
    assert!((qrs_p3[0].bbox_mm[1] - 115.0).abs() < 0.5);

    // 3. ExpandedBanner on All pages
    let opts_all = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::All,
            anchor: QrAnchor::BottomLeft,
            x_mm: None,
            y_mm: None,
            size_mm: 24.0,
        },
        style: QrVisualStyle {
            caption_mode: QrCaptionMode::ExpandedBanner,
            ..QrVisualStyle::default()
        },
        prevent_qr_collision: true,
    };
    let stamped_all =
        stamp_pdf_with_options(&pdf_3p, &qr_artifact.png_bytes, &caption, &opts_all)
            .expect("ExpandedBanner All pages stamping must succeed");
    let doc_a = Document::load_mem(&stamped_all).unwrap();
    for (&page_num, &page_id) in doc_a.get_pages().iter() {
        let txt = String::from_utf8_lossy(&doc_a.get_page_content(page_id)).into_owned();
        assert!(txt.contains("/ACAPQr Do"), "page {page_num} missing QR");
        assert!(
            txt.contains("ACAP VERIFICACAO IMPRESSA"),
            "page {page_num} missing expanded banner header"
        );
        assert!(txt.contains(&caption.short_code));
        assert!(txt.contains(&caption.org_name));
    }

    // 4. PageNumber { page: 2 } and out-of-bounds rejections
    let opts_p2 = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::PageNumber { page: 2 },
            anchor: QrAnchor::TopLeft,
            x_mm: None,
            y_mm: None,
            size_mm: 24.0,
        },
        ..StampPdfOptions::default()
    };
    let stamped_p2 =
        stamp_pdf_with_options(&pdf_3p, &qr_artifact.png_bytes, &caption, &opts_p2).unwrap();
    assert!(detect_existing_page_qrs(&stamped_p2, 1).unwrap().is_empty());
    assert_eq!(detect_existing_page_qrs(&stamped_p2, 2).unwrap().len(), 1);
    assert!(detect_existing_page_qrs(&stamped_p2, 3).unwrap().is_empty());

    let opts_oob = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::First,
            anchor: QrAnchor::CustomXy,
            x_mm: Some(195.0), // 195 + 24 = 219 > 210 mm A4 width
            y_mm: Some(10.0),
            size_mm: 24.0,
        },
        ..StampPdfOptions::default()
    };
    assert!(matches!(
        stamp_pdf_with_options(&pdf_3p, &qr_artifact.png_bytes, &caption, &opts_oob),
        Err(AcapError::Pdf(_))
    ));

    // 5. Rotated pages (/Rotate 90, 180, 270) preserve exact visible top-left mm coordinates
    for rot in [90, 180, 270] {
        let rot_pdf = create_multipage_sample_pdf(1, Some(rot));
        let rot_opts = StampPdfOptions {
            placement: QrPlacement {
                page_selection: PageSelection::First,
                anchor: QrAnchor::CustomXy,
                x_mm: Some(25.0),
                y_mm: Some(15.0),
                size_mm: 24.0,
            },
            style: QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                ..QrVisualStyle::default()
            },
            prevent_qr_collision: true,
        };
        let stamped_rot =
            stamp_pdf_with_options(&rot_pdf, &qr_artifact.png_bytes, &caption, &rot_opts)
                .unwrap_or_else(|e| panic!("stamping /Rotate {rot} PDF failed: {e}"));
        let qrs_rot = detect_existing_page_qrs(&stamped_rot, 1).unwrap();
        assert_eq!(qrs_rot.len(), 1, "/Rotate {rot} QR must be detected");
        assert!(
            (qrs_rot[0].bbox_mm[0] - 25.0).abs() < 0.5
                && (qrs_rot[0].bbox_mm[1] - 15.0).abs() < 0.5
                && (qrs_rot[0].bbox_mm[2] - 24.0).abs() < 0.5
                && (qrs_rot[0].bbox_mm[3] - 24.0).abs() < 0.5,
            "/Rotate {rot} bbox mismatch: {:?}",
            qrs_rot[0].bbox_mm
        );
    }
}

#[test]
fn test_v16_center_logo_normalizer_preflight_rgb_pdf_and_limits() {
    let (print_cose, env_hash) = realistic_v15_print_cose();

    // 1. Normalize oversized transparent RGBA PNG (512x320) -> opaque white PNG <= 32 KiB + SHA-256 hex
    let raw_rgba = build_rgba_company_logo_png(512, 320);
    let (norm_png, sha_hex) =
        normalize_and_validate_company_logo(&raw_rgba, RECOMMENDED_LOGO_AREA_RATIO)
            .expect("company logo normalization must succeed");
    assert!(norm_png.len() <= MAX_COMPANY_LOGO_PNG_BYTES);
    assert_eq!(sha_hex, hex::encode(Sha256::digest(&norm_png)));

    let loaded_norm = image::load_from_memory(&norm_png).unwrap();
    assert_eq!(loaded_norm.color(), image::ColorType::Rgb8);
    assert!(loaded_norm.width() <= 256 && loaded_norm.height() <= 256);
    // Transparent outer corner (0, 0) must be composited onto pure opaque white #FFFFFF.
    assert_eq!(
        *loaded_norm.to_rgb8().get_pixel(0, 0),
        image::Rgb([255, 255, 255])
    );

    // 2. Encode styled QR with 14% center logo -> passes 300 DPI pre-flight & decodes cleanly
    let style_ok = QrVisualStyle {
        caption_mode: QrCaptionMode::CompactCode,
        use_company_logo: true,
        logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
        border: false,
    };
    let (qr_rgb, report) =
        encode_print_qr_with_style(&print_cose, &env_hash, &style_ok, 24.0, Some(&norm_png))
            .expect("24 mm QR with 14% center logo must pass 300 DPI pre-flight");
    assert!(report.passed && report.decoded_roundtrip_ok);
    assert!(report.logo_area_ratio > 0.0 && report.logo_area_ratio <= RECOMMENDED_LOGO_AREA_RATIO);

    let (decoded_cose, _) = decode_print_qr_image(&qr_rgb.png_bytes)
        .expect("RGB QR with center logo must decode cleanly");
    assert_eq!(decoded_cose, print_cose);

    // 3. Stamp RGB logo QR onto a PDF and confirm ColorSpace is DeviceRGB and re-detectable
    let sample_pdf = create_sample_pdf("Fatura Comercial", &["Total: 500.000,00 AOA"]).unwrap();
    let caption = PrintStampCaption {
        short_code: qr_rgb.short_code.clone(),
        org_name: "Hangalo Tecnologias".to_string(),
        author_role: "Faturação".to_string(),
        issued_at_iso: "2026-11-26T16:15:00Z".to_string(),
    };
    let stamped_rgb = stamp_pdf_with_options(
        &sample_pdf,
        &qr_rgb.png_bytes,
        &caption,
        &StampPdfOptions::default(),
    )
    .expect("stamping RGB center-logo QR onto PDF must succeed");
    let doc = Document::load_mem(&stamped_rgb).unwrap();
    let p1 = *doc.get_pages().values().next().unwrap();
    let res_ref = doc
        .get_dictionary(p1)
        .unwrap()
        .get(b"Resources")
        .unwrap()
        .as_reference()
        .unwrap();
    let xobjs = doc
        .get_dictionary(res_ref)
        .unwrap()
        .get(b"XObject")
        .unwrap()
        .as_dict()
        .unwrap();
    let qr_ref = xobjs.get(b"ACAPQr").unwrap().as_reference().unwrap();
    let qr_stream = doc.get_object(qr_ref).unwrap().as_stream().unwrap();
    assert_eq!(
        qr_stream.dict.get(b"ColorSpace").unwrap().as_name().unwrap(),
        b"DeviceRGB"
    );

    let detected = detect_existing_page_qrs(&stamped_rgb, 1).unwrap();
    assert_eq!(detected.len(), 1);
    assert!(detected[0].is_acap);
    assert_eq!(decode_qr_string(&detected[0].content).unwrap(), print_cose);

    // 4. Reject logo_area_ratio = 0.20 (> 0.16) with QrLogoAreaTooLarge
    let style_too_big = QrVisualStyle {
        use_company_logo: true,
        logo_area_ratio: 0.20,
        ..QrVisualStyle::default()
    };
    let err_logo =
        encode_print_qr_with_style(&print_cose, &env_hash, &style_too_big, 26.0, Some(&norm_png))
            .unwrap_err();
    assert!(
        matches!(
            err_logo,
            AcapError::QrLogoAreaTooLarge { ratio, max }
            if (ratio - 0.20).abs() < 1e-9 && (max - MAX_LOGO_AREA_RATIO).abs() < 1e-9
        ),
        "expected QrLogoAreaTooLarge, got: {err_logo:?}"
    );

    // 5. Reject too-small physical size (12.0 mm for Version 15) with QrModuleTooSmall
    let err_small =
        encode_print_qr_with_style(&print_cose, &env_hash, &QrVisualStyle::default(), 12.0, None)
            .unwrap_err();
    assert!(
        matches!(
            err_small,
            AcapError::QrModuleTooSmall {
                actual_mm,
                min_mm,
                recommended_size_mm
            } if actual_mm < MIN_MODULE_SIZE_MM
                && (min_mm - MIN_MODULE_SIZE_MM).abs() < 1e-9
                && recommended_size_mm >= 25.0
        ),
        "expected QrModuleTooSmall, got: {err_small:?}"
    );
}

#[test]
fn test_v16_agt_fiscal_qr_coexistence_collision_guard_and_multi_qr_photo() {
    let agt_url =
        "https://portaldocontribuinte.minfin.gov.ao/consultar-documento?doc=FT2026/00142&nif=5412093110";
    let invoice_pdf = create_sample_invoice_pdf_with_agt_qr(
        "FATURA FT 2026/00142 — EMPRESA EMISSORA LDA",
        &[
            "NIF: 5412093110",
            "Cliente: Hangalo Tecnologias Lda",
            "Total Geral: 500.000,00 AOA",
        ],
        agt_url,
    )
    .expect("sample AGT invoice PDF generation must succeed");

    // 1. Detect pre-existing top-right AGT QR and extract its portal URL
    let existing = detect_existing_page_qrs(&invoice_pdf, 1)
        .expect("detect_existing_page_qrs must succeed on AGT invoice");
    assert_eq!(existing.len(), 1);
    assert!(!existing[0].is_acap);
    assert!(existing[0].is_agt_candidate);
    assert_eq!(existing[0].content, agt_url);
    assert!((existing[0].bbox_mm[0] - 172.0).abs() < 0.5);
    assert!((existing[0].bbox_mm[1] - 10.0).abs() < 0.5);
    assert!((existing[0].bbox_mm[2] - 28.0).abs() < 0.5);
    assert!((existing[0].bbox_mm[3] - 28.0).abs() < 0.5);

    let extracted_url = extract_agt_portal_url(&invoice_pdf).unwrap();
    assert_eq!(extracted_url.as_deref(), Some(agt_url));

    // Prepare an ACAP QR artifact to stamp onto the AGT invoice
    let (print_cose, env_hash) = realistic_v15_print_cose();
    let (acap_qr, _) =
        encode_print_qr_with_style(&print_cose, &env_hash, &QrVisualStyle::default(), 24.0, None)
            .unwrap();
    let caption = PrintStampCaption {
        short_code: acap_qr.short_code.clone(),
        org_name: "Empresa Emissora Lda".to_string(),
        author_role: "Sistema de Faturação".to_string(),
        issued_at_iso: "2026-11-26T16:20:00Z".to_string(),
    };

    // 2. Direct overlap (TopRight) must fail with QrCollisionWithExistingCode
    let opts_overlap = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::First,
            anchor: QrAnchor::TopRight,
            x_mm: None,
            y_mm: None,
            size_mm: 24.0,
        },
        ..StampPdfOptions::default()
    };
    let err_overlap =
        stamp_pdf_with_options(&invoice_pdf, &acap_qr.png_bytes, &caption, &opts_overlap)
            .unwrap_err();
    assert!(
        matches!(
            err_overlap,
            AcapError::QrCollisionWithExistingCode { page: 1, .. }
        ),
        "expected QrCollisionWithExistingCode on direct overlap, got: {err_overlap:?}"
    );

    // 3. Placement within 4.0 mm isolation zone (x = 146.0 + 24.0 = 170.0 -> 2.0 mm gap < 4.0 mm) must fail
    let opts_too_close = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::First,
            anchor: QrAnchor::CustomXy,
            x_mm: Some(146.0),
            y_mm: Some(10.0),
            size_mm: 24.0,
        },
        ..StampPdfOptions::default()
    };
    let err_close =
        stamp_pdf_with_options(&invoice_pdf, &acap_qr.png_bytes, &caption, &opts_too_close)
            .unwrap_err();
    assert!(
        matches!(
            err_close,
            AcapError::QrCollisionWithExistingCode { page: 1, .. }
        ),
        "expected QrCollisionWithExistingCode within 4 mm margin, got: {err_close:?}"
    );

    // 4. Stamping at TopCenter (recommended v1.6 AGT coexistence layout) succeeds cleanly!
    let opts_coexist = StampPdfOptions {
        placement: QrPlacement {
            page_selection: PageSelection::First,
            anchor: QrAnchor::TopCenter,
            x_mm: None,
            y_mm: None,
            size_mm: 24.0,
        },
        ..StampPdfOptions::default()
    };
    let coexisting_pdf =
        stamp_pdf_with_options(&invoice_pdf, &acap_qr.png_bytes, &caption, &opts_coexist)
            .expect("TopCenter stamping on AGT invoice must succeed without collision");

    // Both independent QRs (AGT untouched + ACAP stamped) are now detected on Page 1.
    let both_qrs = detect_existing_page_qrs(&coexisting_pdf, 1).unwrap();
    assert_eq!(both_qrs.len(), 2);
    assert!(both_qrs.iter().any(|q| q.is_agt_candidate && q.content == agt_url));
    assert!(both_qrs.iter().any(|q| q.is_acap && q.content == acap_qr.payload_string));

    // 5. Composite camera photo containing BOTH AGT QR (top-right) and ACAP QR (top-center):
    //    - decode_all_qr_texts_from_image finds both QRs with distinct normalized boxes
    //    - decode_print_qr_image ignores the AGT QR and decodes the exact ACAP print_cose bytes
    let agt_code =
        qrcode::QrCode::with_error_correction_level(agt_url.as_bytes(), qrcode::EcLevel::M)
            .unwrap();
    let agt_mods = agt_code.width() as u32;
    let agt_px = (agt_mods + 8) * 6;
    let mut agt_img = GrayImage::from_pixel(agt_px, agt_px, Luma([255u8]));
    for my in 0..agt_mods {
        for mx in 0..agt_mods {
            if agt_code[(mx as usize, my as usize)] == qrcode::Color::Dark {
                for dy in 0..6 {
                    for dx in 0..6 {
                        agt_img.put_pixel((mx + 4) * 6 + dx, (my + 4) * 6 + dy, Luma([0u8]));
                    }
                }
            }
        }
    }

    let acap_img = image::load_from_memory(&acap_qr.png_bytes)
        .unwrap()
        .to_luma8();
    let (aw, ah) = acap_img.dimensions();
    let canvas_w = aw + agt_px + 240;
    let canvas_h = ah.max(agt_px) + 160;
    let mut composite = GrayImage::from_pixel(canvas_w, canvas_h, Luma([245u8]));

    // Paste ACAP QR at top-center-left and AGT QR at top-right (just like a photographed AGT invoice).
    let acap_x = 60;
    let acap_y = 60;
    for y in 0..ah {
        for x in 0..aw {
            composite.put_pixel(acap_x + x, acap_y + y, *acap_img.get_pixel(x, y));
        }
    }
    let agt_x = acap_x + aw + 120;
    let agt_y = 60;
    for y in 0..agt_px {
        for x in 0..agt_px {
            composite.put_pixel(agt_x + x, agt_y + y, *agt_img.get_pixel(x, y));
        }
    }

    let mut composite_png = Vec::new();
    let enc = image::codecs::png::PngEncoder::new(&mut composite_png);
    enc.write_image(
        composite.as_raw(),
        composite.width(),
        composite.height(),
        ExtendedColorType::L8,
    )
    .unwrap();

    let all_decoded = decode_all_qr_texts_from_image(&composite_png).unwrap();
    assert_eq!(
        all_decoded.len(),
        2,
        "composite photo must expose both AGT and ACAP QRs"
    );
    assert!(all_decoded.iter().any(|(t, _)| t == agt_url));
    assert!(all_decoded
        .iter()
        .any(|(t, _)| t == &acap_qr.payload_string));

    let (decoded_acap, raw_str) = decode_print_qr_image(&composite_png)
        .expect("decode_print_qr_image must ignore AGT QR and decode AC1: payload");
    assert_eq!(decoded_acap, print_cose);
    assert_eq!(raw_str, acap_qr.payload_string);

    // An image containing ONLY the AGT QR must fail cleanly without panicking.
    let mut agt_only_png = Vec::new();
    let enc_agt = image::codecs::png::PngEncoder::new(&mut agt_only_png);
    enc_agt
        .write_image(
            agt_img.as_raw(),
            agt_img.width(),
            agt_img.height(),
            ExtendedColorType::L8,
        )
        .unwrap();
    assert!(matches!(
        decode_print_qr_image(&agt_only_png),
        Err(AcapError::Qr(ref msg)) if msg.contains("AC1:")
    ));
}

#[test]
fn test_v16_detect_dctdecode_jpeg_and_form_xobject_qrs() {
    // Verify detect_existing_page_qrs handles JPEG (DCTDecode) Image XObjects AND Form XObjects.
    let agt_url = "https://quiosqueagt.minfin.gov.ao/fatura/998877";
    let code =
        qrcode::QrCode::with_error_correction_level(agt_url.as_bytes(), qrcode::EcLevel::M)
            .unwrap();
    let mods = code.width() as u32;
    let dim = (mods + 8) * 6;
    let mut gray = GrayImage::from_pixel(dim, dim, Luma([255u8]));
    for my in 0..mods {
        for mx in 0..mods {
            if code[(mx as usize, my as usize)] == qrcode::Color::Dark {
                for dy in 0..6 {
                    for dx in 0..6 {
                        gray.put_pixel((mx + 4) * 6 + dx, (my + 4) * 6 + dy, Luma([0u8]));
                    }
                }
            }
        }
    }
    let mut jpeg_bytes = Vec::new();
    let mut jenc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, 90);
    jenc.encode(gray.as_raw(), dim, dim, ExtendedColorType::L8)
        .unwrap();

    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let jpeg_xobj_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => dim as i64,
            "Height" => dim as i64,
            "ColorSpace" => "DeviceGray",
            "BitsPerComponent" => 8,
            "Filter" => "DCTDecode",
        },
        jpeg_bytes,
    ));

    // Wrap the JPEG QR inside a Form XObject placed at visible (150 mm, 20 mm), size 30 mm.
    let page_w_pt = 210.0 * PT_PER_MM;
    let page_h_pt = 297.0 * PT_PER_MM;
    let qr_pt = 30.0 * PT_PER_MM;
    let form_res = dictionary! {
        "XObject" => dictionary! { "JpegQr" => jpeg_xobj_id },
    };
    let form_stream_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Form",
            "BBox" => vec![0.into(), 0.into(), (qr_pt as f32).into(), (qr_pt as f32).into()],
            "Resources" => form_res,
        },
        format!("q {qr_pt:.2} 0 0 {qr_pt:.2} 0 0 cm /JpegQr Do Q\n").into_bytes(),
    ));

    let tx = 150.0 * PT_PER_MM;
    let ty = page_h_pt - (20.0 + 30.0) * PT_PER_MM;
    let page_content_id = doc.add_object(Stream::new(
        dictionary! {},
        format!("q 1 0 0 1 {tx:.2} {ty:.2} cm /HeaderForm Do Q\n").into_bytes(),
    ));
    let page_res_id = doc.add_object(dictionary! {
        "XObject" => dictionary! { "HeaderForm" => form_stream_id },
    });
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), (page_w_pt as f32).into(), (page_h_pt as f32).into()],
        "Resources" => page_res_id,
        "Contents" => page_content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let cat_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", cat_id);

    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).unwrap();

    let detected = detect_existing_page_qrs(&pdf_bytes, 1).unwrap();
    assert_eq!(detected.len(), 1);
    assert!(detected[0].is_agt_candidate);
    assert_eq!(detected[0].content, agt_url);
    assert!((detected[0].bbox_mm[0] - 150.0).abs() < 0.5);
    assert!((detected[0].bbox_mm[1] - 20.0).abs() < 0.5);
    assert!((detected[0].bbox_mm[2] - 30.0).abs() < 0.5);
    assert!((detected[0].bbox_mm[3] - 30.0).abs() < 0.5);
    assert_eq!(
        extract_agt_portal_url(&pdf_bytes).unwrap().as_deref(),
        Some(agt_url)
    );
}
