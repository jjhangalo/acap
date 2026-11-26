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
    let page_content = doc.get_page_content(page1_id).unwrap();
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

    let rendered = String::from_utf8_lossy(&parsed.get_page_content(p1).unwrap()).into_owned();
    assert!(rendered.contains("Part A"));
    assert!(rendered.contains("Part B"));
    assert!(rendered.contains("/ACAPQr Do"));
    assert!(rendered.contains(&caption.short_code));
}
