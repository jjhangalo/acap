//! PDF hard-binding, incremental JUMBF embedding, exhaustive byte-range verification,
//! and visual print-copy QR stamping for ACAP (`AuthorityEnvelope`).

use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use sha2::{Digest, Sha256};

use crate::error::{AcapError, Result};
use crate::model::ByteRegion;

/// Canonical MIME type for PDF documents.
pub const PDF_MIME: &str = "application/pdf";

/// PNG 8-byte file signature.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// JPEG SOI + marker prefix.
const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

/// Maximum convergence iterations for byte-range / CBOR integer-width fixed point.
const MAX_CONVERGENCE_ITERS: usize = 5;

/// Extracted raw JUMBF payload and its exact byte location inside a PDF file.
#[derive(Debug, Clone)]
pub struct ExtractedPdfEnvelope {
    pub jumbf_bytes: Vec<u8>,
    pub jumbf_offset: u64,
    pub jumbf_length: u64,
    pub total_file_length: u64,
}

/// Human-readable verification metadata rendered alongside the QR stamp on printed PDFs.
#[derive(Debug, Clone)]
pub struct PrintStampCaption {
    pub short_code: String,
    pub org_name: String,
    pub author_role: String,
    pub issued_at_iso: String,
}

/// Strict anti-polyglot PDF format validation.
///
/// Rejects prepended polyglot headers (e.g., ZIP/HTML/image prefixes before `%PDF-`)
/// by requiring `%PDF-1.x` or `%PDF-2.x` strictly at byte offset 0, and verifies that
/// a valid `startxref <offset> %%EOF` trailer structure exists at the end of the file.
pub fn is_valid_pdf_format(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }

    let valid_header = (bytes.starts_with(b"%PDF-1.") || bytes.starts_with(b"%PDF-2."))
        && bytes[7].is_ascii_digit();
    if !valid_header {
        return false;
    }

    // ISO 32000-1 Annex H: %%EOF must appear within the final 1024 bytes.
    let tail_start = bytes.len().saturating_sub(1024);
    let tail = &bytes[tail_start..];

    let Some(eof_rel) = find_last_subslice(tail, b"%%EOF") else {
        return false;
    };

    // Require `startxref` followed by a valid integer offset preceding the final `%%EOF`.
    let before_eof = &tail[..eof_rel];
    let Some(sxref_rel) = find_last_subslice(before_eof, b"startxref") else {
        return false;
    };

    let after_keyword = &before_eof[sxref_rel + b"startxref".len()..];
    let offset_str = match std::str::from_utf8(after_keyword) {
        Ok(s) => s.trim(),
        Err(_) => return false,
    };

    match offset_str.parse::<usize>() {
        Ok(offset) => offset < bytes.len(),
        Err(_) => false,
    }
}

/// Detects canonical MIME format from raw file bytes using strict magic checks.
pub fn detect_format(bytes: &[u8]) -> &'static str {
    if is_valid_pdf_format(bytes) {
        PDF_MIME
    } else if bytes.starts_with(PNG_MAGIC) {
        "image/png"
    } else if bytes.len() >= JPEG_MAGIC.len() && bytes.starts_with(JPEG_MAGIC) {
        "image/jpeg"
    } else {
        "application/octet-stream"
    }
}

/// Embeds an ACAP JUMBF superbox into a PDF via a standards-compliant incremental update
/// with exhaustive two-range SHA-256 byte-range hard-binding.
///
/// The `build_jumbf` closure is called iteratively with a zeroed hash `[0u8; 32]` until
/// `jumbf_offset`, `jumbf_len`, and `coverage_index` reach an exact byte-length fixed point
/// (accounting for CBOR integer-width transitions and PDF decimal offset widths). Once
/// stabilized, the real SHA-256 over the two covered byte ranges is computed, `build_jumbf`
/// is invoked one final time, and the resulting bytes are spliced directly at `jumbf_offset`.
pub fn embed_jumbf_incremental<F>(
    original_pdf: &[u8],
    build_jumbf: F,
) -> Result<(Vec<u8>, Vec<u8>)>
where
    F: Fn(&[ByteRegion], [u8; 32]) -> Result<Vec<u8>>,
{
    if !is_valid_pdf_format(original_pdf) {
        return Err(AcapError::InvalidFormat(
            "Input is not a valid PDF document (must start at offset 0 with %PDF-1.x/%PDF-2.x and have a valid trailer)".into(),
        ));
    }

    let orig_doc = Document::load_mem(original_pdf)
        .map_err(|e| AcapError::Pdf(format!("Failed to parse original PDF with lopdf: {e}")))?;

    let orig_startxref = orig_doc.xref_start;
    if orig_startxref >= original_pdf.len() {
        return Err(AcapError::Pdf(format!(
            "Original PDF startxref offset ({orig_startxref}) exceeds file length ({})",
            original_pdf.len()
        )));
    }

    let root_ref = orig_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|e| AcapError::Pdf(format!("Original PDF trailer missing valid /Root reference: {e}")))?;

    let orig_info_ref = orig_doc
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|obj| obj.as_reference().ok());

    let orig_size = orig_doc
        .trailer
        .get(b"Size")
        .and_then(Object::as_i64)
        .ok()
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let env_obj_id = orig_size.max(orig_doc.max_id.saturating_add(1)).max(1);
    let new_size = env_obj_id
        .checked_add(1)
        .ok_or_else(|| AcapError::Pdf("PDF object ID overflow".into()))?;

    let needs_leading_newline = !original_pdf.ends_with(b"\n");
    let obj_offset = original_pdf.len() + usize::from(needs_leading_newline);

    let build_layout = |jumbf_len: usize| -> (String, u64, String, u64, [ByteRegion; 2]) {
        let obj_header = format!(
            "{env_obj_id} 0 obj\n<< /Type /EmbeddedFile /Subtype /application#2Fjumbf /ACAPEnvelope true /Length {jumbf_len} >>\nstream\n"
        );
        let jumbf_offset = (obj_offset + obj_header.len()) as u64;
        let obj_footer = "\nendstream\nendobj\n";
        let xref_offset = obj_offset + obj_header.len() + jumbf_len + obj_footer.len();

        let mut trailer_entries = format!(
            "/Size {new_size} /Root {} {} R /Prev {orig_startxref} /ACAPEnvelope {env_obj_id} 0 R",
            root_ref.0, root_ref.1
        );
        if let Some((info_id, info_gen)) = orig_info_ref {
            trailer_entries.push_str(&format!(" /Info {info_id} {info_gen} R"));
        }

        // ISO 32000-1 §7.5.4: each xref entry is strictly 20 bytes ("nnnnnnnnnn ggggg n \n").
        let suffix = format!(
            "{obj_footer}xref\n{env_obj_id} 1\n{obj_offset:010} 00000 n \ntrailer\n<< {trailer_entries} >>\nstartxref\n{xref_offset}\n%%EOF\n"
        );

        let total_len = (obj_offset + obj_header.len() + jumbf_len + suffix.len()) as u64;
        let jumbf_end = jumbf_offset + jumbf_len as u64;
        let regions = [
            ByteRegion {
                offset: 0,
                length: jumbf_offset,
            },
            ByteRegion {
                offset: jumbf_end,
                length: total_len - jumbf_end,
            },
        ];

        (obj_header, jumbf_offset, suffix, total_len, regions)
    };

    // Initial seed pass to estimate JUMBF byte length.
    let (_, _, _, _, seed_regions) = build_layout(512);
    let seed_jumbf = build_jumbf(&seed_regions, [0u8; 32])?;
    if seed_jumbf.is_empty() {
        return Err(AcapError::Pdf(
            "JUMBF builder produced an empty envelope".into(),
        ));
    }

    let mut candidate_len = seed_jumbf.len();
    let mut converged: Option<(String, u64, String, u64, [ByteRegion; 2], usize)> = None;

    for _ in 0..MAX_CONVERGENCE_ITERS {
        let (obj_header, jumbf_offset, suffix, total_len, regions) = build_layout(candidate_len);
        let trial_jumbf = build_jumbf(&regions, [0u8; 32])?;
        if trial_jumbf.is_empty() {
            return Err(AcapError::Pdf(
                "JUMBF builder produced an empty envelope during convergence".into(),
            ));
        }

        if trial_jumbf.len() == candidate_len {
            converged = Some((
                obj_header,
                jumbf_offset,
                suffix,
                total_len,
                regions,
                candidate_len,
            ));
            break;
        }
        candidate_len = trial_jumbf.len();
    }

    let (obj_header, jumbf_offset, suffix, total_len, regions, jumbf_len) = converged.ok_or_else(
        || {
            AcapError::Pdf(format!(
                "JUMBF byte-range layout failed to stabilize within {MAX_CONVERGENCE_ITERS} iterations"
            ))
        },
    )?;

    // Assemble signed PDF buffer with zeroed JUMBF slot to hash the exact final surrounding bytes.
    let mut signed_pdf = Vec::with_capacity(total_len as usize);
    signed_pdf.extend_from_slice(original_pdf);
    if needs_leading_newline {
        signed_pdf.push(b'\n');
    }
    signed_pdf.extend_from_slice(obj_header.as_bytes());
    if signed_pdf.len() as u64 != jumbf_offset {
        return Err(AcapError::Pdf(
            "Internal offset mismatch before JUMBF slot".into(),
        ));
    }
    signed_pdf.resize(signed_pdf.len() + jumbf_len, 0u8);
    signed_pdf.extend_from_slice(suffix.as_bytes());
    if signed_pdf.len() as u64 != total_len {
        return Err(AcapError::Pdf(
            "Internal total length mismatch after incremental suffix".into(),
        ));
    }

    // Compute exact SHA-256 over region_0 || region_1.
    let mut hasher = Sha256::new();
    for region in &regions {
        let start = region.offset as usize;
        let end = (region.offset + region.length) as usize;
        hasher.update(&signed_pdf[start..end]);
    }
    let real_hash: [u8; 32] = hasher.finalize().into();

    // Final build with real content hash and splice into the exact placeholder slot.
    let final_jumbf = build_jumbf(&regions, real_hash)?;
    if final_jumbf.len() != jumbf_len {
        return Err(AcapError::Pdf(format!(
            "Final JUMBF length ({}) diverged from stabilized length ({jumbf_len})",
            final_jumbf.len()
        )));
    }

    let splice_start = jumbf_offset as usize;
    let splice_end = splice_start + jumbf_len;
    signed_pdf[splice_start..splice_end].copy_from_slice(&final_jumbf);

    let (exhaustive, verified_hash) =
        verify_exhaustive_coverage(&signed_pdf, &regions, jumbf_offset, jumbf_len as u64);
    if !exhaustive || verified_hash != real_hash {
        return Err(AcapError::Pdf(
            "Internal self-check failed: embedded PDF did not pass exhaustive coverage".into(),
        ));
    }

    Ok((signed_pdf, final_jumbf))
}

/// Locates the authoritative `/ACAPEnvelope` stream object inside a signed PDF and extracts
/// the exact raw JUMBF payload along with its raw byte offset and length in `pdf_bytes`.
pub fn extract_jumbf(pdf_bytes: &[u8]) -> Result<ExtractedPdfEnvelope> {
    if pdf_bytes.is_empty() {
        return Err(AcapError::Pdf("Cannot extract JUMBF from empty PDF".into()));
    }

    let doc = Document::load_mem(pdf_bytes)
        .map_err(|e| AcapError::Pdf(format!("Failed to parse PDF document: {e}")))?;

    let env_obj_id = find_acap_envelope_object_id(&doc)?;

    let env_obj = doc.get_object(env_obj_id).map_err(|e| {
        AcapError::Pdf(format!(
            "Referenced /ACAPEnvelope object {:?} not found: {e}",
            env_obj_id
        ))
    })?;

    let stream = env_obj.as_stream().map_err(|e| {
        AcapError::Pdf(format!(
            "/ACAPEnvelope object {:?} is not a PDF stream: {e}",
            env_obj_id
        ))
    })?;

    let declared_len_i64 = resolve_stream_length(&doc, &stream.dict)?;
    if declared_len_i64 <= 0 {
        return Err(AcapError::Pdf(format!(
            "/ACAPEnvelope stream has non-positive /Length ({declared_len_i64})"
        )));
    }
    let jumbf_len = declared_len_i64 as usize;

    let obj_offset = match doc.reference_table.get(env_obj_id.0) {
        Some(lopdf::xref::XrefEntry::Normal { offset, generation })
            if *generation == env_obj_id.1 =>
        {
            *offset as usize
        }
        other => {
            return Err(AcapError::Pdf(format!(
                "/ACAPEnvelope object {:?} does not have a direct uncompressed xref entry ({other:?})",
                env_obj_id
            )));
        }
    };

    let jumbf_offset = locate_raw_stream_payload_offset(pdf_bytes, obj_offset, env_obj_id, jumbf_len)?;
    let jumbf_end = jumbf_offset
        .checked_add(jumbf_len)
        .ok_or_else(|| AcapError::Pdf("JUMBF offset + length overflow".into()))?;
    if jumbf_end > pdf_bytes.len() {
        return Err(AcapError::Pdf(
            "/ACAPEnvelope stream extends past end of PDF file".into(),
        ));
    }

    Ok(ExtractedPdfEnvelope {
        jumbf_bytes: pdf_bytes[jumbf_offset..jumbf_end].to_vec(),
        jumbf_offset: jumbf_offset as u64,
        jumbf_length: jumbf_len as u64,
        total_file_length: pdf_bytes.len() as u64,
    })
}

/// Verifies exhaustive byte-range coverage of `pdf_bytes` against `coverage_index`.
///
/// Returns `(true, sha256)` **if and only if**:
/// - `jumbf_length > 0` and `[jumbf_offset, jumbf_offset + jumbf_length)` lies within `pdf_bytes`;
/// - `coverage_index` consists of non-empty, sorted, non-overlapping, in-bounds regions;
/// - the union of `coverage_index` and `[jumbf_offset, jumbf_offset + jumbf_length)` covers
///   every single byte of `[0, pdf_bytes.len())` with zero unaccounted bytes at the start,
///   middle, or after `%%EOF` (Shadow Attack protection).
///
/// When all declared regions are in-bounds of `pdf_bytes`, the returned SHA-256 is computed
/// over the concatenation of those regions even if exhaustiveness fails.
pub fn verify_exhaustive_coverage(
    pdf_bytes: &[u8],
    coverage_index: &[ByteRegion],
    jumbf_offset: u64,
    jumbf_length: u64,
) -> (bool, [u8; 32]) {
    let total_len = pdf_bytes.len() as u64;

    // First verify every declared region is within file bounds so we can hash safely.
    let mut hasher = Sha256::new();
    for region in coverage_index {
        let Some(end) = region.offset.checked_add(region.length) else {
            return (false, [0u8; 32]);
        };
        if end > total_len {
            return (false, [0u8; 32]);
        }
        hasher.update(&pdf_bytes[region.offset as usize..end as usize]);
    }
    let digest: [u8; 32] = hasher.finalize().into();

    if jumbf_length == 0 || coverage_index.is_empty() {
        return (false, digest);
    }

    let Some(jumbf_end) = jumbf_offset.checked_add(jumbf_length) else {
        return (false, digest);
    };
    if jumbf_end > total_len {
        return (false, digest);
    }

    let mut cursor: u64 = 0;
    let mut seen_hole = false;

    for region in coverage_index {
        if region.length == 0 {
            return (false, digest);
        }

        if !seen_hole && cursor == jumbf_offset && region.offset == jumbf_end {
            seen_hole = true;
            cursor = jumbf_end;
        }

        if region.offset != cursor {
            return (false, digest);
        }

        let region_end = region.offset + region.length;
        if !seen_hole && region_end > jumbf_offset {
            return (false, digest);
        }

        cursor = region_end;
    }

    if !seen_hole && cursor == jumbf_offset {
        seen_hole = true;
        cursor = jumbf_end;
    }

    let exhaustive = seen_hole && cursor == total_len;
    (exhaustive, digest)
}

/// Renders a crisp, high-contrast bottom-right verification banner onto Page 1 of a PDF
/// copy for physical printing (white framed card, unblurred QR raster Image XObject, and
/// readable Helvetica metadata lines).
///
/// Produces a derivative print-ready PDF without requiring any private keys.
pub fn stamp_pdf_for_print(
    signed_pdf: &[u8],
    qr_png_bytes: &[u8],
    caption: &PrintStampCaption,
) -> Result<Vec<u8>> {
    if !is_valid_pdf_format(signed_pdf) {
        return Err(AcapError::InvalidFormat(
            "Input to stamp_pdf_for_print is not a valid PDF".into(),
        ));
    }

    let mut doc = Document::load_mem(signed_pdf)
        .map_err(|e| AcapError::Pdf(format!("Failed to load PDF for print stamping: {e}")))?;

    // Derivative print copy is serialized as a clean single-revision PDF; drop any
    // incremental update xref pointers so the saved trailer never references stale offsets.
    doc.trailer.remove(b"Prev");
    doc.trailer.remove(b"XRefStm");

    let qr_img = image::load_from_memory(qr_png_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to decode QR PNG image for stamping: {e}")))?
        .to_luma8();
    let (qr_px_w, qr_px_h) = qr_img.dimensions();
    if qr_px_w == 0 || qr_px_h == 0 {
        return Err(AcapError::Qr(
            "QR PNG image has zero width or height".into(),
        ));
    }

    let mut compressed_qr = ZlibEncoder::new(Vec::new(), Compression::best());
    compressed_qr
        .write_all(qr_img.as_raw())
        .map_err(|e| AcapError::Pdf(format!("Failed to compress QR image stream: {e}")))?;
    let qr_flate_bytes = compressed_qr
        .finish()
        .map_err(|e| AcapError::Pdf(format!("Failed to finalize QR image Flate stream: {e}")))?;

    let qr_xobj_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => qr_px_w as i64,
            "Height" => qr_px_h as i64,
            "ColorSpace" => "DeviceGray",
            "BitsPerComponent" => 8,
            "Filter" => "FlateDecode",
            "Interpolate" => false,
        },
        qr_flate_bytes,
    ));

    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    let pages = doc.get_pages();
    let page1_id = pages
        .values()
        .next()
        .copied()
        .ok_or_else(|| AcapError::Pdf("PDF contains no pages to stamp".into()))?;

    let (llx, lly, urx, ury) = resolve_page_box(&doc, page1_id);
    let page_w = (urx - llx).max(100.0);
    let page_h = (ury - lly).max(100.0);

    // Bottom-right verification card layout in PDF points (1 pt = 1/72 in).
    let margin = 18.0_f32;
    let qr_pt = 82.0_f32.min((page_h - 2.0 * margin - 12.0).max(48.0));
    let pad = 6.0_f32;
    let box_h = qr_pt + 2.0 * pad;
    let desired_box_w = qr_pt + 2.0 * pad + 168.0;
    let box_w = desired_box_w.min((page_w - 2.0 * margin).max(qr_pt + 2.0 * pad));
    let box_x = urx - margin - box_w;
    let box_y = lly + margin;

    let qr_x = box_x + pad;
    let qr_y = box_y + pad;
    let text_x = qr_x + qr_pt + 8.0;
    let text_top_y = box_y + box_h - 14.0;

    let short_code_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.short_code, 28));
    let org_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.org_name, 30));
    let role_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.author_role, 30));
    let issued_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.issued_at_iso, 30));

    // Attach XObject and Fonts to Page 1's /Resources (handling inline, indirect, or inherited dicts).
    attach_stamp_resources(&mut doc, page1_id, qr_xobj_id, font_regular_id, font_bold_id)?;

    // Determine whether Page 1 already has content streams so we safely isolate graphics state.
    let existing_contents = doc
        .get_dictionary(page1_id)
        .ok()
        .and_then(|d| d.get(b"Contents").ok())
        .cloned();

    let mut ops = Vec::with_capacity(512);
    if existing_contents.is_some() {
        ops.extend_from_slice(b"Q\n");
    }
    let _ = writeln!(ops, "q");
    // White card background + dark charcoal border
    let _ = writeln!(ops, "1 1 1 rg");
    let _ = writeln!(ops, "0.15 0.15 0.15 RG");
    let _ = writeln!(ops, "0.75 w");
    let _ = writeln!(ops, "{box_x:.2} {box_y:.2} {box_w:.2} {box_h:.2} re B");
    // Crisp QR Image XObject
    let _ = writeln!(ops, "q");
    let _ = writeln!(ops, "{qr_pt:.2} 0 0 {qr_pt:.2} {qr_x:.2} {qr_y:.2} cm");
    let _ = writeln!(ops, "/ACAPQr Do");
    let _ = writeln!(ops, "Q");
    // Readable metadata lines
    let _ = writeln!(ops, "0 0 0 rg");
    let _ = writeln!(ops, "BT");
    let _ = writeln!(ops, "/ACAPFontBold 7.5 Tf");
    let _ = writeln!(ops, "{text_x:.2} {text_top_y:.2} Td");
    ops.extend_from_slice(b"(ACAP VERIFICACAO IMPRESSA) Tj\n");
    let _ = writeln!(ops, "/ACAPFontBold 8.5 Tf");
    let _ = writeln!(ops, "0 -12 Td");
    ops.extend_from_slice(&short_code_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "/ACAPFont 7 Tf");
    let _ = writeln!(ops, "0 -13 Td");
    ops.extend_from_slice(&org_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0 -10.5 Td");
    ops.extend_from_slice(&role_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0 -10.5 Td");
    ops.extend_from_slice(&issued_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0.35 0.35 0.35 rg");
    let _ = writeln!(ops, "/ACAPFont 6 Tf");
    let _ = writeln!(ops, "0 -13 Td");
    ops.extend_from_slice(b"(Verificar offline via ACAP) Tj\n");
    let _ = writeln!(ops, "ET");
    let _ = writeln!(ops, "Q");

    let stamp_stream_id = doc.add_object(Stream::new(dictionary! {}, ops));

    let new_contents = match existing_contents {
        Some(Object::Reference(orig_id)) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            // Per ISO 32000-1 §7.7.3.3, /Contents may be an indirect reference to an Array
            // of stream references; splice its elements rather than nesting a reference-to-array.
            let indirect_array = doc
                .get_object(orig_id)
                .ok()
                .and_then(|obj| obj.as_array().ok())
                .cloned();
            if let Some(mut arr) = indirect_array {
                let mut wrapped = Vec::with_capacity(arr.len() + 2);
                wrapped.push(Object::Reference(open_id));
                wrapped.append(&mut arr);
                wrapped.push(Object::Reference(stamp_stream_id));
                Object::Array(wrapped)
            } else {
                Object::Array(vec![
                    Object::Reference(open_id),
                    Object::Reference(orig_id),
                    Object::Reference(stamp_stream_id),
                ])
            }
        }
        Some(Object::Array(mut arr)) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            let mut wrapped = Vec::with_capacity(arr.len() + 2);
            wrapped.push(Object::Reference(open_id));
            wrapped.append(&mut arr);
            wrapped.push(Object::Reference(stamp_stream_id));
            Object::Array(wrapped)
        }
        Some(other) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            let orig_id = doc.add_object(other);
            Object::Array(vec![
                Object::Reference(open_id),
                Object::Reference(orig_id),
                Object::Reference(stamp_stream_id),
            ])
        }
        None => Object::Reference(stamp_stream_id),
    };

    let page_dict = doc
        .get_dictionary_mut(page1_id)
        .map_err(|e| AcapError::Pdf(format!("Failed to access Page 1 dictionary: {e}")))?;
    page_dict.set("Contents", new_contents);

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to serialize stamped PDF: {e}")))?;

    Ok(out)
}

/// Generates a minimal, clean, standards-compliant 1-page A4 PDF for tests and CLI demos.
pub fn create_sample_pdf(title: &str, body_lines: &[&str]) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.7");

    let pages_id = doc.new_object_id();

    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_regular_id,
            "F2" => font_bold_id,
        },
    });

    let mut content = Vec::with_capacity(512);
    content.extend_from_slice(b"BT\n/F2 18 Tf\n56 770 Td\n");
    content.extend_from_slice(&encode_pdf_winansi_literal(title));
    content.extend_from_slice(b" Tj\n/F1 11 Tf\n0 -28 Td\n");

    for (idx, line) in body_lines.iter().enumerate() {
        if idx > 0 {
            content.extend_from_slice(b"0 -16 Td\n");
        }
        content.extend_from_slice(&encode_pdf_winansi_literal(line));
        content.extend_from_slice(b" Tj\n");
    }
    content.extend_from_slice(b"ET\n");

    let content_id = doc.add_object(Stream::new(dictionary! {}, content));

    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => resources_id,
        "Contents" => content_id,
    });

    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    let info_id = doc.add_object(dictionary! {
        "Title" => Object::String(title.as_bytes().to_vec(), StringFormat::Literal),
        "Producer" => Object::String(b"ACAP Core SDK".to_vec(), StringFormat::Literal),
    });

    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    doc.compress();

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to save sample PDF: {e}")))?;

    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn find_acap_envelope_object_id(doc: &Document) -> Result<ObjectId> {
    if let Ok(obj) = doc.trailer.get(b"ACAPEnvelope") {
        if let Ok(id) = obj.as_reference() {
            return Ok(id);
        }
    }

    if let Ok(root_id) = doc.trailer.get(b"Root").and_then(Object::as_reference) {
        if let Ok(catalog) = doc.get_dictionary(root_id) {
            if let Ok(env_id) = catalog.get(b"ACAPEnvelope").and_then(Object::as_reference) {
                return Ok(env_id);
            }
        }
    }

    // Fallback: only accept a unique indirect stream tagged with /ACAPEnvelope true when no
    // authoritative trailer or Catalog reference exists; reject ambiguous multiple streams.
    let mut matches: Vec<ObjectId> = Vec::new();
    for (&obj_id, obj) in &doc.objects {
        if let Ok(stream) = obj.as_stream() {
            let is_tagged = stream
                .dict
                .get(b"ACAPEnvelope")
                .and_then(Object::as_bool)
                .unwrap_or(false);
            if is_tagged {
                matches.push(obj_id);
            }
        }
    }

    match matches.len() {
        0 => Err(AcapError::Pdf(
            "No /ACAPEnvelope stream object found in PDF".into(),
        )),
        1 => Ok(matches[0]),
        n => Err(AcapError::Pdf(format!(
            "Ambiguous PDF: found {n} /ACAPEnvelope streams without an authoritative trailer or Catalog reference"
        ))),
    }
}

fn resolve_stream_length(doc: &Document, dict: &Dictionary) -> Result<i64> {
    let val = dict
        .get(b"Length")
        .map_err(|e| AcapError::Pdf(format!("/ACAPEnvelope stream missing /Length entry: {e}")))?;

    if let Ok(ref_id) = val.as_reference() {
        doc.get_object(ref_id)
            .and_then(Object::as_i64)
            .map_err(|e| AcapError::Pdf(format!("Failed to resolve indirect /Length: {e}")))
    } else {
        val.as_i64()
            .map_err(|e| AcapError::Pdf(format!("Invalid /Length integer in stream dict: {e}")))
    }
}

/// Scans raw PDF bytes starting at the xref byte offset of an indirect stream object to find
/// the exact byte offset immediately after `stream\r\n` or `stream\n`, and validates that
/// `endstream` immediately follows `expected_len` bytes of raw payload.
fn locate_raw_stream_payload_offset(
    pdf_bytes: &[u8],
    obj_offset: usize,
    expected_id: ObjectId,
    expected_len: usize,
) -> Result<usize> {
    if obj_offset >= pdf_bytes.len() {
        return Err(AcapError::Pdf(format!(
            "Object {:?} xref offset ({obj_offset}) is out of bounds",
            expected_id
        )));
    }

    let mut i = skip_pdf_ws(pdf_bytes, obj_offset);

    // Parse "<id> <gen> obj"
    let (parsed_id, next_i) = parse_ascii_u32(pdf_bytes, i).ok_or_else(|| {
        AcapError::Pdf(format!(
            "Expected object number at offset {obj_offset} for {:?}",
            expected_id
        ))
    })?;
    i = skip_pdf_ws(pdf_bytes, next_i);
    let (parsed_gen, next_i) = parse_ascii_u32(pdf_bytes, i).ok_or_else(|| {
        AcapError::Pdf(format!(
            "Expected generation number at offset {obj_offset} for {:?}",
            expected_id
        ))
    })?;
    i = skip_pdf_ws(pdf_bytes, next_i);

    if parsed_id != expected_id.0 || parsed_gen != u32::from(expected_id.1) {
        return Err(AcapError::Pdf(format!(
            "Xref offset {obj_offset} points to object ({parsed_id}, {parsed_gen}), expected {:?}",
            expected_id
        )));
    }

    if !pdf_bytes[i..].starts_with(b"obj") {
        return Err(AcapError::Pdf(format!(
            "Missing 'obj' keyword for {:?}",
            expected_id
        )));
    }
    i = skip_pdf_ws(pdf_bytes, i + 3);

    // Scan matching << ... >> dictionary, properly skipping nested dicts and literal strings.
    if !pdf_bytes[i..].starts_with(b"<<") {
        return Err(AcapError::Pdf(format!(
            "Expected stream dictionary '<<' for {:?}",
            expected_id
        )));
    }
    let mut depth: usize = 1;
    i += 2;
    while i < pdf_bytes.len() && depth > 0 {
        match pdf_bytes[i] {
            b'(' => {
                // Skip PDF literal string including balanced parens and escapes.
                let mut paren_depth: usize = 1;
                i += 1;
                while i < pdf_bytes.len() && paren_depth > 0 {
                    match pdf_bytes[i] {
                        b'\\' => i += 2,
                        b'(' => {
                            paren_depth += 1;
                            i += 1;
                        }
                        b')' => {
                            paren_depth -= 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'<' if i + 1 < pdf_bytes.len() && pdf_bytes[i + 1] == b'<' => {
                depth += 1;
                i += 2;
            }
            b'>' if i + 1 < pdf_bytes.len() && pdf_bytes[i + 1] == b'>' => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Err(AcapError::Pdf(format!(
            "Unterminated stream dictionary for {:?}",
            expected_id
        )));
    }

    i = skip_pdf_ws(pdf_bytes, i);
    if !pdf_bytes[i..].starts_with(b"stream") {
        return Err(AcapError::Pdf(format!(
            "Expected 'stream' keyword after dictionary for {:?}",
            expected_id
        )));
    }
    i += b"stream".len();

    // ISO 32000-1 §7.3.8.1: 'stream' shall be followed by CRLF or LF (never CR alone).
    let payload_offset = if pdf_bytes[i..].starts_with(b"\r\n") {
        i + 2
    } else if pdf_bytes[i..].starts_with(b"\n") {
        i + 1
    } else {
        return Err(AcapError::Pdf(format!(
            "Invalid EOL after 'stream' keyword in {:?}",
            expected_id
        )));
    };

    let payload_end = payload_offset
        .checked_add(expected_len)
        .ok_or_else(|| AcapError::Pdf("Stream payload length overflow".into()))?;
    if payload_end > pdf_bytes.len() {
        return Err(AcapError::Pdf(format!(
            "Stream payload for {:?} extends beyond EOF",
            expected_id
        )));
    }

    // Confirm `endstream` immediately follows the raw stream bytes (after optional EOL).
    let mut after_payload = payload_end;
    if pdf_bytes[after_payload..].starts_with(b"\r\n") {
        after_payload += 2;
    } else if pdf_bytes[after_payload..].starts_with(b"\n")
        || pdf_bytes[after_payload..].starts_with(b"\r")
    {
        after_payload += 1;
    }
    if !pdf_bytes[after_payload..].starts_with(b"endstream") {
        return Err(AcapError::Pdf(format!(
            "Missing 'endstream' delimiter at declared /Length for {:?}",
            expected_id
        )));
    }

    Ok(payload_offset)
}

fn skip_pdf_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C) {
        i += 1;
    }
    i
}

fn parse_ascii_u32(bytes: &[u8], i: usize) -> Option<(u32, usize)> {
    let mut end = i;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == i {
        return None;
    }
    let val = std::str::from_utf8(&bytes[i..end]).ok()?.parse::<u32>().ok()?;
    Some((val, end))
}

fn resolve_page_box(doc: &Document, page_id: ObjectId) -> (f32, f32, f32, f32) {
    let mut current = Some(page_id);
    let mut hops = 0;

    while let Some(id) = current {
        if hops > 32 {
            break;
        }
        hops += 1;

        if let Ok(dict) = doc.get_dictionary(id) {
            for key in [b"CropBox".as_slice(), b"MediaBox".as_slice()] {
                if let Ok(obj) = dict.get(key) {
                    if let Some(rect) = extract_rect(doc, obj) {
                        return rect;
                    }
                }
            }
            current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
        } else {
            break;
        }
    }

    // Default A4 page box in points.
    (0.0, 0.0, 595.28, 841.89)
}

fn extract_rect(doc: &Document, obj: &Object) -> Option<(f32, f32, f32, f32)> {
    let resolved = match obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let arr = resolved.as_array().ok()?;
    if arr.len() != 4 {
        return None;
    }
    let nums: Option<Vec<f32>> = arr.iter().map(obj_as_f32).collect();
    let n = nums?;
    Some((n[0], n[1], n[2], n[3]))
}

fn obj_as_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(v) => Some(*v),
        Object::Integer(v) => Some(*v as f32),
        _ => None,
    }
}

fn attach_stamp_resources(
    doc: &mut Document,
    page_id: ObjectId,
    qr_xobj_id: ObjectId,
    font_regular_id: ObjectId,
    font_bold_id: ObjectId,
) -> Result<()> {
    // Resolve existing /Resources dictionary (inline, indirect, or inherited from parent).
    let page_res_entry = doc
        .get_dictionary(page_id)
        .map_err(|e| AcapError::Pdf(format!("Failed to read Page 1 dictionary: {e}")))?
        .get(b"Resources")
        .ok()
        .cloned();

    let res_obj_id = match page_res_entry {
        Some(Object::Reference(id)) => id,
        Some(Object::Dictionary(dict)) => {
            let new_res_id = doc.add_object(Object::Dictionary(dict));
            doc.get_dictionary_mut(page_id)
                .map_err(|e| AcapError::Pdf(format!("Failed to update Page 1 resources: {e}")))?
                .set("Resources", Object::Reference(new_res_id));
            new_res_id
        }
        _ => {
            // Clone inherited /Resources if present on parent /Pages, else create a fresh dict.
            let inherited = find_inherited_resources(doc, page_id).unwrap_or_default();
            let new_res_id = doc.add_object(Object::Dictionary(inherited));
            doc.get_dictionary_mut(page_id)
                .map_err(|e| AcapError::Pdf(format!("Failed to attach Page 1 resources: {e}")))?
                .set("Resources", Object::Reference(new_res_id));
            new_res_id
        }
    };

    // Update /XObject sub-dictionary (handling inline or indirect dictionary).
    upsert_subdict_entries(doc, res_obj_id, b"XObject", &[("ACAPQr", qr_xobj_id)])?;

    // Update /Font sub-dictionary (handling inline or indirect dictionary).
    upsert_subdict_entries(
        doc,
        res_obj_id,
        b"Font",
        &[("ACAPFont", font_regular_id), ("ACAPFontBold", font_bold_id)],
    )?;

    Ok(())
}

fn find_inherited_resources(doc: &Document, page_id: ObjectId) -> Option<Dictionary> {
    let mut current = doc
        .get_dictionary(page_id)
        .ok()?
        .get(b"Parent")
        .ok()
        .and_then(|o| o.as_reference().ok());
    let mut hops = 0;

    while let Some(id) = current {
        if hops > 32 {
            break;
        }
        hops += 1;
        let dict = doc.get_dictionary(id).ok()?;
        if let Ok(res_obj) = dict.get(b"Resources") {
            match res_obj {
                Object::Dictionary(d) => return Some(d.clone()),
                Object::Reference(ref_id) => {
                    if let Ok(d) = doc.get_dictionary(*ref_id) {
                        return Some(d.clone());
                    }
                }
                _ => {}
            }
        }
        current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
    }
    None
}

fn upsert_subdict_entries(
    doc: &mut Document,
    res_obj_id: ObjectId,
    subdict_key: &[u8],
    entries: &[(&str, ObjectId)],
) -> Result<()> {
    let existing = doc
        .get_dictionary(res_obj_id)
        .map_err(|e| AcapError::Pdf(format!("Invalid /Resources dictionary: {e}")))?
        .get(subdict_key)
        .ok()
        .cloned();

    match existing {
        Some(Object::Reference(sub_id)) => {
            let sub_dict = doc.get_dictionary_mut(sub_id).map_err(|e| {
                AcapError::Pdf(format!("Invalid indirect resource sub-dictionary: {e}"))
            })?;
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
        }
        Some(Object::Dictionary(mut sub_dict)) => {
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
            doc.get_dictionary_mut(res_obj_id)
                .map_err(|e| AcapError::Pdf(format!("Failed updating /Resources: {e}")))?
                .set(subdict_key, Object::Dictionary(sub_dict));
        }
        _ => {
            let mut sub_dict = Dictionary::new();
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
            doc.get_dictionary_mut(res_obj_id)
                .map_err(|e| AcapError::Pdf(format!("Failed updating /Resources: {e}")))?
                .set(subdict_key, Object::Dictionary(sub_dict));
        }
    }

    Ok(())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Encodes a Rust UTF-8 string into a PDF literal string `(...)` using WinAnsiEncoding,
/// escaping PDF metacharacters so Portuguese diacritics and punctuation render cleanly.
fn encode_pdf_winansi_literal(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 8);
    out.push(b'(');
    for ch in text.chars() {
        let byte = match ch {
            '\u{0020}'..='\u{007E}' => ch as u8,
            '\u{00A0}'..='\u{00FF}' => ch as u8,
            '€' => 0x80,
            '–' => 0x96,
            '—' => 0x97,
            '‘' => 0x91,
            '’' => 0x92,
            '“' => 0x93,
            '”' => 0x94,
            '•' => 0x95,
            _ => b'?',
        };
        match byte {
            b'\\' | b'(' | b')' => {
                out.push(b'\\');
                out.push(byte);
            }
            0x20..=0x7E => out.push(byte),
            _ => {
                // Emit standard PDF octal escape for non-ASCII WinAnsi bytes.
                let _ = write!(out, "\\{:03o}", byte);
            }
        }
    }
    out.push(b')');
    out
}
