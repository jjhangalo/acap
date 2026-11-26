//! EU-DCC-inspired offline optical QR pipeline (`AC1:` + Base45 + zlib + QR Level H)
//! and Crockford Base32 manual short-code formatting for ACAP printed documents.

use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::codecs::png::PngEncoder;
use image::imageops::{crop_imm, resize, FilterType};
use image::{ExtendedColorType, GrayImage, ImageEncoder, Luma};
use qrcode::{Color, EcLevel, QrCode, Version};
use rqrr::PreparedImage;

use crate::error::{AcapError, Result};

/// Protocol prefix prepended to Base45-encoded zlib-compressed `PrintProjection` COSE payloads.
/// Uses strictly QR Alphanumeric mode characters for maximum symbol density.
pub const QR_PREFIX: &str = "AC1:";

/// Strict upper bound on decompressed QR payload size (8 KiB) to neutralize decompression bombs.
pub const MAX_DECOMPRESSED_QR_BYTES: usize = 8192;

/// Crockford Base32 alphabet (omits visually ambiguous `I`, `L`, `O`, `U`).
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Pixels per QR module when rendering standalone PNG artifacts (>= 6 px/module).
const QR_MODULE_SCALE_PX: u32 = 6;

/// Quiet zone border width in QR modules (>= 4 modules per ISO/IEC 18004).
const QR_QUIET_ZONE_MODULES: u32 = 4;

/// Generated physical-print QR code artifact ready for standalone export or PDF stamping.
#[derive(Debug, Clone)]
pub struct QrPrintArtifact {
    pub payload_string: String,
    pub short_code: String,
    pub qr_version: i16,
    pub png_bytes: Vec<u8>,
}

/// Encodes the first 5 bytes (40 bits) of `envelope_sha256` into an 8-character
/// Crockford Base32 manual lookup code formatted as `ACAP-XXXX-XXXX`.
pub fn format_short_code(envelope_sha256: &[u8; 32]) -> String {
    let mut acc: u64 = 0;
    for &byte in &envelope_sha256[..5] {
        acc = (acc << 8) | u64::from(byte);
    }

    let mut chars = [b'0'; 8];
    for (idx, slot) in chars.iter_mut().enumerate() {
        let shift = 35 - (idx * 5);
        let nibble = ((acc >> shift) & 0x1F) as usize;
        *slot = CROCKFORD_ALPHABET[nibble];
    }

    let first = std::str::from_utf8(&chars[..4]).expect("ASCII Crockford characters");
    let second = std::str::from_utf8(&chars[4..8]).expect("ASCII Crockford characters");
    format!("ACAP-{first}-{second}")
}

/// Encodes a signed `print_cose` blob into a high-redundancy (EC Level H) QR PNG image
/// along with its `AC1:` Base45 payload string and Crockford Base32 short manual code.
pub fn encode_print_qr(
    print_cose_bytes: &[u8],
    envelope_sha256: &[u8; 32],
) -> Result<QrPrintArtifact> {
    if print_cose_bytes.is_empty() {
        return Err(AcapError::Qr(
            "Cannot encode empty print COSE payload into QR".into(),
        ));
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(print_cose_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to zlib-compress print COSE payload: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| AcapError::Qr(format!("Failed to finalize zlib stream: {e}")))?;

    let b45 = base45::encode(&compressed);
    let payload_string = format!("{QR_PREFIX}{b45}");

    let code = QrCode::with_error_correction_level(payload_string.as_bytes(), EcLevel::H)
        .map_err(|e| {
            AcapError::Qr(format!(
                "Failed to construct Level-H QR code ({} chars): {e}",
                payload_string.len()
            ))
        })?;

    let qr_version = match code.version() {
        Version::Normal(v) | Version::Micro(v) => v,
    };

    let png_bytes = render_qr_png(&code)?;
    let short_code = format_short_code(envelope_sha256);

    Ok(QrPrintArtifact {
        payload_string,
        short_code,
        qr_version,
        png_bytes,
    })
}

/// Decodes an `AC1:`-prefixed Base45+zlib QR payload string back into raw `print_cose` bytes,
/// enforcing a strict `MAX_DECOMPRESSED_QR_BYTES` (8192 B) decompression-bomb guard.
pub fn decode_qr_string(qr_text: &str) -> Result<Vec<u8>> {
    let trimmed = qr_text.trim();
    let Some(b45_body) = trimmed.strip_prefix(QR_PREFIX) else {
        return Err(AcapError::Qr(format!(
            "QR payload does not start with expected '{QR_PREFIX}' prefix"
        )));
    };

    if b45_body.is_empty() {
        return Err(AcapError::Qr("QR payload after prefix is empty".into()));
    }

    let compressed = base45::decode(b45_body)
        .map_err(|e| AcapError::Qr(format!("Invalid Base45 encoding in QR payload: {e}")))?;

    let decoder = ZlibDecoder::new(compressed.as_slice());
    let mut bounded = decoder.take((MAX_DECOMPRESSED_QR_BYTES + 1) as u64);
    let mut decompressed = Vec::new();
    bounded.read_to_end(&mut decompressed).map_err(|e| {
        AcapError::Qr(format!(
            "Failed to zlib-decompress QR payload: {e}"
        ))
    })?;

    if decompressed.len() > MAX_DECOMPRESSED_QR_BYTES {
        return Err(AcapError::Qr(format!(
            "Decompressed QR payload exceeds safety limit of {MAX_DECOMPRESSED_QR_BYTES} bytes (possible decompression bomb)"
        )));
    }

    if decompressed.is_empty() {
        return Err(AcapError::Qr(
            "Decompressed QR payload is empty".into(),
        ));
    }

    Ok(decompressed)
}

/// Decodes an ACAP QR code from raw PNG or JPEG image bytes (such as a phone photo or scan),
/// applying adaptive contrast-stretching, downscaling, and bottom-right quadrant fallbacks
/// for challenging real-world camera captures.
///
/// Returns `(print_cose_bytes, raw_qr_text)`.
pub fn decode_print_qr_image(image_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
    let dyn_img = image::load_from_memory(image_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to decode input image (PNG/JPEG): {e}")))?;
    let luma = dyn_img.to_luma8();
    let (w, h) = luma.dimensions();
    if w == 0 || h == 0 {
        return Err(AcapError::Qr("Input image has zero dimensions".into()));
    }

    let mut saw_non_acap_qr = false;

    // Pass 1: Direct full-resolution grayscale scan (adaptive + Otsu binarization).
    if let Some(res) = try_scan_all_modes(&luma, &mut saw_non_acap_qr) {
        return res;
    }

    // Pass 2: Contrast-stretched full-resolution scan (handles dim/washed-out paper photos).
    let stretched = contrast_stretch(&luma);
    if let Some(res) = try_scan_all_modes(&stretched, &mut saw_non_acap_qr) {
        return res;
    }

    // Pass 3: Downscaled scans for high-resolution camera photos where sensor noise or
    // JPEG macroblocks disturb finder pattern ratios.
    let max_dim = w.max(h);
    for target_max in [1400u32, 960u32] {
        if max_dim > target_max {
            let scaled = resize_max_dim(&luma, target_max);
            if let Some(res) = try_scan_all_modes(&scaled, &mut saw_non_acap_qr) {
                return res;
            }
            let scaled_stretched = contrast_stretch(&scaled);
            if let Some(res) = try_scan_all_modes(&scaled_stretched, &mut saw_non_acap_qr) {
                return res;
            }
        }
    }

    // Pass 4: Bottom-right region crop (matches ACAP stamped-page layout when scanning full pages;
    // uses 65% x 65% so wide Version 14-20 QR codes near the bottom-right are never clipped).
    if w >= 400 && h >= 400 {
        let crop_x = (w * 35) / 100;
        let crop_y = (h * 35) / 100;
        let crop_w = w - crop_x;
        let crop_h = h - crop_y;
        let quad = crop_imm(&luma, crop_x, crop_y, crop_w, crop_h).to_image();
        if let Some(res) = try_scan_all_modes(&quad, &mut saw_non_acap_qr) {
            return res;
        }
        let quad_stretched = contrast_stretch(&quad);
        if let Some(res) = try_scan_all_modes(&quad_stretched, &mut saw_non_acap_qr) {
            return res;
        }
        if crop_w.max(crop_h) < 700 {
            let upscaled = resize(
                &quad_stretched,
                crop_w * 2,
                crop_h * 2,
                FilterType::Triangle,
            );
            if let Some(res) = try_scan_all_modes(&upscaled, &mut saw_non_acap_qr) {
                return res;
            }
        }
    }

    if saw_non_acap_qr {
        Err(AcapError::Qr(format!(
            "Detected QR code(s) in image, but none carried the ACAP '{QR_PREFIX}' prefix"
        )))
    } else {
        Err(AcapError::Qr(
            "No readable ACAP QR code detected in image".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn render_qr_png(code: &QrCode) -> Result<Vec<u8>> {
    let modules = code.width() as u32;
    let total_modules = modules + 2 * QR_QUIET_ZONE_MODULES;
    let img_size = total_modules * QR_MODULE_SCALE_PX;

    let mut img = GrayImage::from_pixel(img_size, img_size, Luma([255u8]));

    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == Color::Dark {
                let px_x = (mx + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                let px_y = (my + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                for dy in 0..QR_MODULE_SCALE_PX {
                    for dx in 0..QR_MODULE_SCALE_PX {
                        img.put_pixel(px_x + dx, px_y + dy, Luma([0u8]));
                    }
                }
            }
        }
    }

    let mut png_bytes = Vec::new();
    let encoder = PngEncoder::new(&mut png_bytes);
    encoder
        .write_image(img.as_raw(), img_size, img_size, ExtendedColorType::L8)
        .map_err(|e| AcapError::Qr(format!("Failed to encode QR PNG image: {e}")))?;

    Ok(png_bytes)
}

/// Scans a grayscale image using both `rqrr`'s built-in adaptive luminance binarizer
/// (best for uneven lighting/shadows) and Otsu global threshold binarization with
/// slight threshold offsets (immune to JPEG ringing and bilinear edge bleed on paper).
fn try_scan_all_modes(
    img: &GrayImage,
    saw_non_acap_qr: &mut bool,
) -> Option<Result<(Vec<u8>, String)>> {
    if let Some(res) = try_scan_luma(img, saw_non_acap_qr) {
        return Some(res);
    }

    let base = otsu_threshold(img);
    let thresholds = [
        base,
        base.saturating_sub(28).max(16),
        base.saturating_add(28).min(240),
    ];

    let w = img.width() as usize;
    let h = img.height() as usize;
    for threshold in thresholds {
        let mut prepared = PreparedImage::prepare_from_bitmap(w, h, |x, y| {
            img.get_pixel(x as u32, y as u32)[0] < threshold
        });
        for grid in prepared.detect_grids() {
            if let Ok((_meta, content)) = grid.decode() {
                let trimmed = content.trim();
                if trimmed.starts_with(QR_PREFIX) {
                    return Some(decode_qr_string(trimmed).map(|cose| (cose, trimmed.to_string())));
                } else {
                    *saw_non_acap_qr = true;
                }
            }
        }
    }
    None
}

/// Scans a grayscale image with `rqrr`'s adaptive threshold, returning `Some(Ok(...))` on
/// the first valid `AC1:` QR, `Some(Err(...))` immediately if an `AC1:` QR is detected but
/// fails Base45/zlib/bomb checks, or `None` if no `AC1:` grid was found.
fn try_scan_luma(img: &GrayImage, saw_non_acap_qr: &mut bool) -> Option<Result<(Vec<u8>, String)>> {
    let w = img.width() as usize;
    let h = img.height() as usize;
    let mut prepared = PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        img.get_pixel(x as u32, y as u32)[0]
    });
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if trimmed.starts_with(QR_PREFIX) {
                return Some(decode_qr_string(trimmed).map(|cose| (cose, trimmed.to_string())));
            } else {
                *saw_non_acap_qr = true;
            }
        }
    }
    None
}

/// Computes Otsu's optimal global binarization threshold for a grayscale image.
fn otsu_threshold(img: &GrayImage) -> u8 {
    let raw = img.as_raw();
    if raw.is_empty() {
        return 128;
    }

    let mut hist = [0u64; 256];
    for &p in raw {
        hist[p as usize] += 1;
    }

    let total = raw.len() as f64;
    let mut sum_all = 0.0f64;
    for (i, &count) in hist.iter().enumerate() {
        sum_all += (i as f64) * (count as f64);
    }

    let mut sum_bg = 0.0f64;
    let mut weight_bg = 0.0f64;
    let mut max_var = -1.0f64;
    let mut best_thresh = 128u8;

    for (t, &count) in hist.iter().enumerate() {
        weight_bg += count as f64;
        if weight_bg == 0.0 {
            continue;
        }
        let weight_fg = total - weight_bg;
        if weight_fg == 0.0 {
            break;
        }
        sum_bg += (t as f64) * (count as f64);
        let mean_bg = sum_bg / weight_bg;
        let mean_fg = (sum_all - sum_bg) / weight_fg;
        let diff = mean_bg - mean_fg;
        let between_var = weight_bg * weight_fg * diff * diff;
        if between_var > max_var {
            max_var = between_var;
            best_thresh = t as u8;
        }
    }

    best_thresh.saturating_add(1)
}

/// Performs percentile-clamped linear contrast stretching to [0, 255] on a grayscale image
/// so washed-out or dimly lit photos separate dark QR modules cleanly from paper background.
fn contrast_stretch(img: &GrayImage) -> GrayImage {
    let raw = img.as_raw();
    if raw.is_empty() {
        return img.clone();
    }

    let mut hist = [0u64; 256];
    for &p in raw {
        hist[p as usize] += 1;
    }

    let total = raw.len() as u64;
    let low_thresh = total / 100; // 1st percentile
    let high_thresh = total.saturating_sub(total / 100); // 99th percentile

    let mut acc = 0u64;
    let mut min_v = 0u8;
    for (val, &count) in hist.iter().enumerate() {
        acc += count;
        if acc > low_thresh {
            min_v = val as u8;
            break;
        }
    }

    let mut acc_hi = 0u64;
    let mut max_v = 255u8;
    for (val, &count) in hist.iter().enumerate() {
        acc_hi += count;
        if acc_hi >= high_thresh {
            max_v = val as u8;
            break;
        }
    }

    if max_v <= min_v.saturating_add(8) {
        return img.clone();
    }

    let span = f32::from(max_v - min_v);
    let mut out = GrayImage::new(img.width(), img.height());
    for (dst, &src) in out.as_mut().iter_mut().zip(raw.iter()) {
        let clamped = src.clamp(min_v, max_v);
        let norm = ((f32::from(clamped - min_v) / span) * 255.0).round();
        *dst = norm.clamp(0.0, 255.0) as u8;
    }
    out
}

fn resize_max_dim(img: &GrayImage, target_max: u32) -> GrayImage {
    let (w, h) = img.dimensions();
    let max_dim = w.max(h);
    if max_dim <= target_max || max_dim == 0 {
        return img.clone();
    }
    let scale = f64::from(target_max) / f64::from(max_dim);
    let new_w = ((f64::from(w) * scale).round() as u32).max(1);
    let new_h = ((f64::from(h) * scale).round() as u32).max(1);
    resize(img, new_w, new_h, FilterType::Triangle)
}
