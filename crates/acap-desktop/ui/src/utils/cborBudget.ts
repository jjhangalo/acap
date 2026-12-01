/**
 * Exact RFC 8949 deterministic CBOR byte counter and ACAP v1.6 QR geometry / optical
 * readability helpers shared by the interactive canvas and browser fallback.
 */

import type {
  CborBudgetDto,
  DetectedPageQr,
  DocumentTemplate,
  QrCaptionMode,
  QrPlacement,
  TemplateFieldDef,
} from '../api/types';

export const MAX_CRITICAL_FIELDS_CBOR_BYTES = 256;
export const MIN_MODULE_SIZE_MM = 0.28;
export const RECOMMENDED_MODULE_SIZE_MM = 0.3;
export const MAX_LOGO_AREA_RATIO = 0.16;
export const RECOMMENDED_LOGO_AREA_RATIO = 0.14;
export const QR_COLLISION_MARGIN_MM = 4.0;
export const DEFAULT_ANCHOR_MARGIN_MM = 10.0;
export const COMPACT_CAPTION_HEIGHT_MM = 3.5;
export const EXPANDED_PAD_MM = 2.1;
export const EXPANDED_TEXT_COL_MM = 59.0;
export const MAX_COMPANY_LOGO_PNG_BYTES = 32_768;

const textEncoder = new TextEncoder();

function cborHeadLength(len: number): number {
  if (len < 24) return 1;
  if (len <= 0xff) return 2;
  if (len <= 0xffff) return 3;
  if (len <= 0xffffffff) return 5;
  return 9;
}

function cborTextByteLength(s: string): number {
  const utf8Len = textEncoder.encode(s).length;
  return cborHeadLength(utf8Len) + utf8Len;
}

/** Exact deterministic CBOR byte length of a `map<tstr, tstr>` per RFC 8949 §4.2. */
export function computeStringMapCborBytes(fields: Record<string, string>): number {
  const entries = Object.entries(fields);
  let total = cborHeadLength(entries.length);
  for (const [k, v] of entries) {
    total += cborTextByteLength(k) + cborTextByteLength(v);
  }
  return total;
}

export function canonicalizeTemplateField(
  field: TemplateFieldDef,
  raw: string,
): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  switch (field.field_type) {
    case 'text': {
      const charCount = [...trimmed].length;
      if (field.max_length && charCount > field.max_length) {
        return {
          ok: false,
          error: `Campo "${field.label}" excede o limite de ${field.max_length} caracteres (${charCount}).`,
        };
      }
      return { ok: true, value: trimmed };
    }
    case 'currency': {
      const code = (field.currency_code ?? 'AOA').trim().toUpperCase();
      if (!/^[A-Z]{3}$/.test(code)) {
        return {
          ok: false,
          error: `Campo "${field.label}" requer código ISO 4217 de 3 letras (ex.: AOA, USD, EUR).`,
        };
      }
      let numeric = trimmed;
      const upper = trimmed.toUpperCase();
      if (upper.endsWith(` ${code}`)) {
        numeric = trimmed.slice(0, trimmed.length - code.length - 1).trim();
      } else if (upper.endsWith(code) && trimmed.length > code.length) {
        numeric = trimmed.slice(0, trimmed.length - code.length).trim();
      }
      const normalized = numeric.replace(/\s+/g, '').replace(',', '.');
      if (!/^\d+(\.\d{1,2})?$/.test(normalized)) {
        return {
          ok: false,
          error: `Campo "${field.label}" requer montante não-negativo com até 2 casas decimais (ex.: 500000.00).`,
        };
      }
      const [intPart, decPart = ''] = normalized.split('.');
      const canonical = `${intPart.replace(/^0+(?=\d)/, '')}.${decPart.padEnd(2, '0')} ${code}`;
      if (field.max_length && [...canonical].length > field.max_length) {
        return {
          ok: false,
          error: `Valor "${canonical}" excede max_length (${field.max_length}) do campo "${field.label}".`,
        };
      }
      return { ok: true, value: canonical };
    }
    case 'date': {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
        return {
          ok: false,
          error: `Campo "${field.label}" requer data ISO 8601 YYYY-MM-DD.`,
        };
      }
      const [y, m, d] = trimmed.split('-').map(Number);
      const dt = new Date(Date.UTC(y, m - 1, d));
      if (
        dt.getUTCFullYear() !== y ||
        dt.getUTCMonth() !== m - 1 ||
        dt.getUTCDate() !== d
      ) {
        return {
          ok: false,
          error: `Campo "${field.label}" contém uma data de calendário inválida (${trimmed}).`,
        };
      }
      return { ok: true, value: trimmed };
    }
    case 'enum': {
      const opts = field.options ?? [];
      if (!opts.includes(trimmed)) {
        return {
          ok: false,
          error: `Campo "${field.label}" deve ser uma das opções: ${opts.join(', ')}.`,
        };
      }
      return { ok: true, value: trimmed };
    }
  }
}

export function estimateLiveCborBudgetLocal(
  template: DocumentTemplate | null,
  rawFields: Record<string, string>,
  includeDeviceUuid: boolean,
  deviceUuid = '00000000-0000-0000-0000-000000000000',
): CborBudgetDto {
  const canonical: Record<string, string> = {};
  const errors: string[] = [];

  if (template) {
    for (const field of template.critical_fields) {
      const raw = (rawFields[field.key] ?? '').trim() || (field.default_value ?? '').trim();
      if (!raw) {
        if (field.required) {
          errors.push(`Campo obrigatório "${field.label}" (${field.key}) por preencher.`);
        }
        continue;
      }
      const res = canonicalizeTemplateField(field, raw);
      if (res.ok) {
        canonical[field.key] = res.value;
      } else {
        errors.push(res.error);
        canonical[field.key] = raw;
      }
    }
  } else {
    for (const [k, v] of Object.entries(rawFields)) {
      const key = k.trim();
      const val = v.trim();
      if (!key) continue;
      if (key === 'capture_device_uuid') {
        errors.push('A chave "capture_device_uuid" é reservada pelo protocolo ACAP.');
        continue;
      }
      if (val) {
        canonical[key] = val;
      }
    }
  }

  const combined = { ...canonical };
  if (includeDeviceUuid && deviceUuid.trim()) {
    combined.capture_device_uuid = deviceUuid.trim();
  }

  const bytes = computeStringMapCborBytes(combined);
  const within_budget = bytes <= MAX_CRITICAL_FIELDS_CBOR_BYTES;
  if (!within_budget) {
    errors.push(
      `Orçamento CBOR excedido: ${bytes} B / ${MAX_CRITICAL_FIELDS_CBOR_BYTES} B máximos.`,
    );
  }

  return {
    bytes,
    max_bytes: MAX_CRITICAL_FIELDS_CBOR_BYTES,
    within_budget,
    validation_errors: errors,
    canonical_fields: canonical,
  };
}

export function estimateTemplateWorstCaseLocal(
  template: DocumentTemplate,
  reserveDeviceUuid = true,
): CborBudgetDto {
  const worst: Record<string, string> = {};
  const errors: string[] = [];
  const seen = new Set<string>();

  for (const field of template.critical_fields) {
    const key = field.key.trim();
    if (!key) {
      errors.push('Existe um campo com chave (key) vazia.');
      continue;
    }
    if (key === 'capture_device_uuid') {
      errors.push('A chave "capture_device_uuid" é reservada pelo protocolo ACAP.');
      continue;
    }
    if (seen.has(key)) {
      errors.push(`Chave duplicada em critical_fields: "${key}".`);
      continue;
    }
    seen.add(key);

    if (field.field_type === 'text') {
      const len = field.max_length ?? Math.max((field.default_value ?? '').length, 32);
      worst[key] = 'X'.repeat(Math.max(1, len));
    } else if (field.field_type === 'currency') {
      const code = (field.currency_code ?? 'AOA').trim().toUpperCase();
      if (!/^[A-Z]{3}$/.test(code)) {
        errors.push(`Campo monetário "${key}" requer código ISO 4217 válido (3 letras).`);
      }
      const suffix = `.99 ${code || 'AOA'}`;
      if (field.max_length && field.max_length > suffix.length) {
        worst[key] = '9'.repeat(field.max_length - suffix.length) + suffix;
      } else if (field.max_length) {
        worst[key] = '9'.repeat(field.max_length);
      } else {
        worst[key] = `999999999999${suffix}`;
      }
    } else if (field.field_type === 'date') {
      worst[key] = '2026-12-31';
    } else if (field.field_type === 'enum') {
      const opts = field.options ?? [];
      if (opts.length === 0) {
        errors.push(`Campo enum "${key}" precisa de pelo menos uma opção.`);
        worst[key] = '';
      } else {
        worst[key] = opts.reduce((a, b) => (b.length > a.length ? b : a), opts[0]);
      }
    }
  }

  if (reserveDeviceUuid) {
    worst.capture_device_uuid = '00000000-0000-0000-0000-000000000000';
  }

  const bytes = computeStringMapCborBytes(worst);
  const within_budget = bytes <= MAX_CRITICAL_FIELDS_CBOR_BYTES;
  if (!within_budget) {
    errors.push(
      `Pior caso do template excede o teto CBOR: ${bytes} B / ${MAX_CRITICAL_FIELDS_CBOR_BYTES} B.`,
    );
  }

  return {
    bytes,
    max_bytes: MAX_CRITICAL_FIELDS_CBOR_BYTES,
    within_budget,
    validation_errors: errors,
    canonical_fields: worst,
  };
}

/** Computes exact physical stamp outer dimensions (width_mm, height_mm) matching `acap-core/src/pdf.rs`. */
export function stampBoxDimensionsMm(
  sizeMm: number,
  captionMode: QrCaptionMode,
): { widthMm: number; heightMm: number } {
  switch (captionMode) {
    case 'qr_only':
      return { widthMm: sizeMm, heightMm: sizeMm };
    case 'compact_code':
      return { widthMm: sizeMm, heightMm: sizeMm + COMPACT_CAPTION_HEIGHT_MM };
    case 'expanded_banner':
      return {
        widthMm: EXPANDED_PAD_MM * 3 + sizeMm + EXPANDED_TEXT_COL_MM,
        heightMm: sizeMm + EXPANDED_PAD_MM * 2,
      };
  }
}

/** Resolves a `QrPlacement` to concrete top-left `[xMm, yMm, widthMm, heightMm]` on a page. */
export function resolveStampRectMm(
  placement: QrPlacement,
  captionMode: QrCaptionMode,
  pageWidthMm: number,
  pageHeightMm: number,
): [number, number, number, number] {
  const { widthMm, heightMm } = stampBoxDimensionsMm(placement.size_mm, captionMode);
  const m = DEFAULT_ANCHOR_MARGIN_MM;

  let x = placement.x_mm ?? (pageWidthMm - widthMm) / 2;
  let y = placement.y_mm ?? m;

  switch (placement.anchor) {
    case 'top_center':
      x = (pageWidthMm - widthMm) / 2;
      y = m;
      break;
    case 'top_left':
      x = m;
      y = m;
      break;
    case 'top_right':
      x = pageWidthMm - m - widthMm;
      y = m;
      break;
    case 'bottom_right':
      x = pageWidthMm - m - widthMm;
      y = pageHeightMm - m - heightMm;
      break;
    case 'bottom_left':
      x = m;
      y = pageHeightMm - m - heightMm;
      break;
    case 'custom_xy':
      x = placement.x_mm ?? (pageWidthMm - widthMm) / 2;
      y = placement.y_mm ?? m;
      break;
  }

  x = Math.max(0, Math.min(Math.max(0, pageWidthMm - widthMm), x));
  y = Math.max(0, Math.min(Math.max(0, pageHeightMm - heightMm), y));
  return [x, y, widthMm, heightMm];
}

/** Checks 4.0 mm collision margin between ACAP stamp rect and any pre-existing page QR (v1.6 §7.2). */
export function checkQrCollisionMm(
  stampRect: [number, number, number, number],
  existingQrs: DetectedPageQr[],
  marginMm = QR_COLLISION_MARGIN_MM,
): DetectedPageQr | null {
  const [sx, sy, sw, sh] = stampRect;
  const sx2 = sx + sw;
  const sy2 = sy + sh;

  for (const qr of existingQrs) {
    if (qr.is_acap) continue;
    const [ex, ey, ew, eh] = qr.bbox_mm;
    const px1 = ex - marginMm;
    const py1 = ey - marginMm;
    const px2 = ex + ew + marginMm;
    const py2 = ey + eh + marginMm;

    const intersects = sx < px2 && sx2 > px1 && sy < py2 && sy2 > py1;
    if (intersects) {
      return qr;
    }
  }
  return null;
}
