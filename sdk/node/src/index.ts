/**
 * Official Node.js / TypeScript SDK for AuthorityEnvelope (ACAP) C-ABI (`libacap`).
 */

import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export enum AcapStatusCode {
  Ok = 0,
  ErrInvalidArg = 1,

  ErrLicenseMissing = 10,
  ErrLicenseInvalid = 11,
  ErrLicenseExpired = 12,
  ErrLicenseNotYetValid = 13,
  ErrLicenseOrgNotAuthorized = 14,
  ErrLicenseFeatureNotEnabled = 15,

  ErrTrustBundleRollback = 20,
  ErrTrustBundleExpired = 21,
  ErrClockAnomaly = 22,

  ErrQrModuleTooSmall = 30,
  ErrQrLogoTooLarge = 31,
  ErrQrPreflightUnreadable = 32,
  ErrQrCollision = 33,
  ErrCriticalFieldsTooLarge = 34,

  ErrCrypto = 40,
  ErrPdf = 41,
  ErrStore = 42,

  ErrInternal = 99,
}

export class AcapError extends Error {
  public readonly statusCode: AcapStatusCode | number;

  public constructor(statusCode: AcapStatusCode | number, message: string) {
    super(`[ACAP ${statusCode}] ${message}`);
    this.name = "AcapError";
    this.statusCode = statusCode;
  }
}

export interface StoreBackend {
  putRecord(envelopeSha256: Uint8Array, recordCbor: Uint8Array): void;
  getRecord(envelopeSha256: Uint8Array): Uint8Array | null | undefined;
  lastSyncAt?(): number | null | undefined;
}

export interface SignPdfOptions {
  context_claims?: Record<string, unknown>;
  critical_fields?: Record<string, unknown>;
  predecessor_manifest_hash_hex?: string;
  format_override?: string;
  requested_features?: string[];
  company_profile?: Record<string, unknown>;
  detect_agt_qr?: boolean;
}

export interface StampPdfOptions {
  placement?: {
    page_selection?: { mode: "first" | "last" | "all" } | { mode: "page_number"; page: number };
    anchor?: "top_center" | "top_left" | "top_right" | "bottom_right" | "bottom_left" | "custom_xy";
    x_mm?: number;
    y_mm?: number;
    size_mm?: number;
  };
  style?: {
    caption_mode?: "compact_code" | "expanded_banner" | "qr_only";
    use_company_logo?: boolean;
    logo_area_ratio?: number;
    border?: boolean;
  };
  prevent_qr_collision?: boolean;
}

export interface AcapSignMetadata {
  envelope_sha256: string;
  short_code: string;
  signed_at: string;
  trust_data: Record<string, unknown>;
  clock_status: string;
  advisories: Array<{ code: string; severity: string; message: string }>;
  critical_fields_cbor_bytes: number;
}

export interface AcapSignResult {
  signedPdf: Uint8Array;
  generationRecordCbor: Uint8Array;
  metadata: AcapSignMetadata;
}

export interface OpticalReadabilityReport {
  passed: boolean;
  qr_version: number;
  matrix_modules: number;
  total_modules_with_quiet_zone: number;
  module_size_mm: number;
  min_module_size_mm: number;
  recommended_size_mm: number;
  logo_area_ratio: number;
  simulated_300dpi_px: number;
  decoded_roundtrip_ok: boolean;
}

export interface AcapStampMetadata {
  payload_string: string;
  short_code: string;
  qr_version: number;
  readability_report: OpticalReadabilityReport;
}

export interface AcapStampResult {
  stampedPdf: Uint8Array;
  qrPng: Uint8Array;
  metadata: AcapStampMetadata;
}

export interface DetectedPageQr {
  page: number;
  bbox_mm: [number, number, number, number];
  content: string;
  is_acap: boolean;
  is_agt_candidate: boolean;
}

export interface VerificationResult {
  status: "VALID" | "INVALID" | "INDETERMINATE";
  is_valid: boolean;
  source: {
    origin: string;
    channel: string;
    decode_confidence: number;
    index_resolved: boolean;
  };
  advisories: Array<{ code: string; severity: string; message: string }>;
  checks: Record<string, unknown>;
  trust_data: Record<string, unknown>;
  envelope: Record<string, unknown> | null;
  audit_trail: Record<string, unknown>;
}

interface NativeAddon {
  version(): string;
  createSamplePdf(title?: string | null, bodyLinesJson?: string | null): Uint8Array;
  detectExistingPageQrs(pdfBytes: Uint8Array, pageNumber: number): string;
  contextCreate(
    distributorPubkey32: Uint8Array,
    dataDir: string,
    trustBundleCose: Uint8Array,
    licenseCose?: Uint8Array | null,
    localOrgId?: string | null,
    storeBackend?: StoreBackend | null
  ): unknown;
  contextOpen(
    distributorPubkey32: Uint8Array,
    dataDir: string,
    localOrgId?: string | null,
    storeBackend?: StoreBackend | null
  ): unknown;
  contextDestroy(ctx: unknown): void;
  reloadTrustBundleBytes(ctx: unknown, bundleCose: Uint8Array): string;
  reloadTrustBundleFromPath(ctx: unknown, filePath: string): string;
  reloadLicenseBytes(ctx: unknown, licenseCose: Uint8Array): string;
  signPdf(
    ctx: unknown,
    pdfBytes: Uint8Array,
    authorSecret32: Uint8Array,
    mandateCose: Uint8Array,
    optionsJson?: string | null
  ): { signedPdf: Uint8Array; generationRecordCbor: Uint8Array; metadataJson: string };
  verify(ctx: unknown, inputBytes: Uint8Array, expectedContextJson?: string | null): string;
  inspect(ctx: unknown, inputBytes: Uint8Array): string;
  stampPdfForPrint(
    ctx: unknown,
    signedPdfBytes: Uint8Array,
    optionsJson?: string | null,
    centerLogoPng?: Uint8Array | null
  ): { stampedPdf: Uint8Array; qrPng: Uint8Array; metadataJson: string };
}

let cachedAddon: NativeAddon | null = null;

export function loadNativeAddon(addonPath?: string): NativeAddon {
  if (!addonPath && cachedAddon) {
    return cachedAddon;
  }
  const req = createRequire(import.meta.url);
  const candidates: string[] = [];
  if (addonPath) {
    candidates.push(addonPath);
  }
  if (process.env.ACAP_NAPI_ADDON) {
    candidates.push(process.env.ACAP_NAPI_ADDON);
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(
    path.resolve(here, "../build/Release/acap_napi.node"),
    path.resolve(here, "../build/acap_napi.node")
  );

  let lastErr: unknown = null;
  for (const candidate of candidates) {
    try {
      const mod = req(candidate) as NativeAddon;
      if (!addonPath) {
        cachedAddon = mod;
      }
      return mod;
    } catch (err) {
      lastErr = err;
    }
  }
  throw new AcapError(
    AcapStatusCode.ErrInternal,
    `Failed to load ACAP N-API native addon: ${String(lastErr)}`
  );
}

function wrapNativeCall<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err: unknown) {
    if (err instanceof AcapError) {
      throw err;
    }
    if (typeof err === "object" && err !== null && "statusCode" in err) {
      const e = err as { statusCode: number; message?: string };
      throw new AcapError(e.statusCode, e.message ?? "ACAP native error");
    }
    throw err;
  }
}

export interface CreateContextParams {
  distributorPubkey32: Uint8Array;
  dataDir: string;
  trustBundleCose: Uint8Array;
  licenseCose?: Uint8Array | null;
  localOrgId?: string | null;
  storeBackend?: StoreBackend | null;
  addonPath?: string;
}

export interface OpenContextParams {
  distributorPubkey32: Uint8Array;
  dataDir: string;
  localOrgId?: string | null;
  storeBackend?: StoreBackend | null;
  addonPath?: string;
}

export class AcapClient {
  private readonly addon: NativeAddon;
  private handle: unknown | null;

  private constructor(addon: NativeAddon, handle: unknown) {
    this.addon = addon;
    this.handle = handle;
  }

  public static version(addonPath?: string): string {
    const addon = loadNativeAddon(addonPath);
    return wrapNativeCall(() => addon.version());
  }

  public static createSamplePdf(
    title?: string,
    bodyLines?: string[],
    addonPath?: string
  ): Uint8Array {
    const addon = loadNativeAddon(addonPath);
    const linesJson = bodyLines ? JSON.stringify(bodyLines) : null;
    return wrapNativeCall(() => addon.createSamplePdf(title ?? null, linesJson));
  }

  public static detectExistingPageQrs(
    pdfBytes: Uint8Array,
    pageNumber = 1,
    addonPath?: string
  ): DetectedPageQr[] {
    const addon = loadNativeAddon(addonPath);
    const raw = wrapNativeCall(() => addon.detectExistingPageQrs(pdfBytes, pageNumber));
    return JSON.parse(raw) as DetectedPageQr[];
  }

  public static create(params: CreateContextParams): AcapClient {
    const addon = loadNativeAddon(params.addonPath);
    const handle = wrapNativeCall(() =>
      addon.contextCreate(
        params.distributorPubkey32,
        params.dataDir,
        params.trustBundleCose,
        params.licenseCose ?? null,
        params.localOrgId ?? null,
        params.storeBackend ?? null
      )
    );
    return new AcapClient(addon, handle);
  }

  public static open(params: OpenContextParams): AcapClient {
    const addon = loadNativeAddon(params.addonPath);
    const handle = wrapNativeCall(() =>
      addon.contextOpen(
        params.distributorPubkey32,
        params.dataDir,
        params.localOrgId ?? null,
        params.storeBackend ?? null
      )
    );
    return new AcapClient(addon, handle);
  }

  public close(): void {
    if (this.handle !== null) {
      this.addon.contextDestroy(this.handle);
      this.handle = null;
    }
  }

  private requireHandle(): unknown {
    if (this.handle === null) {
      throw new AcapError(AcapStatusCode.ErrInvalidArg, "AcapClient context is closed");
    }
    return this.handle;
  }

  public reloadTrustBundleBytes(bundleCose: Uint8Array): Record<string, unknown> {
    const h = this.requireHandle();
    const raw = wrapNativeCall(() => this.addon.reloadTrustBundleBytes(h, bundleCose));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  public reloadTrustBundleFromPath(filePath: string): Record<string, unknown> {
    const h = this.requireHandle();
    const raw = wrapNativeCall(() => this.addon.reloadTrustBundleFromPath(h, filePath));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  public reloadLicenseBytes(licenseCose: Uint8Array): Record<string, unknown> {
    const h = this.requireHandle();
    const raw = wrapNativeCall(() => this.addon.reloadLicenseBytes(h, licenseCose));
    return JSON.parse(raw) as Record<string, unknown>;
  }

  public signPdf(
    pdfBytes: Uint8Array,
    authorSecret32: Uint8Array,
    mandateCose: Uint8Array,
    options?: SignPdfOptions
  ): AcapSignResult {
    const h = this.requireHandle();
    const optsJson = options ? JSON.stringify(options) : null;
    const raw = wrapNativeCall(() =>
      this.addon.signPdf(h, pdfBytes, authorSecret32, mandateCose, optsJson)
    );
    return {
      signedPdf: raw.signedPdf,
      generationRecordCbor: raw.generationRecordCbor,
      metadata: JSON.parse(raw.metadataJson) as AcapSignMetadata,
    };
  }

  public verify(
    inputBytes: Uint8Array,
    expectedContext?: Record<string, unknown>
  ): VerificationResult {
    const h = this.requireHandle();
    const expJson = expectedContext ? JSON.stringify(expectedContext) : null;
    const raw = wrapNativeCall(() => this.addon.verify(h, inputBytes, expJson));
    return JSON.parse(raw) as VerificationResult;
  }

  public inspect(inputBytes: Uint8Array): Record<string, unknown> | null {
    const h = this.requireHandle();
    const raw = wrapNativeCall(() => this.addon.inspect(h, inputBytes));
    return JSON.parse(raw) as Record<string, unknown> | null;
  }

  public stampPdfForPrint(
    signedPdfBytes: Uint8Array,
    options?: StampPdfOptions,
    centerLogoPng?: Uint8Array | null
  ): AcapStampResult {
    const h = this.requireHandle();
    const optsJson = options ? JSON.stringify(options) : null;
    const raw = wrapNativeCall(() =>
      this.addon.stampPdfForPrint(h, signedPdfBytes, optsJson, centerLogoPng ?? null)
    );
    return {
      stampedPdf: raw.stampedPdf,
      qrPng: raw.qrPng,
      metadata: JSON.parse(raw.metadataJson) as AcapStampMetadata,
    };
  }
}
