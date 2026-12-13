/**
 * Strongly-typed TypeScript interfaces mirroring `acap-core` and `acap-desktop-core`
 * Tauri v2 IPC DTOs 1:1 (ACAP v1.6 §5–§9, board contract #54).
 */

export type QrAnchor =
  | 'top_center'
  | 'top_left'
  | 'top_right'
  | 'bottom_right'
  | 'bottom_left'
  | 'custom_xy';

export type PageSelection =
  | { mode: 'first' }
  | { mode: 'last' }
  | { mode: 'all' }
  | { mode: 'page_number'; page: number };

export type QrCaptionMode = 'compact_code' | 'expanded_banner' | 'qr_only';

export type FieldType = 'text' | 'currency' | 'date' | 'enum';

export type VerificationStatus = 'VALID' | 'INVALID' | 'INDETERMINATE';

export type StalenessTier =
  | 'FRESH'
  | 'SHORT_NOTICE'
  | 'MEDIUM_STALE'
  | 'EXPIRED_FOR_SIGN';

export type ClockStatus = 'OK' | 'DRIFT_WITHIN_TOLERANCE' | 'ANOMALY_DETECTED';

export type AdvisorySeverity = 'INFO' | 'WARNING' | 'ERROR';

export interface AcapIpcErrorPayload {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export class AcapIpcError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(payload: AcapIpcErrorPayload) {
    super(payload.message);
    this.name = 'AcapIpcError';
    this.code = payload.code;
    this.details = payload.details;
  }
}

/* ==================== CORE MODELS ==================== */

export interface LegalIdentityView {
  org_id: string;
  org_name: string;
  tax_id: string;
}

export interface OrganizationSummaryDto {
  org_id: string;
  org_name: string;
  tax_id: string;
  org_root_pubkey: string;
  pre_registered_kids: string[];
}

export interface TrustDataReport {
  version: string;
  sequence: number;
  issued_at: string;
  age_days: number;
  stale: boolean;
  staleness_tier: StalenessTier;
}

export interface TrustFloor {
  max_sequence: number;
  max_issued_at: string;
  last_version: string;
  updated_at: string;
}

export interface SyncState {
  last_sync_at: string | null;
  synced_from: string | null;
  record_count: number;
}

export interface SyncReport {
  pulled_from_lan: number;
  pushed_to_lan: number;
  skipped_invalid: number;
  total_local_records: number;
  synced_at: string;
  templates_pulled: number;
  templates_pushed: number;
  profile_updated: boolean;
}

export interface VaultKeyEntry {
  kid: string;
  label: string;
  public_key_hex: string;
  created_at: string;
  kdf: string;
  cipher: string;
}

export interface MandateSummaryDto {
  mandate_id: string;
  org_id: string;
  author_id: string;
  author_public_key_kid: string;
  role: string;
  scope: string;
  issued_at: string;
  expires_at: string;
  is_expired: boolean;
  is_revoked: boolean;
  has_vault_key: boolean;
}

export interface WorkspaceStatusDto {
  app_dir: string;
  distributor_pubkey_hex: string | null;
  trust_bundle_loaded: boolean;
  trust_data: TrustDataReport | null;
  trust_floor: TrustFloor | null;
  organizations: OrganizationSummaryDto[];
  local_org_id: string | null;
  legal_identity: LegalIdentityView | null;
  legal_org_root_pubkey: string | null;
  pre_registered_author_keys: Record<string, string>;
  vault_keys: VaultKeyEntry[];
  mandates: MandateSummaryDto[];
  templates_count: number;
  records_count: number;
  company_profile_configured: boolean;
  lan_sync_dir: string | null;
  sync_state: SyncState;
  device_uuid: string;
  admin_configured: boolean;
  admin_unlocked: boolean;
}

/* ==================== QR & TEMPLATES ==================== */

export interface QrPlacement {
  page_selection: PageSelection;
  anchor: QrAnchor;
  x_mm: number | null;
  y_mm: number | null;
  size_mm: number;
}

export interface QrVisualStyle {
  caption_mode: QrCaptionMode;
  use_company_logo: boolean;
  logo_area_ratio: number;
  border: boolean;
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

export interface DetectedPageQr {
  page: number;
  bbox_mm: [number, number, number, number];
  content: string;
  is_acap: boolean;
  is_agt_candidate: boolean;
}

export interface PageDimensionsMm {
  width_mm: number;
  height_mm: number;
}

export interface TemplateFieldDef {
  key: string;
  label: string;
  field_type: FieldType;
  currency_code?: string | null;
  required: boolean;
  max_length?: number | null;
  default_value?: string | null;
  options?: string[] | null;
}

export interface DocumentTemplate {
  schema_version: string;
  template_id: string;
  org_id: string;
  name: string;
  description?: string | null;
  updated_at: string;
  include_visible_qr: boolean;
  detect_agt_qr: boolean;
  critical_fields: TemplateFieldDef[];
  reference_page_mm?: PageDimensionsMm | null;
  qr_placement: QrPlacement;
  qr_visual_style: QrVisualStyle;
}

export interface CompanyContacts {
  email?: string | null;
  phone?: string | null;
  website?: string | null;
  address?: string | null;
}

export interface CompanyLogo {
  mime_type: string;
  png_base64: string;
  sha256_hex: string;
}

export interface DefaultQrStyle {
  caption_mode: QrCaptionMode;
  use_company_logo: boolean;
  logo_area_ratio: number;
  default_size_mm: number;
}

export interface CompanyProfile {
  schema_version: string;
  org_id: string;
  updated_at: string;
  trade_name?: string | null;
  branch_name?: string | null;
  contacts: CompanyContacts;
  center_logo?: CompanyLogo | null;
  default_qr_style: DefaultQrStyle;
}

export interface DeclaredCompanyProfileView {
  trade_name?: string | null;
  branch_name?: string | null;
  contacts?: CompanyContacts | null;
  center_logo_sha256?: string | null;
}

/* ==================== IPC REQUEST / RESPONSE DTOS ==================== */

export interface ApplyTrustBundleResponse {
  trust_data: TrustDataReport;
  trust_floor: TrustFloor;
  organizations_count: number;
  legal_identity: LegalIdentityView | null;
}

export interface AdminConfigResponse {
  admin_configured: boolean;
  admin_unlocked: boolean;
}

export interface AdminUnlockResponse {
  admin_token: string;
  unlocked_at: string;
  expires_at: string;
}

export interface EstimateCborBudgetInput {
  template_id: string | null;
  raw_fields: Record<string, string>;
  include_device_uuid: boolean;
}

export interface CborBudgetDto {
  bytes: number;
  max_bytes: number;
  within_budget: boolean;
  validation_errors: string[];
  canonical_fields: Record<string, unknown>;
}

export interface DetectPageQrsResponse {
  page: number;
  qrs: DetectedPageQr[];
  agt_portal_url: string | null;
}

export interface PreviewQrStampInput {
  sample_pdf_base64: string | null;
  placement: QrPlacement;
  style: QrVisualStyle;
  include_logo: boolean;
  template_id?: string | null;
}

export interface PreviewQrStampResponse {
  passed: boolean;
  qr_png_base64: string | null;
  short_code: string | null;
  report: OpticalReadabilityReport | null;
  detected_qrs: DetectedPageQr[];
  agt_portal_url: string | null;
  collision_detected: boolean;
  collision_page: number | null;
  collision_bbox_mm: [number, number, number, number] | null;
  error_code: string | null;
  error_message: string | null;
  recommended_size_mm: number | null;
  actual_module_size_mm: number | null;
}

export interface Advisory {
  code: string;
  severity: AdvisorySeverity;
  message: string;
}

export interface SignDocumentInput {
  pdf_base64: string;
  author_kid: string;
  passphrase: string;
  mandate_id: string;
  template_id: string | null;
  raw_fields: Record<string, string>;
  include_visible_qr: boolean;
  detect_agt_qr?: boolean;
  include_device_uuid?: boolean;
  qr_placement?: QrPlacement | null;
  qr_visual_style?: QrVisualStyle | null;
  prevent_qr_collision?: boolean;
}

export interface SignDocumentResult {
  signed_pdf_base64: string;
  print_pdf_base64: string | null;
  qr_png_base64: string | null;
  envelope_sha256: string;
  short_code: string;
  signed_at: string;
  critical_fields_cbor_bytes: number;
  trust_data: TrustDataReport;
  clock_status: ClockStatus;
  advisories: Advisory[];
  optical_report: OpticalReadabilityReport | null;
  agt_portal_url: string | null;
}

export interface ExportPrintInput {
  signed_pdf_base64: string;
  placement: QrPlacement;
  style: QrVisualStyle;
  use_company_logo: boolean;
  prevent_qr_collision?: boolean;
}

export interface ExportPrintResult {
  print_pdf_base64: string;
  qr_png_base64: string;
  short_code: string;
  qr_version: number;
  optical_report: OpticalReadabilityReport;
}

export interface SaveTemplateResponse {
  template: DocumentTemplate;
  optical_report: OpticalReadabilityReport | null;
  worst_case_cbor_bytes: number;
}

/* ==================== VERIFICATION MODELS ==================== */

export interface ByteRegion {
  offset: number;
  length: number;
}

export interface MandatePayload {
  mandate_id: string;
  org_id: string;
  author_id: string;
  author_public_key_kid: string;
  role: string;
  issued_at: string;
  expires_at: string;
  scope: string;
}

export interface DocumentInfo {
  declared_format: string;
  hash_algorithm: string;
  coverage_index: ByteRegion[];
  content_hash: string;
}

export interface FileAttestationPayload {
  version: string;
  mandate_id: string;
  document: DocumentInfo;
  context_claims: Record<string, unknown>;
  predecessor_manifest_hash?: string | null;
}

export interface PrintProjectionPayload {
  org_id: string;
  org_name: string;
  author_id: string;
  author_role: string;
  mandate_id: string;
  author_public_key_kid: string;
  issued_at: string;
  envelope_sha256: string;
  index_timestamp: string;
  critical_fields: Record<string, unknown>;
}

export interface EnvelopeBundle {
  mandate: MandatePayload | null;
  attestation: FileAttestationPayload | null;
  print_projection: PrintProjectionPayload | null;
  envelope_sha256: string | null;
  short_code: string | null;
}

export interface VerificationSource {
  origin: 'digital_file' | 'printed_scan' | string;
  channel: 'jumbf_pdf' | 'qr_code' | string;
  decode_confidence: number;
  index_resolved: boolean;
}

export interface IntegrityCheck {
  passed: boolean;
  coverage_exhaustive: boolean;
  computed_hash: string | null;
  envelope_hash: string | null;
}

export interface AuthorSignatureCheck {
  passed: boolean;
  signer_id: string | null;
  signer_kid: string | null;
}

export interface CorporateAuthorityCheck {
  passed: boolean;
  organization_id: string | null;
  organization_name: string | null;
  mandate_id: string | null;
}

export interface MandateComplianceCheck {
  passed: boolean;
  expired: boolean;
  revoked: boolean;
  context_divergences: string[];
}

export interface FormatConsistencyCheck {
  passed: boolean;
  declared: string;
  detected: string;
}

export interface VerificationChecks {
  integrity: IntegrityCheck;
  author_signature: AuthorSignatureCheck;
  corporate_authority: CorporateAuthorityCheck;
  mandate_compliance: MandateComplianceCheck;
  format_consistency: FormatConsistencyCheck;
}

export interface AuditTrail {
  verified_at: string;
  engine_version: string;
  clock_status: ClockStatus;
}

export interface VerificationResult {
  status: VerificationStatus;
  is_valid: boolean;
  source: VerificationSource;
  advisories: Advisory[];
  checks: VerificationChecks;
  trust_data: TrustDataReport;
  envelope: EnvelopeBundle | null;
  audit_trail: AuditTrail;
}

export interface VerifyArtifactInput {
  input_base64: string;
  expected_context?: Record<string, unknown>;
}

export interface DesktopVerifyResponse {
  verification: VerificationResult;
  legal_identity: LegalIdentityView | null;
  declared_company_profile: DeclaredCompanyProfileView | null;
  agt_portal_url: string | null;
  trust_floor: TrustFloor | null;
}
