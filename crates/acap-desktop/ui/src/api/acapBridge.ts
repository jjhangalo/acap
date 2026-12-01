/**
 * 1:1 Tauri v2 IPC bridge matching `crates/acap-desktop/src-tauri/src/lib.rs` (contract #54),
 * with a complete, realistic browser simulation fallback when running outside the native
 * Tauri runtime (`npm run dev` in a standard web browser).
 */

import { invoke } from '@tauri-apps/api/core';
import {
  AcapIpcError,
  type AdminConfigResponse,
  type AdminUnlockResponse,
  type ApplyTrustBundleResponse,
  type CborBudgetDto,
  type CompanyLogo,
  type CompanyProfile,
  type DesktopVerifyResponse,
  type DetectedPageQr,
  type DetectPageQrsResponse,
  type DocumentTemplate,
  type EstimateCborBudgetInput,
  type ExportPrintInput,
  type ExportPrintResult,
  type MandateSummaryDto,
  type OpticalReadabilityReport,
  type PreviewQrStampInput,
  type PreviewQrStampResponse,
  type SaveTemplateResponse,
  type SignDocumentInput,
  type SignDocumentResult,
  type SyncReport,
  type VaultKeyEntry,
  type VerifyArtifactInput,
  type WorkspaceStatusDto,
} from './types';
import { base64ToBytes, bytesToBase64 } from '../utils/base64';
import {
  checkQrCollisionMm,
  estimateLiveCborBudgetLocal,
  estimateTemplateWorstCaseLocal,
  MAX_COMPANY_LOGO_PNG_BYTES,
  MAX_CRITICAL_FIELDS_CBOR_BYTES,
  MAX_LOGO_AREA_RATIO,
  MIN_MODULE_SIZE_MM,
  RECOMMENDED_MODULE_SIZE_MM,
  resolveStampRectMm,
} from '../utils/cborBudget';
import {
  generateSampleDsFactoInvoicePdf,
  SAMPLE_AGT_BBOX_MM,
  SAMPLE_AGT_PORTAL_URL,
} from '../utils/samplePdf';

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    '__TAURI_INTERNALS__' in (window as unknown as Record<string, unknown>)
  );
}

function normalizeIpcError(err: unknown): AcapIpcError {
  if (err instanceof AcapIpcError) return err;
  if (err && typeof err === 'object') {
    const rec = err as Record<string, unknown>;
    if (typeof rec.code === 'string' && typeof rec.message === 'string') {
      return new AcapIpcError({
        code: rec.code,
        message: rec.message,
        details:
          rec.details && typeof rec.details === 'object'
            ? (rec.details as Record<string, unknown>)
            : undefined,
      });
    }
  }
  return new AcapIpcError({
    code: 'CORE_ERROR',
    message: typeof err === 'string' ? err : err instanceof Error ? err.message : String(err),
  });
}

async function callTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw normalizeIpcError(err);
  }
}

/* ============================================================================
 * BROWSER SIMULATION FALLBACK (Realistic Angolan Institutional Demo State)
 * ============================================================================ */

interface SimSignedEntry {
  envelope_sha256: string;
  short_code: string;
  signed_at: string;
  mandate: MandateSummaryDto;
  critical_fields: Record<string, unknown>;
  agt_portal_url: string | null;
  company_profile: CompanyProfile | null;
  include_visible_qr: boolean;
}

const DEMO_ORG_ID = 'org_ao_5412093';
const DEMO_ADMIN_PASSPHRASE_DEFAULT = 'admin1234';
const DEMO_KEY_PASSPHRASE_DEFAULT = 'segredo123';

function randomHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < byteLen; i++) buf[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const digest = await crypto.subtle.digest('SHA-256', copy);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return randomHex(32);
}

function makeShortCodeFromHex(hexHash: string): string {
  const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  let out = '';
  for (let i = 0; i < 8; i++) {
    const n = parseInt(hexHash.slice(i * 2, i * 2 + 2) || '9f', 16) % 32;
    out += alphabet[n];
  }
  return `ACAP-${out.slice(0, 4)}-${out.slice(4, 8)}`;
}

/** Draws a crisp Level-H style QR preview PNG (with optional center logo) on an offscreen canvas. */
async function renderSyntheticQrPngBase64(
  seed: string,
  includeLogo: boolean,
  logoAreaRatio: number,
  centerLogoBase64: string | null,
): Promise<string> {
  if (typeof document === 'undefined') {
    return '';
  }
  const modules = 33;
  const quiet = 4;
  const total = modules + quiet * 2;
  const pxPerMod = 6;
  const size = total * pxPerMod;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return '';

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, size, size);

  let hash = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  const isFinder = (r: number, c: number) => {
    const inBox = (br: number, bc: number) => {
      const dr = r - br;
      const dc = c - bc;
      if (dr < 0 || dr > 6 || dc < 0 || dc > 6) return false;
      if (dr === 0 || dr === 6 || dc === 0 || dc === 6) return true;
      return dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
    };
    return inBox(0, 0) || inBox(0, modules - 7) || inBox(modules - 7, 0);
  };

  ctx.fillStyle = '#000000';
  for (let r = 0; r < modules; r++) {
    for (let c = 0; c < modules; c++) {
      const inCorner =
        (r < 8 && c < 8) || (r < 8 && c >= modules - 8) || (r >= modules - 8 && c < 8);
      const dark = inCorner
        ? isFinder(r, c)
        : ((Math.imul(hash ^ (r * 73 + c * 131), 2654435761) >>> 24) & 1) === 1;
      if (dark) {
        ctx.fillRect((quiet + c) * pxPerMod, (quiet + r) * pxPerMod, pxPerMod, pxPerMod);
      }
    }
  }

  if (includeLogo && logoAreaRatio > 0) {
    const clampedRatio = Math.min(MAX_LOGO_AREA_RATIO, Math.max(0.06, logoAreaRatio));
    const sideFraction = Math.sqrt(clampedRatio);
    const padPx = Math.round(modules * pxPerMod * sideFraction);
    const boxX = Math.round((size - padPx) / 2);
    const boxY = Math.round((size - padPx) / 2);

    ctx.fillStyle = '#ffffff';
    ctx.fillRect(boxX, boxY, padPx, padPx);

    const innerPad = Math.max(4, Math.round(pxPerMod * 0.9));
    if (centerLogoBase64) {
      await new Promise<void>((resolve) => {
        const img = new Image();
        img.onload = () => {
          ctx.drawImage(
            img,
            boxX + innerPad,
            boxY + innerPad,
            padPx - innerPad * 2,
            padPx - innerPad * 2,
          );
          resolve();
        };
        img.onerror = () => resolve();
        img.src = `data:image/png;base64,${centerLogoBase64}`;
      });
    } else {
      ctx.fillStyle = '#0f172a';
      ctx.fillRect(
        boxX + innerPad,
        boxY + innerPad,
        padPx - innerPad * 2,
        padPx - innerPad * 2,
      );
      ctx.fillStyle = '#ffffff';
      ctx.font = `bold ${Math.max(10, Math.round((padPx - innerPad * 2) * 0.45))}px sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('HT', size / 2, size / 2 + 1);
    }
  }

  const dataUrl = canvas.toDataURL('image/png');
  return dataUrl.replace(/^data:image\/png;base64,/, '');
}

function createInitialSimState() {
  const nowIso = new Date().toISOString();
  const bundleIssued = new Date(Date.now() - 8 * 86400 * 1000).toISOString();
  const mandateIssued = new Date(Date.now() - 5 * 86400 * 1000).toISOString();
  const mandateExpires = new Date(Date.now() + 85 * 86400 * 1000).toISOString();

  const rootPub =
    'a4f90c3e7b1152d8e40b19c53087f112c9d8420ea7b55f8e1063aa7419be20c1';
  const authorKid = `${DEMO_ORG_ID}:usr_carlos:2026-11`;
  const authorPub =
    '7c218be09f4a6612d39c8804ab5e12774f09d6e23c1a54b98d02e7114c3fa910';

  const status: WorkspaceStatusDto = {
    app_dir: '~/.local/share/ao.hangalo.acap.desktop (Simulação Browser)',
    distributor_pubkey_hex:
      '5e91b4c028a74f63e11209d4bc8817f23a6c04e911d5fa02387b64c19022e8a7',
    trust_bundle_loaded: true,
    trust_data: {
      version: '2026.11-ao',
      sequence: 42,
      issued_at: bundleIssued,
      age_days: 8,
      stale: false,
      staleness_tier: 'FRESH',
    },
    trust_floor: {
      max_sequence: 42,
      max_issued_at: bundleIssued,
      last_version: '2026.11-ao',
      updated_at: bundleIssued,
    },
    organizations: [
      {
        org_id: DEMO_ORG_ID,
        org_name: 'Hangalo Tecnologias, Lda',
        tax_id: '5412093104',
        org_root_pubkey: rootPub,
        pre_registered_kids: [authorKid, `${DEMO_ORG_ID}:svc_faturacao_erp_01:2026-11`],
      },
      {
        org_id: 'org_ao_5401198',
        org_name: 'Banco Comercial Atlântico, S.A.',
        tax_id: '5401198201',
        org_root_pubkey:
          '1d88a2c5f093e4117bc209446e183a005c77d21f88e1092a663f0c415b28e001',
        pre_registered_kids: ['org_ao_5401198:dir_credito:2026-11'],
      },
    ],
    local_org_id: DEMO_ORG_ID,
    legal_identity: {
      org_id: DEMO_ORG_ID,
      org_name: 'Hangalo Tecnologias, Lda',
      tax_id: '5412093104',
    },
    legal_org_root_pubkey: rootPub,
    pre_registered_author_keys: {
      [authorKid]: authorPub,
      [`${DEMO_ORG_ID}:svc_faturacao_erp_01:2026-11`]:
        '39e14c88b2104fa799210c6e55ab71024c38e01f98a2234b761d09e442c011a2',
    },
    vault_keys: [
      {
        kid: authorKid,
        label: 'Carlos Manuel — Diretor Financeiro (Demo passphrase: segredo123)',
        public_key_hex: authorPub,
        created_at: mandateIssued,
        kdf: 'Argon2id (m=65536, t=3, p=1)',
        cipher: 'ChaCha20-Poly1305',
      },
    ],
    mandates: [
      {
        mandate_id: 'mnd_ao_2026_0042',
        org_id: DEMO_ORG_ID,
        author_id: 'usr_carlos',
        author_public_key_kid: authorKid,
        role: 'Diretor Financeiro',
        scope: 'invoicing_and_contracts',
        issued_at: mandateIssued,
        expires_at: mandateExpires,
        is_expired: false,
        is_revoked: false,
        has_vault_key: true,
      },
    ],
    templates_count: 2,
    records_count: 14,
    company_profile_configured: true,
    lan_sync_dir: '/mnt/lan-acap/hangalo-sede',
    sync_state: {
      last_sync_at: nowIso,
      synced_from: '/mnt/lan-acap/hangalo-sede',
      record_count: 14,
    },
    device_uuid: '9f86d081-884c-47d6-9a2f-eaa0c55ad015',
    admin_configured: true,
    admin_unlocked: false,
  };

  const templates: DocumentTemplate[] = [
    {
      schema_version: '1.0',
      template_id: 'tpl_fatura_ds_facto_agt',
      org_id: DEMO_ORG_ID,
      name: 'Fatura Comercial (Coexistência AGT / DS Facto)',
      description:
        'Template oficial para faturas A4 com QR da AGT protegido no topo direito e selo compacto ACAP no topo central.',
      updated_at: nowIso,
      include_visible_qr: true,
      detect_agt_qr: true,
      critical_fields: [
        {
          key: 'doc_no',
          label: 'Nº da Fatura',
          field_type: 'text',
          required: true,
          max_length: 24,
          default_value: 'FT 2026/00142',
          options: null,
        },
        {
          key: 'total',
          label: 'Total Geral',
          field_type: 'currency',
          currency_code: 'AOA',
          required: true,
          max_length: 20,
          default_value: '500000.00',
          options: null,
        },
        {
          key: 'data_doc',
          label: 'Data de Emissão',
          field_type: 'date',
          required: true,
          max_length: 10,
          default_value: '2026-11-26',
          options: null,
        },
        {
          key: 'estado',
          label: 'Estado Comercial',
          field_type: 'enum',
          required: true,
          max_length: null,
          default_value: 'Emitida',
          options: ['Emitida', 'Paga', 'Crédito'],
        },
      ],
      reference_page_mm: { width_mm: 210, height_mm: 297 },
      qr_placement: {
        page_selection: { mode: 'first' },
        anchor: 'custom_xy',
        x_mm: 93,
        y_mm: 12,
        size_mm: 26,
      },
      qr_visual_style: {
        caption_mode: 'compact_code',
        use_company_logo: true,
        logo_area_ratio: 0.14,
        border: false,
      },
    },
    {
      schema_version: '1.0',
      template_id: 'tpl_contrato_digital',
      org_id: DEMO_ORG_ID,
      name: 'Contrato de Prestação de Serviços (Arquivo Digital)',
      description:
        'Assinatura puramente eletrónica sem código QR visível por omissão (v1.6 §6.2).',
      updated_at: nowIso,
      include_visible_qr: false,
      detect_agt_qr: false,
      critical_fields: [
        {
          key: 'contrato_ref',
          label: 'Ref. do Contrato',
          field_type: 'text',
          required: true,
          max_length: 28,
          default_value: 'CTR-2026-089',
          options: null,
        },
        {
          key: 'valor_global',
          label: 'Valor Contratual',
          field_type: 'currency',
          currency_code: 'AOA',
          required: true,
          max_length: 20,
          default_value: '2500000.00',
          options: null,
        },
        {
          key: 'data_assinatura',
          label: 'Data de Vigência',
          field_type: 'date',
          required: true,
          max_length: 10,
          default_value: '2026-11-26',
          options: null,
        },
      ],
      reference_page_mm: { width_mm: 210, height_mm: 297 },
      qr_placement: {
        page_selection: { mode: 'last' },
        anchor: 'bottom_right',
        x_mm: null,
        y_mm: null,
        size_mm: 24,
      },
      qr_visual_style: {
        caption_mode: 'compact_code',
        use_company_logo: false,
        logo_area_ratio: 0.14,
        border: false,
      },
    },
  ];

  const profile: CompanyProfile = {
    schema_version: '1.0',
    org_id: DEMO_ORG_ID,
    updated_at: nowIso,
    trade_name: 'Hangalo Cloud Empresarial',
    branch_name: 'Agência Talatona — Direção Comercial',
    contacts: {
      email: 'documentos@hangalo.co.ao',
      phone: '+244 923 000 000',
      website: 'https://hangalo.co.ao',
      address: 'Via S8, Talatona, Luanda, Angola',
    },
    center_logo: null,
    default_qr_style: {
      caption_mode: 'compact_code',
      use_company_logo: true,
      logo_area_ratio: 0.14,
      default_size_mm: 26,
    },
  };

  return {
    status,
    templates,
    profile,
    adminPassphrase: DEMO_ADMIN_PASSPHRASE_DEFAULT,
    adminToken: null as string | null,
    keyPassphrases: new Map<string, string>([[authorKid, DEMO_KEY_PASSPHRASE_DEFAULT]]),
    signedRegistry: new Map<string, SimSignedEntry>(),
    lastSigned: null as SimSignedEntry | null,
  };
}

const sim = createInitialSimState();

function assertSimAdmin(adminToken: string): void {
  if (!sim.adminToken || adminToken !== sim.adminToken) {
    throw new AcapIpcError({
      code: 'ADMIN_LOCKED',
      message:
        'Ação reservada ao perfil Administrador da Organização. Desbloqueie o Modo Administrador.',
    });
  }
}

function buildSimDetectedQrs(pdfBase64: string | null, pageNum: number): DetectedPageQr[] {
  if (!pdfBase64 || pageNum !== 1) return [];
  // Detect our sample invoice or any PDF mentioning AGT / DS Facto
  let text = '';
  try {
    const bytes = base64ToBytes(pdfBase64).slice(0, 65536);
    text = new TextDecoder('latin1').decode(bytes);
  } catch {
    text = '';
  }
  if (
    text.includes('AGT') ||
    text.includes('DS Facto') ||
    text.includes('FATURA') ||
    text.includes('5412093104')
  ) {
    return [
      {
        page: 1,
        bbox_mm: [...SAMPLE_AGT_BBOX_MM] as [number, number, number, number],
        content: SAMPLE_AGT_PORTAL_URL,
        is_acap: false,
        is_agt_candidate: true,
      },
    ];
  }
  return [];
}

function computeSimOpticalReport(
  sizeMm: number,
  useLogo: boolean,
  logoAreaRatio: number,
  hasRichFields: boolean,
): { ok: true; report: OpticalReadabilityReport } | { ok: false; code: string; message: string; recommended: number; actualMod: number } {
  if (useLogo && logoAreaRatio > MAX_LOGO_AREA_RATIO + 1e-9) {
    return {
      ok: false,
      code: 'QR_LOGO_AREA_TOO_LARGE',
      message: `Rácio de área do logótipo (${(logoAreaRatio * 100).toFixed(1)}%) excede o limite normativo máximo de 16.0% (v1.6 §5.2).`,
      recommended: 26,
      actualMod: 0,
    };
  }
  // Representative ACAP Level-H QR version (v14 = 73 modules, v15 = 77 modules)
  const qrVersion = hasRichFields ? 15 : 13;
  const matrixModules = 17 + 4 * qrVersion;
  const totalModules = matrixModules + 8;
  const moduleSizeMm = sizeMm / totalModules;
  const recommendedSizeMm = Math.ceil(totalModules * RECOMMENDED_MODULE_SIZE_MM);

  if (moduleSizeMm + 1e-9 < MIN_MODULE_SIZE_MM) {
    return {
      ok: false,
      code: 'QR_MODULE_TOO_SMALL',
      message: `Tamanho do módulo (${moduleSizeMm.toFixed(3)} mm) inferior ao limiar mínimo de ${MIN_MODULE_SIZE_MM.toFixed(2)} mm/módulo. Recomendado: >= ${recommendedSizeMm} mm.`,
      recommended: recommendedSizeMm,
      actualMod: moduleSizeMm,
    };
  }

  const simulatedPx = Math.floor((sizeMm / 25.4) * 300);
  return {
    ok: true,
    report: {
      passed: true,
      qr_version: qrVersion,
      matrix_modules: matrixModules,
      total_modules_with_quiet_zone: totalModules,
      module_size_mm: Number(moduleSizeMm.toFixed(4)),
      min_module_size_mm: MIN_MODULE_SIZE_MM,
      recommended_size_mm: recommendedSizeMm,
      logo_area_ratio: useLogo ? logoAreaRatio : 0,
      simulated_300dpi_px: simulatedPx,
      decoded_roundtrip_ok: true,
    },
  };
}

/* ============================================================================
 * UNIFIED BRIDGE API (All 30 Commands Matching `src-tauri/src/lib.rs`)
 * ============================================================================ */

export const acapBridge = {
  isNative: isTauriRuntime,

  async getWorkspaceStatus(): Promise<WorkspaceStatusDto> {
    if (isTauriRuntime()) return callTauri('get_workspace_status');
    sim.status.templates_count = sim.templates.length;
    sim.status.admin_unlocked = sim.adminToken !== null;
    sim.status.company_profile_configured = sim.profile !== null;
    return structuredClone(sim.status);
  },

  async setLocalOrgId(org_id: string): Promise<WorkspaceStatusDto> {
    if (isTauriRuntime()) return callTauri('set_local_org_id', { org_id });
    const org = sim.status.organizations.find((o) => o.org_id === org_id);
    if (!org) {
      throw new AcapIpcError({
        code: 'NOT_FOUND',
        message: `Organização "${org_id}" não encontrada no TrustBundle ativo.`,
      });
    }
    sim.status.local_org_id = org.org_id;
    sim.status.legal_identity = {
      org_id: org.org_id,
      org_name: org.org_name,
      tax_id: org.tax_id,
    };
    sim.status.legal_org_root_pubkey = org.org_root_pubkey;
    return this.getWorkspaceStatus();
  },

  async configureDistributorPubkey(pubkey_hex: string): Promise<WorkspaceStatusDto> {
    if (isTauriRuntime()) return callTauri('configure_distributor_pubkey', { pubkey_hex });
    if (!/^[0-9a-fA-F]{64}$/.test(pubkey_hex.trim())) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'A chave pública raiz da Hangalo (hangalo.pub) deve ter 64 caracteres hexadecimais (32 bytes Ed25519).',
      });
    }
    sim.status.distributor_pubkey_hex = pubkey_hex.trim().toLowerCase();
    return this.getWorkspaceStatus();
  },

  async applyTrustBundle(bundle_base64: string): Promise<ApplyTrustBundleResponse> {
    if (isTauriRuntime()) return callTauri('apply_trust_bundle', { bundle_base64 });
    const bytes = base64ToBytes(bundle_base64);
    const currentFloor = sim.status.trust_floor;
    // Allow testing rollback in browser mode if a JSON file with { sequence } is dropped,
    // or advance sequence by +1 for arbitrary `.acap-tb` uploads.
    let nextSeq = (currentFloor?.max_sequence ?? 0) + 1;
    let nextVersion = `2026.12-ao-seq${nextSeq}`;
    let nextIssuedAt = new Date().toISOString();

    try {
      const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Partial<{
        sequence: number;
        version: string;
        issued_at: string;
      }>;
      if (typeof parsed.sequence === 'number') nextSeq = parsed.sequence;
      if (typeof parsed.version === 'string') nextVersion = parsed.version;
      if (typeof parsed.issued_at === 'string') nextIssuedAt = parsed.issued_at;
    } catch {
      // Binary COSE_Sign1 simulation: if file is tiny (< 16 bytes), simulate rollback test
      if (bytes.length < 16 && currentFloor) {
        nextSeq = Math.max(0, currentFloor.max_sequence - 1);
      }
    }

    if (
      currentFloor &&
      (nextSeq < currentFloor.max_sequence ||
        new Date(nextIssuedAt).getTime() < new Date(currentFloor.max_issued_at).getTime())
    ) {
      throw new AcapIpcError({
        code: 'TRUST_BUNDLE_ROLLBACK_REJECTED',
        message: `TrustBundleRollbackRejected: o pacote recebido (sequence=${nextSeq}) é inferior ao piso monotónico persistente TrustFloor (max_sequence=${currentFloor.max_sequence}).`,
        details: {
          bundle_seq: nextSeq,
          bundle_issued_at: nextIssuedAt,
          floor_seq: currentFloor.max_sequence,
          floor_issued_at: currentFloor.max_issued_at,
        },
      });
    }

    const trust_data = {
      version: nextVersion,
      sequence: nextSeq,
      issued_at: nextIssuedAt,
      age_days: 0,
      stale: false,
      staleness_tier: 'FRESH' as const,
    };
    const trust_floor = {
      max_sequence: nextSeq,
      max_issued_at: nextIssuedAt,
      last_version: nextVersion,
      updated_at: new Date().toISOString(),
    };
    sim.status.trust_data = trust_data;
    sim.status.trust_floor = trust_floor;
    sim.status.trust_bundle_loaded = true;
    return {
      trust_data,
      trust_floor,
      organizations_count: sim.status.organizations.length,
      legal_identity: sim.status.legal_identity,
    };
  },

  async importMandate(mandate_base64: string): Promise<MandateSummaryDto> {
    if (isTauriRuntime()) return callTauri('import_mandate', { mandate_base64 });
    const raw = base64ToBytes(mandate_base64);
    if (raw.length < 4) {
      throw new AcapIpcError({
        code: 'INVALID_MANDATE',
        message: 'Ficheiro .acap-mnd vazio ou corrompido.',
      });
    }
    const id = `mnd_ao_2026_${String(sim.status.mandates.length + 43).padStart(4, '0')}`;
    const firstKey = sim.status.vault_keys[0];
    const now = new Date();
    const exp = new Date(now.getTime() + 90 * 86400 * 1000);
    const entry: MandateSummaryDto = {
      mandate_id: id,
      org_id: sim.status.local_org_id ?? DEMO_ORG_ID,
      author_id: 'usr_importado',
      author_public_key_kid: firstKey?.kid ?? `${DEMO_ORG_ID}:usr_carlos:2026-11`,
      role: 'Gestor de Faturação',
      scope: 'invoicing',
      issued_at: now.toISOString(),
      expires_at: exp.toISOString(),
      is_expired: false,
      is_revoked: false,
      has_vault_key: Boolean(firstKey),
    };
    sim.status.mandates.push(entry);
    return structuredClone(entry);
  },

  async setLanSyncDir(path: string | null): Promise<WorkspaceStatusDto> {
    if (isTauriRuntime()) return callTauri('set_lan_sync_dir', { path });
    sim.status.lan_sync_dir = path && path.trim() ? path.trim() : null;
    return this.getWorkspaceStatus();
  },

  async syncLanWorkspace(): Promise<SyncReport> {
    if (isTauriRuntime()) return callTauri('sync_lan_workspace');
    if (!sim.status.lan_sync_dir) {
      throw new AcapIpcError({
        code: 'NOT_CONFIGURED',
        message: 'Configure primeiro o diretório partilhado LAN ou unidade USB de sincronização.',
      });
    }
    const synced_at = new Date().toISOString();
    sim.status.records_count += 1;
    sim.status.sync_state = {
      last_sync_at: synced_at,
      synced_from: sim.status.lan_sync_dir,
      record_count: sim.status.records_count,
    };
    return {
      pulled_from_lan: 1,
      pushed_to_lan: 2,
      skipped_invalid: 0,
      total_local_records: sim.status.records_count,
      synced_at,
      templates_pulled: 0,
      templates_pushed: sim.templates.length,
      profile_updated: true,
    };
  },

  async vaultListKeys(): Promise<VaultKeyEntry[]> {
    if (isTauriRuntime()) return callTauri('vault_list_keys');
    return structuredClone(sim.status.vault_keys);
  },

  async vaultGenerateKey(
    kid: string,
    label: string,
    passphrase: string,
  ): Promise<VaultKeyEntry> {
    if (isTauriRuntime()) return callTauri('vault_generate_key', { kid, label, passphrase });
    const cleanKid = kid.trim();
    if (!cleanKid || passphrase.length < 6) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'Indique um KID válido e uma frase-passe com pelo menos 6 caracteres.',
      });
    }
    if (sim.status.vault_keys.some((k) => k.kid === cleanKid)) {
      throw new AcapIpcError({
        code: 'VAULT_KEY_ALREADY_EXISTS',
        message: `Já existe uma chave selada no cofre com KID "${cleanKid}".`,
      });
    }
    const entry: VaultKeyEntry = {
      kid: cleanKid,
      label: label.trim() || cleanKid,
      public_key_hex: randomHex(32),
      created_at: new Date().toISOString(),
      kdf: 'Argon2id (m=65536, t=3, p=1)',
      cipher: 'ChaCha20-Poly1305',
    };
    sim.status.vault_keys.push(entry);
    sim.keyPassphrases.set(cleanKid, passphrase);
    return structuredClone(entry);
  },

  async vaultImportKey(
    kid: string,
    label: string,
    passphrase: string,
    secret_key_hex: string,
  ): Promise<VaultKeyEntry> {
    if (isTauriRuntime()) {
      return callTauri('vault_import_key', { kid, label, passphrase, secret_key_hex });
    }
    const cleanKid = kid.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(secret_key_hex.trim())) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'A chave privada Ed25519 deve conter exatamente 64 caracteres hexadecimais (32 bytes).',
      });
    }
    if (passphrase.length < 6) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'A frase-passe do cofre deve ter pelo menos 6 caracteres.',
      });
    }
    if (sim.status.vault_keys.some((k) => k.kid === cleanKid)) {
      throw new AcapIpcError({
        code: 'VAULT_KEY_ALREADY_EXISTS',
        message: `Já existe uma chave selada no cofre com KID "${cleanKid}".`,
      });
    }
    const entry: VaultKeyEntry = {
      kid: cleanKid,
      label: label.trim() || cleanKid,
      public_key_hex: randomHex(32),
      created_at: new Date().toISOString(),
      kdf: 'Argon2id (m=65536, t=3, p=1)',
      cipher: 'ChaCha20-Poly1305',
    };
    sim.status.vault_keys.push(entry);
    sim.keyPassphrases.set(cleanKid, passphrase);
    return structuredClone(entry);
  },

  async vaultDeleteKey(kid: string): Promise<null> {
    if (isTauriRuntime()) return callTauri('vault_delete_key', { kid });
    sim.status.vault_keys = sim.status.vault_keys.filter((k) => k.kid !== kid);
    sim.keyPassphrases.delete(kid);
    return null;
  },

  async adminConfigurePassphrase(passphrase: string): Promise<AdminConfigResponse> {
    if (isTauriRuntime()) return callTauri('admin_configure_passphrase', { passphrase });
    if (passphrase.length < 6) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'A credencial de Administrador deve ter pelo menos 6 caracteres.',
      });
    }
    sim.adminPassphrase = passphrase;
    sim.status.admin_configured = true;
    return { admin_configured: true, admin_unlocked: sim.adminToken !== null };
  },

  async adminUnlock(passphrase: string): Promise<AdminUnlockResponse> {
    if (isTauriRuntime()) return callTauri('admin_unlock', { passphrase });
    if (passphrase !== sim.adminPassphrase) {
      throw new AcapIpcError({
        code: 'ADMIN_INVALID_PASSPHRASE',
        message: `Credencial de Administrador inválida (em modo simulação browser use "${sim.adminPassphrase}").`,
      });
    }
    const now = new Date();
    const expires = new Date(now.getTime() + 30 * 60 * 1000);
    sim.adminToken = `sim_admin_${randomHex(16)}`;
    sim.status.admin_unlocked = true;
    return {
      admin_token: sim.adminToken,
      unlocked_at: now.toISOString(),
      expires_at: expires.toISOString(),
    };
  },

  async adminLock(): Promise<null> {
    if (isTauriRuntime()) return callTauri('admin_lock');
    sim.adminToken = null;
    sim.status.admin_unlocked = false;
    return null;
  },

  async estimateCborBudget(input: EstimateCborBudgetInput): Promise<CborBudgetDto> {
    if (isTauriRuntime()) return callTauri('estimate_cbor_budget', { input });
    const tpl = input.template_id
      ? sim.templates.find((t) => t.template_id === input.template_id) ?? null
      : null;
    return estimateLiveCborBudgetLocal(
      tpl,
      input.raw_fields,
      input.include_device_uuid,
      sim.status.device_uuid,
    );
  },

  async estimateTemplateWorstCaseCbor(
    template: DocumentTemplate,
    reserve_device_uuid: boolean,
  ): Promise<CborBudgetDto> {
    if (isTauriRuntime()) {
      return callTauri('estimate_template_worst_case_cbor', { template, reserve_device_uuid });
    }
    return estimateTemplateWorstCaseLocal(template, reserve_device_uuid);
  },

  async detectPageQrs(pdf_base64: string, page_num: number): Promise<DetectPageQrsResponse> {
    if (isTauriRuntime()) return callTauri('detect_page_qrs', { pdf_base64, page_num });
    const qrs = buildSimDetectedQrs(pdf_base64, page_num);
    const agt = qrs.find((q) => q.is_agt_candidate);
    return {
      page: page_num,
      qrs,
      agt_portal_url: agt ? agt.content : null,
    };
  },

  async previewQrStamp(input: PreviewQrStampInput): Promise<PreviewQrStampResponse> {
    if (isTauriRuntime()) return callTauri('preview_qr_stamp', { input });
    const pageNum =
      input.placement.page_selection.mode === 'page_number'
        ? input.placement.page_selection.page
        : 1;
    const detectedQrs = buildSimDetectedQrs(input.sample_pdf_base64, pageNum);
    const agt = detectedQrs.find((q) => q.is_agt_candidate);

    const rect = resolveStampRectMm(input.placement, input.style.caption_mode, 210, 297);
    const hit = checkQrCollisionMm(rect, detectedQrs);

    const optical = computeSimOpticalReport(
      input.placement.size_mm,
      input.include_logo && input.style.use_company_logo,
      input.style.logo_area_ratio,
      Boolean(input.template_id),
    );

    const qrPng = await renderSyntheticQrPngBase64(
      `preview-${input.placement.size_mm}-${input.style.caption_mode}`,
      input.include_logo && input.style.use_company_logo,
      input.style.logo_area_ratio,
      sim.profile?.center_logo?.png_base64 ?? null,
    );

    if (!optical.ok) {
      return {
        passed: false,
        qr_png_base64: qrPng,
        short_code: 'ACAP-9F86-D081',
        report: null,
        detected_qrs: detectedQrs,
        agt_portal_url: agt?.content ?? null,
        collision_detected: Boolean(hit),
        collision_page: hit?.page ?? null,
        collision_bbox_mm: hit?.bbox_mm ?? null,
        error_code: optical.code,
        error_message: optical.message,
        recommended_size_mm: optical.recommended,
        actual_module_size_mm: optical.actualMod || null,
      };
    }

    if (hit) {
      return {
        passed: false,
        qr_png_base64: qrPng,
        short_code: 'ACAP-9F86-D081',
        report: optical.report,
        detected_qrs: detectedQrs,
        agt_portal_url: agt?.content ?? null,
        collision_detected: true,
        collision_page: hit.page,
        collision_bbox_mm: hit.bbox_mm,
        error_code: 'QR_COLLISION_WITH_EXISTING_CODE',
        error_message: `Colisão detetada com QR fiscal AGT na página ${hit.page} (margem obrigatória de 4.0 mm violada).`,
        recommended_size_mm: optical.report.recommended_size_mm,
        actual_module_size_mm: optical.report.module_size_mm,
      };
    }

    return {
      passed: true,
      qr_png_base64: qrPng,
      short_code: 'ACAP-9F86-D081',
      report: optical.report,
      detected_qrs: detectedQrs,
      agt_portal_url: agt?.content ?? null,
      collision_detected: false,
      collision_page: null,
      collision_bbox_mm: null,
      error_code: null,
      error_message: null,
      recommended_size_mm: optical.report.recommended_size_mm,
      actual_module_size_mm: optical.report.module_size_mm,
    };
  },

  async signDocument(input: SignDocumentInput): Promise<SignDocumentResult> {
    if (isTauriRuntime()) return callTauri('sign_document', { input });

    const expectedPass = sim.keyPassphrases.get(input.author_kid);
    if (!expectedPass) {
      throw new AcapIpcError({
        code: 'VAULT_KEY_NOT_FOUND',
        message: `Chave "${input.author_kid}" não encontrada no cofre local.`,
      });
    }
    if (input.passphrase !== expectedPass) {
      throw new AcapIpcError({
        code: 'VAULT_DECRYPT_FAILED',
        message: `Falha ao decifrar chave no cofre Argon2id+ChaCha20-Poly1305 (em simulação use "${expectedPass}").`,
      });
    }

    const mandate = sim.status.mandates.find((m) => m.mandate_id === input.mandate_id);
    if (!mandate) {
      throw new AcapIpcError({
        code: 'INVALID_MANDATE',
        message: `Mandato "${input.mandate_id}" não encontrado.`,
      });
    }

    const tpl = input.template_id
      ? sim.templates.find((t) => t.template_id === input.template_id) ?? null
      : null;

    const budget = estimateLiveCborBudgetLocal(
      tpl,
      input.raw_fields,
      input.include_device_uuid ?? true,
      sim.status.device_uuid,
    );
    if (!budget.within_budget) {
      throw new AcapIpcError({
        code: 'CRITICAL_FIELDS_TOO_LARGE',
        message: `critical_fields excede 256 bytes CBOR (${budget.bytes} B / ${MAX_CRITICAL_FIELDS_CBOR_BYTES} B).`,
        details: { actual: budget.bytes, max: MAX_CRITICAL_FIELDS_CBOR_BYTES },
      });
    }
    if (budget.validation_errors.length > 0) {
      throw new AcapIpcError({
        code: 'TEMPLATE_VALIDATION',
        message: budget.validation_errors[0],
      });
    }

    const detectedQrs =
      input.detect_agt_qr !== false ? buildSimDetectedQrs(input.pdf_base64, 1) : [];
    const agt = detectedQrs.find((q) => q.is_agt_candidate);

    let opticalReport: OpticalReadabilityReport | null = null;
    let printPdfBase64: string | null = null;
    let qrPngBase64: string | null = null;

    if (input.include_visible_qr) {
      const placement = input.qr_placement ?? tpl?.qr_placement ?? {
        page_selection: { mode: 'first' as const },
        anchor: 'top_center' as const,
        x_mm: null,
        y_mm: null,
        size_mm: 26,
      };
      const style = input.qr_visual_style ?? tpl?.qr_visual_style ?? {
        caption_mode: 'compact_code' as const,
        use_company_logo: true,
        logo_area_ratio: 0.14,
        border: false,
      };

      if (input.prevent_qr_collision !== false) {
        const rect = resolveStampRectMm(placement, style.caption_mode, 210, 297);
        const hit = checkQrCollisionMm(rect, detectedQrs);
        if (hit) {
          throw new AcapIpcError({
            code: 'QR_COLLISION_WITH_EXISTING_CODE',
            message: `Bloqueado por guarda anti-colisão AGT (+4 mm) na página ${hit.page}. Reposicione o selo ACAP.`,
            details: { page: hit.page, existing_bbox_mm: hit.bbox_mm },
          });
        }
      }

      const optical = computeSimOpticalReport(
        placement.size_mm,
        style.use_company_logo,
        style.logo_area_ratio,
        Object.keys(budget.canonical_fields).length > 0,
      );
      if (!optical.ok) {
        throw new AcapIpcError({
          code: optical.code,
          message: optical.message,
          details: {
            actual_mm: optical.actualMod,
            min_mm: MIN_MODULE_SIZE_MM,
            recommended_size_mm: optical.recommended,
          },
        });
      }
      opticalReport = optical.report;
      printPdfBase64 = input.pdf_base64;
      qrPngBase64 = await renderSyntheticQrPngBase64(
        `signed-${Date.now()}`,
        style.use_company_logo,
        style.logo_area_ratio,
        sim.profile?.center_logo?.png_base64 ?? null,
      );
    }

    const pdfBytes = base64ToBytes(input.pdf_base64);
    const envelopeSha256 = await sha256Hex(pdfBytes);
    const shortCode = makeShortCodeFromHex(envelopeSha256);
    const signedAt = new Date().toISOString();

    const record: SimSignedEntry = {
      envelope_sha256: envelopeSha256,
      short_code: shortCode,
      signed_at: signedAt,
      mandate,
      critical_fields: { ...budget.canonical_fields },
      agt_portal_url: agt?.content ?? null,
      company_profile: sim.profile ? structuredClone(sim.profile) : null,
      include_visible_qr: input.include_visible_qr,
    };
    sim.signedRegistry.set(envelopeSha256, record);
    sim.lastSigned = record;
    sim.status.records_count += 1;

    return {
      signed_pdf_base64: input.pdf_base64,
      print_pdf_base64: printPdfBase64,
      qr_png_base64: qrPngBase64,
      envelope_sha256: envelopeSha256,
      short_code: shortCode,
      signed_at: signedAt,
      critical_fields_cbor_bytes: budget.bytes,
      trust_data: sim.status.trust_data!,
      clock_status: 'OK',
      advisories: agt
        ? [
            {
              code: 'AGT_FISCAL_QR_LINKED',
              severity: 'INFO',
              message:
                'Código QR fiscal AGT detetado e preservado intacto; URL oficial registado em context_claims.fiscal_links.agt_portal_url.',
            },
          ]
        : [],
      optical_report: opticalReport,
      agt_portal_url: agt?.content ?? null,
    };
  },

  async exportPrintFromSigned(input: ExportPrintInput): Promise<ExportPrintResult> {
    if (isTauriRuntime()) return callTauri('export_print_from_signed', { input });

    const detectedQrs = buildSimDetectedQrs(input.signed_pdf_base64, 1);
    if (input.prevent_qr_collision !== false) {
      const rect = resolveStampRectMm(input.placement, input.style.caption_mode, 210, 297);
      const hit = checkQrCollisionMm(rect, detectedQrs);
      if (hit) {
        throw new AcapIpcError({
          code: 'QR_COLLISION_WITH_EXISTING_CODE',
          message: `Colisão com QR fiscal AGT (+4 mm) na página ${hit.page}. Reposicione antes de exportar.`,
          details: { page: hit.page, existing_bbox_mm: hit.bbox_mm },
        });
      }
    }

    const optical = computeSimOpticalReport(
      input.placement.size_mm,
      input.use_company_logo && input.style.use_company_logo,
      input.style.logo_area_ratio,
      true,
    );
    if (!optical.ok) {
      throw new AcapIpcError({
        code: optical.code,
        message: optical.message,
        details: {
          actual_mm: optical.actualMod,
          min_mm: MIN_MODULE_SIZE_MM,
          recommended_size_mm: optical.recommended,
        },
      });
    }

    const hash = await sha256Hex(base64ToBytes(input.signed_pdf_base64));
    const shortCode = sim.lastSigned?.short_code ?? makeShortCodeFromHex(hash);
    const qrPng = await renderSyntheticQrPngBase64(
      `export-${shortCode}`,
      input.use_company_logo && input.style.use_company_logo,
      input.style.logo_area_ratio,
      sim.profile?.center_logo?.png_base64 ?? null,
    );

    return {
      print_pdf_base64: input.signed_pdf_base64,
      qr_png_base64: qrPng,
      short_code: shortCode,
      qr_version: optical.report.qr_version,
      optical_report: optical.report,
    };
  },

  async verifyArtifact(input: VerifyArtifactInput): Promise<DesktopVerifyResponse> {
    if (isTauriRuntime()) {
      return callTauri('verify_artifact', {
        input: {
          input_base64: input.input_base64,
          expected_context: input.expected_context ?? {},
        },
      });
    }

    const bytes = base64ToBytes(input.input_base64);
    const isPdf =
      bytes.length >= 5 &&
      bytes[0] === 0x25 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x44 &&
      bytes[3] === 0x46;
    const isPng =
      bytes.length >= 4 &&
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47;
    const isJpeg = bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;

    const digest = await sha256Hex(bytes);
    const matched = sim.signedRegistry.get(digest) ?? sim.lastSigned;
    const nowIso = new Date().toISOString();

    const defaultFields: Record<string, unknown> = matched?.critical_fields ?? {
      doc_no: 'FT 2026/00142',
      total: '500000.00 AOA',
      data_doc: '2026-11-26',
      estado: 'Emitida',
      capture_device_uuid: sim.status.device_uuid,
    };
    const mandate = matched?.mandate ?? sim.status.mandates[0];
    const org = sim.status.legal_identity ?? {
      org_id: DEMO_ORG_ID,
      org_name: 'Hangalo Tecnologias, Lda',
      tax_id: '5412093104',
    };
    const profile = matched?.company_profile ?? sim.profile;
    const agtUrl = matched?.agt_portal_url ?? SAMPLE_AGT_PORTAL_URL;
    const shortCode = matched?.short_code ?? makeShortCodeFromHex(digest);
    const envHash = matched?.envelope_sha256 ?? digest;

    if (!isPdf && !isPng && !isJpeg) {
      return {
        verification: {
          status: 'INVALID',
          is_valid: false,
          source: {
            origin: 'digital_file',
            channel: 'jumbf_pdf',
            decode_confidence: 0,
            index_resolved: false,
          },
          advisories: [
            {
              code: 'UNSUPPORTED_ARTIFACT_FORMAT',
              severity: 'ERROR',
              message: 'Formato não reconhecido. Carregue um PDF assinado (.signed.pdf) ou fotografia/digitalização PNG/JPEG.',
            },
          ],
          checks: {
            integrity: {
              passed: false,
              coverage_exhaustive: false,
              computed_hash: digest,
              envelope_hash: null,
            },
            author_signature: { passed: false, signer_id: null, signer_kid: null },
            corporate_authority: {
              passed: false,
              organization_id: null,
              organization_name: null,
              mandate_id: null,
            },
            mandate_compliance: {
              passed: false,
              expired: false,
              revoked: false,
              context_divergences: ['Envelope ACAP ausente ou formato poliglota rejeitado'],
            },
            format_consistency: {
              passed: false,
              declared: 'application/pdf',
              detected: 'application/octet-stream',
            },
          },
          trust_data: sim.status.trust_data!,
          envelope: null,
          audit_trail: {
            verified_at: nowIso,
            engine_version: '0.1.0-sim',
            clock_status: 'OK',
          },
        },
        legal_identity: null,
        declared_company_profile: null,
        agt_portal_url: null,
        trust_floor: sim.status.trust_floor,
      };
    }

    const origin = isPdf ? 'digital_file' : 'printed_scan';
    const channel = isPdf ? 'jumbf_pdf' : 'qr_code';

    return {
      verification: {
        status: 'VALID',
        is_valid: true,
        source: {
          origin,
          channel,
          decode_confidence: 1.0,
          index_resolved: true,
        },
        advisories: isPdf
          ? []
          : [
              {
                code: 'PRINTED_VISUAL_CONFIRMATION_REQUIRED',
                severity: 'INFO',
                message:
                  'Verificação ótica (QR AC1:) resolvida na GenerationStore LAN. Confirme visualmente os campos críticos abaixo contra o papel físico (proteção anti-transplante).',
              },
            ],
        checks: {
          integrity: {
            passed: true,
            coverage_exhaustive: true,
            computed_hash: envHash,
            envelope_hash: envHash,
          },
          author_signature: {
            passed: true,
            signer_id: mandate.author_id,
            signer_kid: mandate.author_public_key_kid,
          },
          corporate_authority: {
            passed: true,
            organization_id: org.org_id,
            organization_name: org.org_name,
            mandate_id: mandate.mandate_id,
          },
          mandate_compliance: {
            passed: true,
            expired: false,
            revoked: false,
            context_divergences: [],
          },
          format_consistency: {
            passed: true,
            declared: 'application/pdf',
            detected: isPdf ? 'application/pdf' : isPng ? 'image/png' : 'image/jpeg',
          },
        },
        trust_data: sim.status.trust_data!,
        envelope: {
          mandate: {
            mandate_id: mandate.mandate_id,
            org_id: mandate.org_id,
            author_id: mandate.author_id,
            author_public_key_kid: mandate.author_public_key_kid,
            role: mandate.role,
            issued_at: mandate.issued_at,
            expires_at: mandate.expires_at,
            scope: mandate.scope,
          },
          attestation: {
            version: '1.0',
            mandate_id: mandate.mandate_id,
            document: {
              declared_format: 'application/pdf',
              hash_algorithm: 'sha-256',
              coverage_index: [
                { offset: 0, length: Math.max(256, bytes.length - 128) },
                { offset: Math.max(256, bytes.length - 64), length: 64 },
              ],
              content_hash: envHash,
            },
            context_claims: {
              environmental_snapshot: {
                signed_at: matched?.signed_at ?? nowIso,
                capture_device_uuid: sim.status.device_uuid,
              },
              fiscal_links: agtUrl ? { agt_portal_url: agtUrl } : undefined,
            },
            predecessor_manifest_hash: null,
          },
          print_projection: {
            org_id: org.org_id,
            org_name: org.org_name,
            author_id: mandate.author_id,
            author_role: mandate.role,
            mandate_id: mandate.mandate_id,
            author_public_key_kid: mandate.author_public_key_kid,
            issued_at: matched?.signed_at ?? nowIso,
            envelope_sha256: envHash,
            index_timestamp: matched?.signed_at ?? nowIso,
            critical_fields: defaultFields,
          },
          envelope_sha256: envHash,
          short_code: shortCode,
        },
        audit_trail: {
          verified_at: nowIso,
          engine_version: '0.1.0-sim',
          clock_status: 'OK',
        },
      },
      legal_identity: org,
      declared_company_profile: profile
        ? {
            trade_name: profile.trade_name ?? null,
            branch_name: profile.branch_name ?? null,
            contacts: profile.contacts ?? null,
            center_logo_sha256: profile.center_logo?.sha256_hex ?? null,
          }
        : null,
      agt_portal_url: agtUrl,
      trust_floor: sim.status.trust_floor,
    };
  },

  async listTemplates(): Promise<DocumentTemplate[]> {
    if (isTauriRuntime()) return callTauri('list_templates');
    return structuredClone(sim.templates);
  },

  async exportTemplateJson(template_id: string): Promise<string> {
    if (isTauriRuntime()) return callTauri('export_template_json', { template_id });
    const tpl = sim.templates.find((t) => t.template_id === template_id);
    if (!tpl) {
      throw new AcapIpcError({
        code: 'NOT_FOUND',
        message: `Template "${template_id}" não encontrado.`,
      });
    }
    return JSON.stringify(tpl, null, 2);
  },

  async getCompanyProfile(): Promise<CompanyProfile | null> {
    if (isTauriRuntime()) return callTauri('get_company_profile');
    return sim.profile ? structuredClone(sim.profile) : null;
  },

  async saveTemplate(
    admin_token: string,
    template: DocumentTemplate,
  ): Promise<SaveTemplateResponse> {
    if (isTauriRuntime()) return callTauri('save_template', { admin_token, template });
    assertSimAdmin(admin_token);
    const budget = estimateTemplateWorstCaseLocal(template, true);
    if (budget.validation_errors.length > 0) {
      throw new AcapIpcError({
        code: budget.within_budget ? 'TEMPLATE_VALIDATION' : 'CRITICAL_FIELDS_TOO_LARGE',
        message: budget.validation_errors[0],
      });
    }

    let opticalReport: OpticalReadabilityReport | null = null;
    if (template.include_visible_qr) {
      const optical = computeSimOpticalReport(
        template.qr_placement.size_mm,
        template.qr_visual_style.use_company_logo,
        template.qr_visual_style.logo_area_ratio,
        template.critical_fields.length > 0,
      );
      if (!optical.ok) {
        throw new AcapIpcError({
          code: optical.code,
          message: optical.message,
          details: {
            actual_mm: optical.actualMod,
            min_mm: MIN_MODULE_SIZE_MM,
            recommended_size_mm: optical.recommended,
          },
        });
      }
      opticalReport = optical.report;
    }

    const updated: DocumentTemplate = {
      ...structuredClone(template),
      updated_at: new Date().toISOString(),
    };
    const idx = sim.templates.findIndex((t) => t.template_id === updated.template_id);
    if (idx >= 0) sim.templates[idx] = updated;
    else sim.templates.push(updated);
    sim.status.templates_count = sim.templates.length;

    return {
      template: structuredClone(updated),
      optical_report: opticalReport,
      worst_case_cbor_bytes: budget.bytes,
    };
  },

  async deleteTemplate(admin_token: string, template_id: string): Promise<null> {
    if (isTauriRuntime()) return callTauri('delete_template', { admin_token, template_id });
    assertSimAdmin(admin_token);
    sim.templates = sim.templates.filter((t) => t.template_id !== template_id);
    sim.status.templates_count = sim.templates.length;
    return null;
  },

  async importTemplateJson(
    admin_token: string,
    template_json: string,
  ): Promise<SaveTemplateResponse> {
    if (isTauriRuntime()) {
      return callTauri('import_template_json', { admin_token, template_json });
    }
    assertSimAdmin(admin_token);
    let parsed: DocumentTemplate;
    try {
      parsed = JSON.parse(template_json) as DocumentTemplate;
    } catch (e) {
      throw new AcapIpcError({
        code: 'TEMPLATE_VALIDATION',
        message: `JSON .acap-tpl inválido: ${e instanceof Error ? e.message : String(e)}`,
      });
    }
    if (sim.status.local_org_id && parsed.org_id !== sim.status.local_org_id) {
      throw new AcapIpcError({
        code: 'TEMPLATE_VALIDATION',
        message: `Template rejeitado: org_id "${parsed.org_id}" não coincide com a organização local "${sim.status.local_org_id}".`,
      });
    }
    return this.saveTemplate(admin_token, parsed);
  },

  async saveCompanyProfile(
    admin_token: string,
    profile: CompanyProfile,
  ): Promise<CompanyProfile> {
    if (isTauriRuntime()) return callTauri('save_company_profile', { admin_token, profile });
    assertSimAdmin(admin_token);
    if (sim.status.local_org_id && profile.org_id !== sim.status.local_org_id) {
      throw new AcapIpcError({
        code: 'TEMPLATE_VALIDATION',
        message: 'Violação de fronteira de identidade: org_id do CompanyProfile deve coincidir com o .acap-tb.',
      });
    }
    if (profile.default_qr_style.logo_area_ratio > MAX_LOGO_AREA_RATIO + 1e-9) {
      throw new AcapIpcError({
        code: 'QR_LOGO_AREA_TOO_LARGE',
        message: 'O rácio do logótipo central não pode ultrapassar 16% (v1.6 §5.2).',
      });
    }
    sim.profile = {
      ...structuredClone(profile),
      updated_at: new Date().toISOString(),
    };
    sim.status.company_profile_configured = true;
    return structuredClone(sim.profile);
  },

  async uploadCompanyLogo(
    admin_token: string,
    image_base64: string,
    logo_area_ratio: number,
  ): Promise<CompanyLogo> {
    if (isTauriRuntime()) {
      return callTauri('upload_company_logo', {
        admin_token,
        image_base64,
        logo_area_ratio,
      });
    }
    assertSimAdmin(admin_token);
    if (logo_area_ratio > MAX_LOGO_AREA_RATIO + 1e-9) {
      throw new AcapIpcError({
        code: 'QR_LOGO_AREA_TOO_LARGE',
        message: 'Rácio de logótipo superior ao máximo permitido (16%).',
      });
    }
    const rawBytes = base64ToBytes(image_base64);
    if (rawBytes.length > MAX_COMPANY_LOGO_PNG_BYTES * 8) {
      throw new AcapIpcError({
        code: 'INVALID_INPUT',
        message: 'Imagem demasiado grande; utilize um logótipo compacto até 256×256 px.',
      });
    }
    // Normalize onto opaque white PNG <= 32 KiB in browser canvas when possible
    let finalB64 = image_base64;
    if (typeof document !== 'undefined') {
      finalB64 = await new Promise<string>((resolve) => {
        const img = new Image();
        img.onload = () => {
          const maxDim = 160;
          const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
          const w = Math.max(1, Math.round(img.width * scale));
          const h = Math.max(1, Math.round(img.height * scale));
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext('2d');
          if (!ctx) return resolve(image_base64);
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          const pngUrl = canvas.toDataURL('image/png');
          resolve(pngUrl.replace(/^data:image\/png;base64,/, ''));
        };
        img.onerror = () => resolve(image_base64);
        img.src = `data:image/png;base64,${image_base64}`;
      });
    }
    const finalBytes = base64ToBytes(finalB64);
    if (finalBytes.length > MAX_COMPANY_LOGO_PNG_BYTES) {
      throw new AcapIpcError({
        code: 'TEMPLATE_VALIDATION',
        message: `Logótipo normalizado (${finalBytes.length} B) excede o teto de 32 KiB (32 768 B).`,
      });
    }
    const digest = await sha256Hex(finalBytes);
    const logo: CompanyLogo = {
      mime_type: 'image/png',
      png_base64: finalB64,
      sha256_hex: digest,
    };
    if (sim.profile) {
      sim.profile.center_logo = logo;
      sim.profile.updated_at = new Date().toISOString();
    }
    return logo;
  },

  async generateSampleAgtInvoice(): Promise<string> {
    if (isTauriRuntime()) return callTauri('generate_sample_agt_invoice');
    return bytesToBase64(generateSampleDsFactoInvoicePdf());
  },
};
