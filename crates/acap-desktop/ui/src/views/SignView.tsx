import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileCheck2,
  FileSignature,
  FileUp,
  KeyRound,
  Plus,
  Printer,
  QrCode,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { acapBridge } from '../api/acapBridge';
import {
  AcapIpcError,
  type CborBudgetDto,
  type CompanyProfile,
  type DetectedPageQr,
  type DocumentTemplate,
  type ExportPrintResult,
  type PreviewQrStampResponse,
  type QrAnchor,
  type QrCaptionMode,
  type QrPlacement,
  type QrVisualStyle,
  type SignDocumentResult,
  type WorkspaceStatusDto,
} from '../api/types';
import { CborBudgetBar } from '../components/CborBudgetBar';
import { PdfQrCanvas } from '../components/PdfQrCanvas';
import { SignConfirmDialog } from '../components/SignConfirmDialog';
import { buildSignReview } from '../utils/signReview';
import {
  base64ToBytes,
  bytesToBase64,
  downloadBase64,
  fileToUint8Array,
} from '../utils/base64';
import {
  estimateLiveCborBudgetLocal,
  MAX_LOGO_AREA_RATIO,
} from '../utils/cborBudget';
import {
  formatBytes,
  formatShortHex,
  formatUtcDateTime,
  stripPdfExtension,
} from '../utils/formatters';

interface AdHocFieldRow {
  id: string;
  key: string;
  value: string;
}

export interface SignViewProps {
  workspace: WorkspaceStatusDto;
  templates: DocumentTemplate[];
  companyProfile: CompanyProfile | null;
  onWorkspaceChanged: () => void;
}

const DEFAULT_PLACEMENT: QrPlacement = {
  page_selection: { mode: 'first' },
  anchor: 'top_center',
  x_mm: null,
  y_mm: null,
  size_mm: 26,
};

const DEFAULT_STYLE: QrVisualStyle = {
  caption_mode: 'compact_code',
  use_company_logo: false,
  logo_area_ratio: 0.14,
  border: false,
};

export const SignView: React.FC<SignViewProps> = ({
  workspace,
  templates,
  companyProfile,
  onWorkspaceChanged,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const exportSignedInputRef = useRef<HTMLInputElement | null>(null);

  const [pdfFileName, setPdfFileName] = useState<string | null>(null);
  const [pdfBytes, setPdfBytes] = useState<Uint8Array | null>(null);
  const [pdfBase64, setPdfBase64] = useState<string | null>(null);
  const [isDraggingFile, setIsDraggingFile] = useState(false);

  const [selectedTemplateId, setSelectedTemplateId] = useState<string>('');
  const [templateValues, setTemplateValues] = useState<Record<string, string>>({});
  const [adHocRows, setAdHocRows] = useState<AdHocFieldRow[]>([
    { id: 'r1', key: 'doc_ref', value: '' },
  ]);

  // ACAP v1.6 §6.2: strictly false by default!
  const [includeVisibleQr, setIncludeVisibleQr] = useState<boolean>(false);
  const [detectAgtQr, setDetectAgtQr] = useState<boolean>(true);
  const [includeDeviceUuid, setIncludeDeviceUuid] = useState<boolean>(true);

  const [placement, setPlacement] = useState<QrPlacement>(DEFAULT_PLACEMENT);
  const [style, setStyle] = useState<QrVisualStyle>(DEFAULT_STYLE);
  const [previewPage, setPreviewPage] = useState<number>(1);
  const [detectedQrs, setDetectedQrs] = useState<DetectedPageQr[]>([]);
  const [agtPortalUrl, setAgtPortalUrl] = useState<string | null>(null);
  const [qrPreview, setQrPreview] = useState<PreviewQrStampResponse | null>(null);
  const [collidedQr, setCollidedQr] = useState<DetectedPageQr | null>(null);

  const [authorKid, setAuthorKid] = useState<string>(workspace.vault_keys[0]?.kid ?? '');
  const [mandateId, setMandateId] = useState<string>(workspace.mandates[0]?.mandate_id ?? '');
  const [passphrase, setPassphrase] = useState<string>('');

  const [cborBudget, setCborBudget] = useState<CborBudgetDto>({
    bytes: 1,
    max_bytes: 256,
    within_budget: true,
    validation_errors: [],
    canonical_fields: {},
  });

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [signing, setSigning] = useState(false);
  const [signError, setSignError] = useState<string | null>(null);
  const [signResult, setSignResult] = useState<SignDocumentResult | null>(null);

  // Zero-key derivative print export from an already-signed PDF
  const [showZeroKeyExport, setShowZeroKeyExport] = useState(false);
  const [exportSignedB64, setExportSignedB64] = useState<string | null>(null);
  const [exportSignedName, setExportSignedName] = useState<string | null>(null);
  const [exportingPrint, setExportingPrint] = useState(false);
  const [exportResult, setExportResult] = useState<ExportPrintResult | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const selectedTemplate = useMemo(
    () => templates.find((t) => t.template_id === selectedTemplateId) ?? null,
    [templates, selectedTemplateId],
  );

  // Sync default vault key & mandate when workspace reloads
  useEffect(() => {
    if (!authorKid && workspace.vault_keys.length > 0) {
      setAuthorKid(workspace.vault_keys[0].kid);
    }
    if (!mandateId && workspace.mandates.length > 0) {
      setMandateId(workspace.mandates[0].mandate_id);
    }
  }, [workspace.vault_keys, workspace.mandates, authorKid, mandateId]);

  // Auto-select matching mandate when author key changes
  useEffect(() => {
    if (!authorKid) return;
    const match = workspace.mandates.find(
      (m) => m.author_public_key_kid === authorKid && !m.is_expired && !m.is_revoked,
    );
    if (match) setMandateId(match.mandate_id);
  }, [authorKid, workspace.mandates]);

  const handleTemplateSelect = (nextId: string) => {
    setSelectedTemplateId(nextId);
    setSignResult(null);
    setSignError(null);

    if (!nextId) {
      // Ad-Hoc mode: reset explicit visible QR strictly to false (v1.6 §6.2)
      setIncludeVisibleQr(false);
      setPlacement(DEFAULT_PLACEMENT);
      setStyle({
        caption_mode: companyProfile?.default_qr_style.caption_mode ?? 'compact_code',
        use_company_logo: companyProfile?.default_qr_style.use_company_logo ?? false,
        logo_area_ratio: companyProfile?.default_qr_style.logo_area_ratio ?? 0.14,
        border: false,
      });
      return;
    }

    const tpl = templates.find((t) => t.template_id === nextId);
    if (!tpl) return;

    const defaults: Record<string, string> = {};
    for (const f of tpl.critical_fields) {
      defaults[f.key] = f.default_value ?? (f.field_type === 'enum' ? f.options?.[0] ?? '' : '');
    }
    setTemplateValues(defaults);
    setIncludeVisibleQr(tpl.include_visible_qr);
    setDetectAgtQr(tpl.detect_agt_qr);
    setPlacement(structuredClone(tpl.qr_placement));
    setStyle(structuredClone(tpl.qr_visual_style));
  };

  const rawFields = useMemo<Record<string, string>>(() => {
    if (selectedTemplate) {
      return templateValues;
    }
    const out: Record<string, string> = {};
    for (const row of adHocRows) {
      const k = row.key.trim();
      if (k) out[k] = row.value;
    }
    return out;
  }, [selectedTemplate, templateValues, adHocRows]);

  // Live CBOR budget calculation (instant local + debounced authoritative IPC check)
  useEffect(() => {
    const local = estimateLiveCborBudgetLocal(
      selectedTemplate,
      rawFields,
      includeDeviceUuid,
      workspace.device_uuid,
    );
    setCborBudget(local);

    const timer = window.setTimeout(() => {
      void acapBridge
        .estimateCborBudget({
          template_id: selectedTemplate?.template_id ?? null,
          raw_fields: rawFields,
          include_device_uuid: includeDeviceUuid,
        })
        .then((res) => setCborBudget(res))
        .catch(() => {
          // keep local estimate if IPC unavailable
        });
    }, 180);

    return () => window.clearTimeout(timer);
  }, [selectedTemplate, rawFields, includeDeviceUuid, workspace.device_uuid]);

  // Detect pre-existing AGT QRs whenever PDF or preview page changes
  useEffect(() => {
    if (!pdfBase64) {
      setDetectedQrs([]);
      setAgtPortalUrl(null);
      return;
    }
    let cancelled = false;
    void acapBridge
      .detectPageQrs(pdfBase64, previewPage)
      .then((res) => {
        if (!cancelled) {
          setDetectedQrs(res.qrs);
          setAgtPortalUrl(res.agt_portal_url);
        }
      })
      .catch(() => {
        if (!cancelled) setDetectedQrs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [pdfBase64, previewPage]);

  // Live Pre-Flight QR Stamp preview when includeVisibleQr is enabled
  useEffect(() => {
    if (!includeVisibleQr) {
      setQrPreview(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void acapBridge
        .previewQrStamp({
          sample_pdf_base64: pdfBase64,
          placement,
          style,
          include_logo: style.use_company_logo,
          template_id: selectedTemplate?.template_id ?? null,
        })
        .then((res) => {
          if (!cancelled) {
            setQrPreview(res);
            if (res.detected_qrs.length > 0) setDetectedQrs(res.detected_qrs);
            if (res.agt_portal_url) setAgtPortalUrl(res.agt_portal_url);
          }
        })
        .catch(() => {
          // ignore transient preview error
        });
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [includeVisibleQr, pdfBase64, placement, style, selectedTemplate?.template_id]);

  const loadPdfFile = useCallback(async (file: File) => {
    setSignError(null);
    setSignResult(null);
    const bytes = await fileToUint8Array(file);
    setPdfBytes(bytes);
    setPdfBase64(bytesToBase64(bytes));
    setPdfFileName(file.name);
    setPreviewPage(1);
  }, []);

  const handleLoadSampleInvoice = async () => {
    setSignError(null);
    setSignResult(null);
    try {
      const b64 = await acapBridge.generateSampleAgtInvoice();
      const bytes = base64ToBytes(b64);
      setPdfBytes(bytes);
      setPdfBase64(b64);
      setPdfFileName('FT_2026_00142_DSFacto.pdf');
      setPreviewPage(1);
    } catch (err) {
      setSignError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDropPdf = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDraggingFile(false);
    const file = e.dataTransfer.files?.[0];
    if (file) await loadPdfFile(file);
  };

  const handleQuickAnchor = (anchor: QrAnchor) => {
    setPlacement((prev) => ({
      ...prev,
      anchor,
      x_mm: anchor === 'custom_xy' ? prev.x_mm ?? 93 : null,
      y_mm: anchor === 'custom_xy' ? prev.y_mm ?? 12 : null,
    }));
  };

  const review = buildSignReview({
    hasPdf: Boolean(pdfBase64),
    authorKid,
    mandateId,
    passphrase,
    cborBudget,
    includeVisibleQr,
    collidedQr: Boolean(collidedQr),
    qrPreviewPassed: qrPreview ? qrPreview.passed : null,
    templateName: selectedTemplate?.name ?? null,
    criticalFieldCount: Object.keys(rawFields).length,
    cborBytes: cborBudget.bytes,
    cborMaxBytes: cborBudget.max_bytes,
    placement,
  });
  const canSign = review.canSign && !signing;

  const handleSign = async () => {
    if (!pdfBase64) return;
    setSigning(true);
    setSignError(null);
    setSignResult(null);
    try {
      const res = await acapBridge.signDocument({
        pdf_base64: pdfBase64,
        author_kid: authorKid,
        passphrase,
        mandate_id: mandateId,
        template_id: selectedTemplate?.template_id ?? null,
        raw_fields: rawFields,
        include_visible_qr: includeVisibleQr,
        detect_agt_qr: detectAgtQr,
        include_device_uuid: includeDeviceUuid,
        qr_placement: includeVisibleQr ? placement : null,
        qr_visual_style: includeVisibleQr ? style : null,
        prevent_qr_collision: true,
      });
      setSignResult(res);
      setExportSignedB64(res.signed_pdf_base64);
      setExportSignedName(
        `${stripPdfExtension(pdfFileName ?? 'documento')}.signed.pdf`,
      );
      onWorkspaceChanged();
    } catch (err) {
      if (err instanceof AcapIpcError) {
        setSignError(`[${err.code}] ${err.message}`);
      } else {
        setSignError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSigning(false);
    }
  };

  const handleZeroKeyExport = async () => {
    if (!exportSignedB64) return;
    setExportingPrint(true);
    setExportError(null);
    setExportResult(null);
    try {
      const res = await acapBridge.exportPrintFromSigned({
        signed_pdf_base64: exportSignedB64,
        placement,
        style,
        use_company_logo: style.use_company_logo,
        prevent_qr_collision: true,
      });
      setExportResult(res);
    } catch (err) {
      if (err instanceof AcapIpcError) {
        setExportError(`[${err.code}] ${err.message}`);
      } else {
        setExportError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setExportingPrint(false);
    }
  };

  const baseFileStem = stripPdfExtension(pdfFileName ?? 'documento');

  return (
    <div className="page-container">
      {!workspace.trust_bundle_loaded && (
        <div className="banner banner-warn">
          <div className="banner-content">
            <AlertTriangle size={18} />
            <div>
              <strong>Base de Confiança (.acap-tb) não carregada.</strong> Importe o ficheiro{' '}
              <code>.acap-tb</code> no separador <strong>Perfil da Empresa &amp; Cofre</strong>{' '}
              antes de assinar documentos.
            </div>
          </div>
        </div>
      )}

      <div className="sign-layout">
        {/* CENTRE: document canvas (dominant) */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
          {/* 1. PDF Upload */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-header-title">
                  <FileUp size={16} />
                  Documento PDF de Origem
                </h2>
                <div className="card-header-sub">
                  O ficheiro original recebe atualização incremental JUMBF sem alteração visual
                  (v1.5 §2).
                </div>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleLoadSampleInvoice}
              >
                <Sparkles size={13} />
                Fatura Exemplo DS Facto
              </button>
            </div>
            <div className="card-body">
              <div
                className={`dropzone ${isDraggingFile ? 'dragging' : ''} ${
                  pdfBytes ? 'loaded' : ''
                }`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDraggingFile(true);
                }}
                onDragLeave={() => setIsDraggingFile(false)}
                onDrop={handleDropPdf}
                onClick={() => fileInputRef.current?.click()}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pdf,application/pdf"
                  style={{ display: 'none' }}
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (f) await loadPdfFile(f);
                    e.target.value = '';
                  }}
                />
                {pdfBytes ? (
                  <>
                    <FileCheck2 size={26} color="#059669" />
                    <div className="dropzone-title">{pdfFileName}</div>
                    <div className="dropzone-sub mono">
                      {formatBytes(pdfBytes.byteLength)} · Clique ou arraste outro PDF para
                      substituir
                    </div>
                  </>
                ) : (
                  <>
                    <FileUp size={26} color="#64748b" />
                    <div className="dropzone-title">
                      Arraste um ficheiro PDF para aqui ou clique para selecionar
                    </div>
                    <div className="dropzone-sub">
                      Apenas PDFs válidos (%PDF-1.x / %PDF-2.x) com proteção anti-poliglota
                    </div>
                  </>
                )}
              </div>

              {agtPortalUrl && (
                <div className="banner banner-info" style={{ fontSize: 12.5 }}>
                  <div className="banner-content">
                    <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div>
                      <strong>QR Fiscal AGT detetado na página 1:</strong> será preservado
                      intacto (zona protegida +4 mm) e o URL oficial será vinculado em{' '}
                      <code className="mono">context_claims.fiscal_links.agt_portal_url</code>.
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
          {signResult && (
            <div className="card card-verified">
              <div className="card-header">
                <h2 className="card-header-title" style={{ color: '#065f46' }}>
                  <CheckCircle2 size={18} color="#059669" />
                  Documento Assinado com Sucesso
                </h2>
                <span className="badge badge-valid mono">{signResult.short_code}</span>
              </div>
              <div className="card-body">
                <div className="kv-list">
                  <span className="kv-key">Envelope SHA-256</span>
                  <span className="kv-val mono">{formatShortHex(signResult.envelope_sha256, 16, 12)}</span>
                  <span className="kv-key">Carimbo Temporal</span>
                  <span className="kv-val mono">{formatUtcDateTime(signResult.signed_at)}</span>
                  <span className="kv-key">CBOR critical_fields</span>
                  <span className="kv-val mono">{signResult.critical_fields_cbor_bytes} / 256 B</span>
                  <span className="kv-key">Artefactos Gerados</span>
                  <span className="kv-val">
                    {signResult.print_pdf_base64
                      ? '.signed.pdf (Arquivo) + .print.pdf (Impressão) + .qr.png'
                      : 'Apenas .signed.pdf (Arquivo Digital — sem QR visível)'}
                  </span>
                </div>

                {signResult.optical_report && (
                  <div className="banner banner-valid" style={{ fontSize: 12 }}>
                    <span>
                      <strong>Pré-Voo Ótico PASS:</strong> QR v{signResult.optical_report.qr_version} ·{' '}
                      {signResult.optical_report.module_size_mm.toFixed(2)} mm/módulo (&ge; 0.28 mm) ·{' '}
                      {signResult.optical_report.simulated_300dpi_px} px @ 300 DPI · Round-trip{' '}
                      <code>rqrr</code> OK
                    </span>
                  </div>
                )}

                {signResult.agt_portal_url && (
                  <div className="banner banner-info" style={{ fontSize: 12.5 }}>
                    <div className="banner-content">
                      <span>
                        <strong>Portal Fiscal AGT vinculado:</strong> URL selado em{' '}
                        <code>context_claims</code>.
                      </span>
                    </div>
                    <a
                      href={signResult.agt_portal_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="btn btn-secondary btn-sm"
                    >
                      <ExternalLink size={13} />
                      Portal AGT
                    </a>
                  </div>
                )}

                <div className="btn-group">
                  <button
                    type="button"
                    className="btn btn-emerald"
                    onClick={() =>
                      downloadBase64(
                        signResult.signed_pdf_base64,
                        `${baseFileStem}.signed.pdf`,
                        'application/pdf',
                      )
                    }
                  >
                    <Download size={15} />
                    Guardar .signed.pdf
                  </button>

                  {signResult.print_pdf_base64 && (
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() =>
                        downloadBase64(
                          signResult.print_pdf_base64!,
                          `${baseFileStem}.print.pdf`,
                          'application/pdf',
                        )
                      }
                    >
                      <Printer size={15} />
                      Guardar .print.pdf
                    </button>
                  )}

                  {signResult.qr_png_base64 && (
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() =>
                        downloadBase64(
                          signResult.qr_png_base64!,
                          `${baseFileStem}.qr.png`,
                          'image/png',
                        )
                      }
                    >
                      <QrCode size={15} />
                      Guardar .qr.png
                    </button>
                  )}
                </div>

                {!signResult.print_pdf_base64 && (
                  <div className="field-hint">
                    Precisa de imprimir mais tarde? Clique em{' '}
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ marginLeft: 4 }}
                      onClick={() => {
                        setShowZeroKeyExport(true);
                        setExportSignedB64(signResult.signed_pdf_base64);
                        setExportSignedName(`${baseFileStem}.signed.pdf`);
                      }}
                    >
                      Exportar .print.pdf (Zero Chaves)
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}
          {/* QR Layout Panel: strictly collapsed while includeVisibleQr === false */}
          {includeVisibleQr ? (
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-header-title">
                    <QrCode size={16} />
                    Posicionamento do Selo QR (.print.pdf)
                  </h2>
                  <div className="card-header-sub">
                    Arraste o selo ACAP sobre a página ou escolha uma âncora rápida. Zonas AGT são
                    protegidas automaticamente (+4 mm).
                  </div>
                </div>
                {qrPreview && (
                  <span className={`badge ${qrPreview.passed ? 'badge-valid' : 'badge-invalid'}`}>
                    {qrPreview.passed
                      ? `PASS · ${qrPreview.report?.module_size_mm.toFixed(2)} mm/mód`
                      : `FAIL · ${qrPreview.error_code ?? 'ÓTICO'}`}
                  </span>
                )}
              </div>
              <div className="card-body">
                <div className="btn-group">
                  {(
                    [
                      ['top_center', 'Topo Central'],
                      ['top_left', 'Topo Esq.'],
                      ['top_right', 'Topo Dir.'],
                      ['bottom_right', 'Rodapé Dir.'],
                    ] as [QrAnchor, string][]
                  ).map(([anchor, label]) => (
                    <button
                      key={anchor}
                      type="button"
                      className={`btn btn-sm ${
                        placement.anchor === anchor ? 'btn-primary' : 'btn-secondary'
                      }`}
                      onClick={() => handleQuickAnchor(anchor)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="field-row">
                  <div className="field-group">
                    <label className="field-label">
                      Tamanho Físico ({placement.size_mm.toFixed(1)} mm)
                    </label>
                    <input
                      type="range"
                      min={18}
                      max={50}
                      step={0.5}
                      value={placement.size_mm}
                      onChange={(e) =>
                        setPlacement((p) => ({ ...p, size_mm: Number(e.target.value) }))
                      }
                    />
                  </div>
                  <div className="field-group">
                    <label className="field-label">Modo de Legenda</label>
                    <select
                      className="select"
                      value={style.caption_mode}
                      onChange={(e) =>
                        setStyle((s) => ({
                          ...s,
                          caption_mode: e.target.value as QrCaptionMode,
                        }))
                      }
                    >
                      <option value="compact_code">Compacto (QR + ACAP-XXXX)</option>
                      <option value="expanded_banner">Banner Expandido</option>
                      <option value="qr_only">Só QR (sem texto)</option>
                    </select>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
                    <input
                      type="checkbox"
                      checked={style.use_company_logo}
                      onChange={(e) =>
                        setStyle((s) => ({ ...s, use_company_logo: e.target.checked }))
                      }
                    />
                    Logótipo central ({Math.round(style.logo_area_ratio * 100)}% ≤ 16%)
                  </label>
                  {style.use_company_logo && (
                    <input
                      type="range"
                      min={0.08}
                      max={MAX_LOGO_AREA_RATIO}
                      step={0.01}
                      value={style.logo_area_ratio}
                      onChange={(e) =>
                        setStyle((s) => ({
                          ...s,
                          logo_area_ratio: Math.min(MAX_LOGO_AREA_RATIO, Number(e.target.value)),
                        }))
                      }
                      style={{ width: 130 }}
                    />
                  )}
                </div>

                {qrPreview && !qrPreview.passed && qrPreview.error_message && (
                  <div className="banner banner-invalid" style={{ fontSize: 12.5 }}>
                    <div className="banner-content">
                      <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                      <div>
                        {qrPreview.error_message}
                        {qrPreview.recommended_size_mm && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            style={{ marginLeft: 10 }}
                            onClick={() =>
                              setPlacement((p) => ({
                                ...p,
                                size_mm: qrPreview.recommended_size_mm!,
                              }))
                            }
                          >
                            Aplicar {qrPreview.recommended_size_mm} mm
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                <PdfQrCanvas
                  pdfBytes={pdfBytes}
                  pageNumber={previewPage}
                  onPageNumberChange={setPreviewPage}
                  detectedQrs={detectedQrs}
                  placement={placement}
                  style={style}
                  onPlacementChange={setPlacement}
                  onCollisionChange={setCollidedQr}
                  qrPreviewPngBase64={qrPreview?.qr_png_base64}
                  companyLogoPngBase64={companyProfile?.center_logo?.png_base64}
                  shortCode={qrPreview?.short_code ?? 'ACAP-9F86-D081'}
                  orgName={workspace.legal_identity?.org_name}
                />
              </div>
            </div>
          ) : (
            <div className="card">
              <div className="card-header">
                <h2 className="card-header-title">
                  <ShieldCheck size={16} />
                  Modo Arquivo Digital Limpo (Sem QR Visível)
                </h2>
                <span className="badge badge-neutral">v1.6 §6.2 Padrão</span>
              </div>
              <div className="card-body">
                <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
                  O interruptor <strong>Incluir código QR visível</strong> está desligado por
                  omissão. A assinatura produzirá exclusivamente o ficheiro{' '}
                  <code>.signed.pdf</code> com envelope JUMBF em atualização incremental e{' '}
                  <strong>zero alterações visuais</strong> nas páginas originais.
                </p>
                <div className="banner banner-info" style={{ fontSize: 12.5 }}>
                  <span>
                    O payload de impressão <code>print_cose</code> continua embutido no JUMBF —
                    pode gerar a cópia <code>.print.pdf</code> em qualquer altura posterior sem
                    chave privada.
                  </span>
                </div>
                {pdfBytes && (
                  <PdfQrCanvas
                    pdfBytes={pdfBytes}
                    pageNumber={previewPage}
                    onPageNumberChange={setPreviewPage}
                    detectedQrs={detectedQrs}
                    placement={placement}
                    style={style}
                    hideQrOverlay
                    readOnly
                  />
                )}
              </div>
            </div>
          )}
        </div>
        {/* RIGHT INSPECTOR: modelo, campos críticos, credencial */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
          {/* 2. Template & Critical Fields */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-header-title">
                  <FileSignature size={16} />
                  Modelo &amp; Campos Críticos (Anti-Transplante)
                </h2>
                <div className="card-header-sub">
                  Selados criptograficamente no envelope e projetados no QR (limite rígido &le; 256
                  B CBOR).
                </div>
              </div>
            </div>
            <div className="card-body">
              <div className="field-group">
                <label className="field-label" htmlFor="sign-template-select">
                  Modelo de Documento (.acap-tpl)
                </label>
                <select
                  id="sign-template-select"
                  className="select"
                  value={selectedTemplateId}
                  onChange={(e) => handleTemplateSelect(e.target.value)}
                >
                  <option value="">Modo Livre / Ad-Hoc (sem modelo)</option>
                  {templates.map((tpl) => (
                    <option key={tpl.template_id} value={tpl.template_id}>
                      {tpl.name} ({tpl.include_visible_qr ? 'QR Visível' : 'Só Digital'})
                    </option>
                  ))}
                </select>
                {selectedTemplate?.description && (
                  <span className="field-hint">{selectedTemplate.description}</span>
                )}
              </div>

              {selectedTemplate ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
                  {selectedTemplate.critical_fields.map((field) => (
                    <div className="field-group" key={field.key}>
                      <label className="field-label" htmlFor={`cf-${field.key}`}>
                        <span>
                          {field.label}{' '}
                          {field.required && <span style={{ color: '#dc2626' }}>*</span>}
                        </span>
                        <span className="badge badge-neutral mono">
                          {field.key} · {field.field_type}
                          {field.max_length ? ` ≤${field.max_length}` : ''}
                        </span>
                      </label>

                      {field.field_type === 'text' && (
                        <input
                          id={`cf-${field.key}`}
                          className="input"
                          type="text"
                          maxLength={field.max_length ?? undefined}
                          value={templateValues[field.key] ?? ''}
                          onChange={(e) =>
                            setTemplateValues((prev) => ({
                              ...prev,
                              [field.key]: e.target.value,
                            }))
                          }
                          placeholder={field.default_value ?? `Introduza ${field.label}`}
                        />
                      )}

                      {field.field_type === 'currency' && (
                        <div className="input-with-addon">
                          <input
                            id={`cf-${field.key}`}
                            className="input mono"
                            type="text"
                            inputMode="decimal"
                            value={templateValues[field.key] ?? ''}
                            onChange={(e) =>
                              setTemplateValues((prev) => ({
                                ...prev,
                                [field.key]: e.target.value,
                              }))
                            }
                            placeholder="500000.00"
                          />
                          <span className="input-addon">
                            {(field.currency_code ?? 'AOA').toUpperCase()}
                          </span>
                        </div>
                      )}

                      {field.field_type === 'date' && (
                        <input
                          id={`cf-${field.key}`}
                          className="input mono"
                          type="date"
                          value={templateValues[field.key] ?? ''}
                          onChange={(e) =>
                            setTemplateValues((prev) => ({
                              ...prev,
                              [field.key]: e.target.value,
                            }))
                          }
                        />
                      )}

                      {field.field_type === 'enum' && (
                        <select
                          id={`cf-${field.key}`}
                          className="select"
                          value={templateValues[field.key] ?? ''}
                          onChange={(e) =>
                            setTemplateValues((prev) => ({
                              ...prev,
                              [field.key]: e.target.value,
                            }))
                          }
                        >
                          <option value="">Selecione uma opção…</option>
                          {(field.options ?? []).map((opt) => (
                            <option key={opt} value={opt}>
                              {opt}
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  {adHocRows.map((row) => (
                    <div
                      key={row.id}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '1fr 1.4fr auto',
                        gap: 8,
                        alignItems: 'center',
                      }}
                    >
                      <input
                        className="input mono"
                        placeholder="chave (ex.: doc_no)"
                        value={row.key}
                        onChange={(e) =>
                          setAdHocRows((prev) =>
                            prev.map((r) =>
                              r.id === row.id ? { ...r, key: e.target.value } : r,
                            ),
                          )
                        }
                      />
                      <input
                        className="input"
                        placeholder="valor crítico (ex.: FT 2026/00142)"
                        value={row.value}
                        onChange={(e) =>
                          setAdHocRows((prev) =>
                            prev.map((r) =>
                              r.id === row.id ? { ...r, value: e.target.value } : r,
                            ),
                          )
                        }
                      />
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() =>
                          setAdHocRows((prev) => prev.filter((r) => r.id !== row.id))
                        }
                        title="Remover campo"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  ))}
                  <div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() =>
                        setAdHocRows((prev) => [
                          ...prev,
                          { id: `r_${Date.now()}`, key: '', value: '' },
                        ])
                      }
                    >
                      <Plus size={14} />
                      Adicionar Campo Crítico
                    </button>
                  </div>
                </div>
              )}

              <CborBudgetBar budget={cborBudget} />

              <div className="divider" />

              {/* Explicit v1.6 §6.2 Visible QR Checkbox (strictly false by default) */}
              <label className={`checkbox-card ${includeVisibleQr ? 'checked' : ''}`}>
                <input
                  type="checkbox"
                  checked={includeVisibleQr}
                  onChange={(e) => setIncludeVisibleQr(e.target.checked)}
                />
                <div style={{ flex: 1 }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontWeight: 700,
                      fontSize: 13.5,
                    }}
                  >
                    <QrCode size={15} />
                    Incluir código QR visível (gerar cópia .print.pdf)
                    {selectedTemplate?.include_visible_qr && (
                      <span className="badge badge-accent">Predefinido no modelo</span>
                    )}
                  </div>
                  <div className="field-hint" style={{ marginTop: 3 }}>
                    Desligado por omissão (v1.6 §6.2). Quando desmarcado, apenas o artefacto
                    digital <code>.signed.pdf</code> intacto é produzido; quando marcado, revela a
                    pré-visualização interativa de posicionamento e gera também{' '}
                    <code>.print.pdf</code> e <code>.qr.png</code>.
                  </div>
                </div>
              </label>

              <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', fontSize: 12.5 }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={detectAgtQr}
                    onChange={(e) => setDetectAgtQr(e.target.checked)}
                  />
                  Detetar QR fiscal AGT e vincular URL oficial
                </label>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={includeDeviceUuid}
                    onChange={(e) => setIncludeDeviceUuid(e.target.checked)}
                  />
                  Incluir UUID do posto (<span className="mono">{workspace.device_uuid.slice(0, 8)}…</span>)
                </label>
              </div>
            </div>
          </div>
          {/* 3. Author Key & Mandate */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-header-title">
                <KeyRound size={16} />
                Credenciais de Assinatura (Cofre Local &amp; Mandato)
              </h2>
            </div>
            <div className="card-body">
              <div className="field-row">
                <div className="field-group">
                  <label className="field-label" htmlFor="sign-author-kid">
                    Chave Privada do Signatário (Cofre Argon2id)
                  </label>
                  <select
                    id="sign-author-kid"
                    className="select mono"
                    value={authorKid}
                    onChange={(e) => setAuthorKid(e.target.value)}
                  >
                    {workspace.vault_keys.length === 0 ? (
                      <option value="">Nenhuma chave selada no cofre</option>
                    ) : (
                      workspace.vault_keys.map((k) => (
                        <option key={k.kid} value={k.kid}>
                          {k.kid} — {k.label}
                        </option>
                      ))
                    )}
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="sign-mandate-id">
                    Mandato Corporativo Ativo (.acap-mnd)
                  </label>
                  <select
                    id="sign-mandate-id"
                    className="select"
                    value={mandateId}
                    onChange={(e) => setMandateId(e.target.value)}
                  >
                    {workspace.mandates.length === 0 ? (
                      <option value="">Nenhum mandato importado</option>
                    ) : (
                      workspace.mandates.map((m) => (
                        <option key={m.mandate_id} value={m.mandate_id}>
                          {m.mandate_id} · {m.role} ({m.author_id})
                          {m.is_expired ? ' [EXPIRADO]' : m.is_revoked ? ' [REVOGADO]' : ''}
                        </option>
                      ))
                    )}
                  </select>
                </div>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="sign-passphrase">
                  Frase-Passe da Chave Privada
                  {!acapBridge.isNative() && (
                    <span className="field-hint">
                      Simulação browser: <code className="mono">segredo123</code>
                    </span>
                  )}
                </label>
                <input
                  id="sign-passphrase"
                  className="input"
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Introduza a frase-passe para desbloquear temporariamente a chave em memória"
                />
              </div>

              {signError && (
                <div className="banner banner-invalid">
                  <div className="banner-content">
                    <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{signError}</span>
                  </div>
                </div>
              )}

              <button
                type="button"
                className="btn btn-emerald btn-lg"
                style={{ width: '100%' }}
                disabled={!canSign}
                onClick={() => setConfirmOpen(true)}
              >
                <ShieldCheck size={17} />
                {signing
                  ? 'A assinar criptograficamente…'
                  : includeVisibleQr
                    ? 'Assinar (.signed.pdf + .print.pdf)'
                    : 'Assinar Documento (.signed.pdf)'}
              </button>

              <div className="field-hint">
                Pós-assinatura, sem chave privada:{' '}
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setShowZeroKeyExport((v) => !v)}
                >
                  <Printer size={14} />
                  {showZeroKeyExport
                    ? 'Ocultar Exportação Zero-Chave'
                    : 'Exportar .print.pdf de .signed.pdf (Zero Chaves)'}
                </button>
              </div>
            </div>
          </div>
          {/* Zero-Key Print Export Panel */}
          {showZeroKeyExport && (
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-header-title">
                    <Printer size={16} />
                    Exportar Cópia de Impressão (.print.pdf) — Zero Chaves Privadas
                  </h2>
                  <div className="card-header-sub">
                    Deriva uma cópia com selo QR visível a partir de qualquer{' '}
                    <code>.signed.pdf</code> existente sem reassinar nem aceder ao cofre (v1.6
                    §6.2).
                  </div>
                </div>
              </div>
              <div className="card-body">
                <div className="btn-group">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => exportSignedInputRef.current?.click()}
                  >
                    <FileUp size={14} />
                    Selecionar .signed.pdf
                  </button>
                  <input
                    ref={exportSignedInputRef}
                    type="file"
                    accept=".pdf,application/pdf"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      const b = await fileToUint8Array(f);
                      setExportSignedB64(bytesToBase64(b));
                      setExportSignedName(f.name);
                      setExportResult(null);
                      setExportError(null);
                      e.target.value = '';
                    }}
                  />
                  {exportSignedName && (
                    <span className="badge badge-valid mono">{exportSignedName}</span>
                  )}
                </div>

                {exportError && (
                  <div className="banner banner-invalid" style={{ fontSize: 12.5 }}>
                    <span>{exportError}</span>
                  </div>
                )}

                <div className="btn-group">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!exportSignedB64 || exportingPrint}
                    onClick={handleZeroKeyExport}
                  >
                    <QrCode size={15} />
                    {exportingPrint ? 'A estampar QR…' : 'Gerar .print.pdf + .qr.png'}
                  </button>

                  {exportResult && (
                    <>
                      <button
                        type="button"
                        className="btn btn-emerald btn-sm"
                        onClick={() =>
                          downloadBase64(
                            exportResult.print_pdf_base64,
                            `${stripPdfExtension(exportSignedName ?? 'documento')}.print.pdf`,
                            'application/pdf',
                          )
                        }
                      >
                        <Download size={14} />
                        Descarregar .print.pdf
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() =>
                          downloadBase64(
                            exportResult.qr_png_base64,
                            `${stripPdfExtension(exportSignedName ?? 'documento')}.qr.png`,
                            'image/png',
                          )
                        }
                      >
                        <Download size={14} />
                        Descarregar .qr.png ({exportResult.short_code})
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <SignConfirmDialog
        open={confirmOpen}
        review={review}
        qrPreviewPngBase64={qrPreview?.qr_png_base64}
        signing={signing}
        onClose={() => setConfirmOpen(false)}
        onConfirm={() => {
          setConfirmOpen(false);
          void handleSign();
        }}
      />
    </div>
  );
};
