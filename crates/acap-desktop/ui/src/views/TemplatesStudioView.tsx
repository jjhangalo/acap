import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  Lock,
  Plus,
  QrCode,
  RefreshCw,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import { acapBridge } from '../api/acapBridge';
import {
  AcapIpcError,
  type CborBudgetDto,
  type CompanyProfile,
  type DetectedPageQr,
  type DocumentTemplate,
  type FieldType,
  type PageSelection,
  type PreviewQrStampResponse,
  type QrAnchor,
  type QrCaptionMode,
  type SyncReport,
  type TemplateFieldDef,
  type WorkspaceStatusDto,
} from '../api/types';
import { CborBudgetBar } from '../components/CborBudgetBar';
import { PdfQrCanvas, type PdfPageInfo } from '../components/PdfQrCanvas';
import {
  base64ToBytes,
  bytesToBase64,
  downloadJson,
  fileToUint8Array,
} from '../utils/base64';
import {
  estimateTemplateWorstCaseLocal,
  MAX_LOGO_AREA_RATIO,
} from '../utils/cborBudget';

export interface TemplatesStudioViewProps {
  workspace: WorkspaceStatusDto;
  templates: DocumentTemplate[];
  companyProfile: CompanyProfile | null;
  adminToken: string | null;
  onRequestAdminUnlock: () => void;
  onTemplatesChanged: () => void;
}

function buildBlankTemplate(orgId: string): DocumentTemplate {
  return {
    schema_version: '1.0',
    template_id: `tpl_novo_${Date.now().toString(36)}`,
    org_id: orgId || 'org_ao_5412093',
    name: 'Novo Template de Documento',
    description: '',
    updated_at: new Date().toISOString(),
    // ACAP v1.6 §6.2: strictly false by default!
    include_visible_qr: false,
    detect_agt_qr: true,
    critical_fields: [
      {
        key: 'doc_no',
        label: 'Nº do Documento',
        field_type: 'text',
        required: true,
        max_length: 24,
        default_value: null,
        options: null,
      },
    ],
    reference_page_mm: { width_mm: 210, height_mm: 297 },
    qr_placement: {
      page_selection: { mode: 'first' },
      anchor: 'top_center',
      x_mm: null,
      y_mm: null,
      size_mm: 26,
    },
    qr_visual_style: {
      caption_mode: 'compact_code',
      use_company_logo: false,
      logo_area_ratio: 0.14,
      border: false,
    },
  };
}

export const TemplatesStudioView: React.FC<TemplatesStudioViewProps> = ({
  workspace,
  templates,
  companyProfile,
  adminToken,
  onRequestAdminUnlock,
  onTemplatesChanged,
}) => {
  const samplePdfInputRef = useRef<HTMLInputElement | null>(null);
  const importTplInputRef = useRef<HTMLInputElement | null>(null);

  const isAdmin = Boolean(adminToken);

  const [selectedId, setSelectedId] = useState<string>(templates[0]?.template_id ?? '');
  const [draft, setDraft] = useState<DocumentTemplate>(() =>
    templates[0]
      ? structuredClone(templates[0])
      : buildBlankTemplate(workspace.local_org_id ?? 'org_ao_5412093'),
  );

  const [samplePdfName, setSamplePdfName] = useState<string | null>(null);
  const [samplePdfBytes, setSamplePdfBytes] = useState<Uint8Array | null>(null);
  const [samplePdfBase64, setSamplePdfBase64] = useState<string | null>(null);
  const [previewPage, setPreviewPage] = useState(1);
  const [detectedQrs, setDetectedQrs] = useState<DetectedPageQr[]>([]);
  const [collidedQr, setCollidedQr] = useState<DetectedPageQr | null>(null);

  const [preview, setPreview] = useState<PreviewQrStampResponse | null>(null);
  const [worstBudget, setWorstBudget] = useState<CborBudgetDto>(() =>
    estimateTemplateWorstCaseLocal(draft, true),
  );

  const [saving, setSaving] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'valid' | 'invalid' | 'info'; text: string } | null>(
    null,
  );
  const [syncReport, setSyncReport] = useState<SyncReport | null>(null);

  // When template list updates and selectedId isn't set yet, pick the first one
  useEffect(() => {
    if (!selectedId && templates.length > 0) {
      setSelectedId(templates[0].template_id);
      setDraft(structuredClone(templates[0]));
    }
  }, [templates, selectedId]);

  const selectTemplate = (id: string) => {
    setFeedback(null);
    setSelectedId(id);
    const found = templates.find((t) => t.template_id === id);
    if (found) setDraft(structuredClone(found));
  };

  const handleNewTemplate = () => {
    setFeedback(null);
    const fresh = buildBlankTemplate(workspace.local_org_id ?? 'org_ao_5412093');
    setSelectedId(fresh.template_id);
    setDraft(fresh);
  };

  // Live worst-case CBOR budget calculation (local + IPC confirmation)
  useEffect(() => {
    setWorstBudget(estimateTemplateWorstCaseLocal(draft, true));
    const timer = window.setTimeout(() => {
      void acapBridge
        .estimateTemplateWorstCaseCbor(draft, true)
        .then((res) => setWorstBudget(res))
        .catch(() => {});
    }, 180);
    return () => window.clearTimeout(timer);
  }, [draft]);

  // Live Pre-Flight Optical Readability preview
  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void acapBridge
        .previewQrStamp({
          sample_pdf_base64: samplePdfBase64,
          placement: draft.qr_placement,
          style: draft.qr_visual_style,
          include_logo: draft.qr_visual_style.use_company_logo,
          template_id: templates.some((t) => t.template_id === draft.template_id)
            ? draft.template_id
            : null,
        })
        .then((res) => {
          if (!cancelled) {
            setPreview(res);
            if (res.detected_qrs.length > 0) {
              setDetectedQrs(res.detected_qrs);
            }
          }
        })
        .catch(() => {});
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [
    samplePdfBase64,
    draft.qr_placement,
    draft.qr_visual_style,
    draft.template_id,
    templates,
  ]);

  // Detect QRs when sample PDF or page changes
  useEffect(() => {
    if (!samplePdfBase64) {
      setDetectedQrs([]);
      return;
    }
    let cancelled = false;
    void acapBridge
      .detectPageQrs(samplePdfBase64, previewPage)
      .then((res) => {
        if (!cancelled) setDetectedQrs(res.qrs);
      })
      .catch(() => {
        if (!cancelled) setDetectedQrs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [samplePdfBase64, previewPage]);

  const handleLoadSampleDsFacto = async () => {
    setFeedback(null);
    try {
      const b64 = await acapBridge.generateSampleAgtInvoice();
      setSamplePdfBytes(base64ToBytes(b64));
      setSamplePdfBase64(b64);
      setSamplePdfName('Fatura_DS_Facto_A4_Exemplo.pdf');
      setPreviewPage(1);
    } catch (err) {
      setFeedback({
        tone: 'invalid',
        text: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleUploadSamplePdf = async (file: File) => {
    const bytes = await fileToUint8Array(file);
    setSamplePdfBytes(bytes);
    setSamplePdfBase64(bytesToBase64(bytes));
    setSamplePdfName(file.name);
    setPreviewPage(1);
  };

  const handlePageInfo = (info: PdfPageInfo) => {
    setDraft((prev) => ({
      ...prev,
      reference_page_mm: {
        width_mm: Math.round(info.widthMm * 10) / 10,
        height_mm: Math.round(info.heightMm * 10) / 10,
      },
    }));
  };

  const handleAnchorSelect = (anchor: QrAnchor) => {
    if (!isAdmin) return;
    setDraft((prev) => ({
      ...prev,
      qr_placement: {
        ...prev.qr_placement,
        anchor,
        x_mm: anchor === 'custom_xy' ? prev.qr_placement.x_mm ?? 93 : null,
        y_mm: anchor === 'custom_xy' ? prev.qr_placement.y_mm ?? 12 : null,
      },
    }));
  };

  const handlePageSelectionMode = (mode: PageSelection['mode']) => {
    if (!isAdmin) return;
    const nextSel: PageSelection =
      mode === 'page_number' ? { mode: 'page_number', page: previewPage } : { mode };
    setDraft((prev) => ({
      ...prev,
      qr_placement: { ...prev.qr_placement, page_selection: nextSel },
    }));
  };

  const updateField = (idx: number, patch: Partial<TemplateFieldDef>) => {
    if (!isAdmin) return;
    setDraft((prev) => {
      const nextFields = prev.critical_fields.map((f, i) => (i === idx ? { ...f, ...patch } : f));
      return { ...prev, critical_fields: nextFields };
    });
  };

  const addField = () => {
    if (!isAdmin) return;
    setDraft((prev) => ({
      ...prev,
      critical_fields: [
        ...prev.critical_fields,
        {
          key: `campo_${prev.critical_fields.length + 1}`,
          label: 'Novo Campo',
          field_type: 'text',
          required: true,
          max_length: 20,
          default_value: null,
          options: null,
        },
      ],
    }));
  };

  const removeField = (idx: number) => {
    if (!isAdmin) return;
    setDraft((prev) => ({
      ...prev,
      critical_fields: prev.critical_fields.filter((_, i) => i !== idx),
    }));
  };

  const handleSaveTemplate = async () => {
    if (!adminToken) {
      onRequestAdminUnlock();
      return;
    }
    setSaving(true);
    setFeedback(null);
    try {
      const res = await acapBridge.saveTemplate(adminToken, {
        ...draft,
        org_id: workspace.local_org_id ?? draft.org_id,
      });
      setDraft(res.template);
      setSelectedId(res.template.template_id);
      onTemplatesChanged();
      setFeedback({
        tone: 'valid',
        text: `Template "${res.template.name}" guardado com sucesso (Pior caso CBOR: ${res.worst_case_cbor_bytes}/256 B${
          res.optical_report
            ? ` · Pré-voo PASS ${res.optical_report.module_size_mm.toFixed(2)} mm/módulo`
            : ''
        }).`,
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setFeedback({ tone: 'invalid', text: msg });
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteTemplate = async () => {
    if (!adminToken) {
      onRequestAdminUnlock();
      return;
    }
    setFeedback(null);
    try {
      await acapBridge.deleteTemplate(adminToken, draft.template_id);
      onTemplatesChanged();
      const remaining = templates.filter((t) => t.template_id !== draft.template_id);
      if (remaining[0]) {
        setSelectedId(remaining[0].template_id);
        setDraft(structuredClone(remaining[0]));
      } else {
        handleNewTemplate();
      }
      setFeedback({ tone: 'info', text: `Template "${draft.template_id}" eliminado.` });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setFeedback({ tone: 'invalid', text: msg });
    }
  };

  const handleExportTemplate = async () => {
    try {
      const isPersisted = templates.some((t) => t.template_id === draft.template_id);
      if (isPersisted) {
        const jsonStr = await acapBridge.exportTemplateJson(draft.template_id);
        downloadJson(JSON.parse(jsonStr), `${draft.template_id}.acap-tpl`);
      } else {
        downloadJson(draft, `${draft.template_id}.acap-tpl`);
      }
    } catch (err) {
      setFeedback({
        tone: 'invalid',
        text: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleImportTemplateFile = async (file: File) => {
    if (!adminToken) {
      onRequestAdminUnlock();
      return;
    }
    setFeedback(null);
    try {
      const text = await file.text();
      const res = await acapBridge.importTemplateJson(adminToken, text);
      setDraft(res.template);
      setSelectedId(res.template.template_id);
      onTemplatesChanged();
      setFeedback({
        tone: 'valid',
        text: `Template "${res.template.name}" importado e validado em pré-voo ótico.`,
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setFeedback({ tone: 'invalid', text: msg });
    }
  };

  const handleLanSync = async () => {
    setSyncing(true);
    setFeedback(null);
    try {
      const report = await acapBridge.syncLanWorkspace();
      setSyncReport(report);
      onTemplatesChanged();
      setFeedback({
        tone: 'valid',
        text: `Sincronização LAN concluída: ${report.templates_pulled} templates recebidos, ${report.templates_pushed} enviados, ${report.pulled_from_lan} registos sincronizados.`,
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setFeedback({ tone: 'invalid', text: msg });
    } finally {
      setSyncing(false);
    }
  };

  const isExistingTemplate = useMemo(
    () => templates.some((t) => t.template_id === draft.template_id),
    [templates, draft.template_id],
  );

  return (
    <div className="page-container">
      {/* Operator vs Admin Mode Banner (v1.6 §9.3) */}
      {!isAdmin ? (
        <div className="banner banner-warn">
          <div className="banner-content">
            <Lock size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              <strong>Modo Operador Comum (Somente Leitura — v1.6 §9.3):</strong> Pode inspecionar
              e exportar templates existentes (<code>.acap-tpl</code>), mas a criação, alteração,
              reposicionamento de QR e eliminação estão bloqueados até desbloquear o Modo
              Administrador.
            </div>
          </div>
          <button type="button" className="btn btn-primary btn-sm" onClick={onRequestAdminUnlock}>
            <Unlock size={14} />
            Desbloquear Administrador
          </button>
        </div>
      ) : (
        <div className="banner banner-valid">
          <div className="banner-content">
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              <strong>Modo Administrador Ativo:</strong> Edição completa de templates{' '}
              <code>.acap-tpl</code>, posicionamento drag-and-drop e publicação na LAN habilitados.
            </div>
          </div>
        </div>
      )}

      {/* Template Selector & Toolbar */}
      <div className="card">
        <div className="card-body" style={{ padding: '13px 16px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <div className="btn-group">
              <select
                className="select"
                style={{ width: 320 }}
                value={selectedId}
                onChange={(e) => selectTemplate(e.target.value)}
              >
                {!isExistingTemplate && (
                  <option value={draft.template_id}>[Rascunho] {draft.name}</option>
                )}
                {templates.map((t) => (
                  <option key={t.template_id} value={t.template_id}>
                    {t.name} ({t.template_id})
                  </option>
                ))}
              </select>

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={!isAdmin}
                onClick={handleNewTemplate}
              >
                <Plus size={14} />
                Novo Template
              </button>

              <button type="button" className="btn btn-secondary btn-sm" onClick={handleExportTemplate}>
                <Download size={14} />
                Exportar .acap-tpl
              </button>

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={!isAdmin}
                onClick={() => importTplInputRef.current?.click()}
              >
                <Upload size={14} />
                Importar .acap-tpl
              </button>
              <input
                ref={importTplInputRef}
                type="file"
                accept=".acap-tpl,.json,application/json"
                style={{ display: 'none' }}
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) await handleImportTemplateFile(f);
                  e.target.value = '';
                }}
              />
            </div>

            <div className="btn-group">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={syncing || !workspace.lan_sync_dir}
                onClick={handleLanSync}
                title={
                  workspace.lan_sync_dir
                    ? `Sincronizar com ${workspace.lan_sync_dir}`
                    : 'Configure o diretório LAN em Perfil & Cofre'
                }
              >
                <RefreshCw size={14} />
                {syncing ? 'A sincronizar LAN…' : 'Sincronizar LAN'}
              </button>

              {isExistingTemplate && (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={!isAdmin}
                  onClick={handleDeleteTemplate}
                >
                  <Trash2 size={14} />
                  Eliminar
                </button>
              )}

              <button
                type="button"
                className="btn btn-emerald btn-sm"
                disabled={
                  !isAdmin ||
                  saving ||
                  !worstBudget.within_budget ||
                  worstBudget.validation_errors.length > 0 ||
                  (draft.include_visible_qr && (Boolean(collidedQr) || (preview ? !preview.passed : false)))
                }
                onClick={handleSaveTemplate}
              >
                <Save size={14} />
                {saving ? 'A validar e guardar…' : 'Guardar Template'}
              </button>
            </div>
          </div>

          {feedback && (
            <div className={`banner banner-${feedback.tone}`} style={{ fontSize: 12.5 }}>
              <span>{feedback.text}</span>
            </div>
          )}

          {syncReport && (
            <div className="field-hint mono">
              Última sincronização LAN ({syncReport.synced_at}): templates +{syncReport.templates_pulled}/↑
              {syncReport.templates_pushed} · registos +{syncReport.pulled_from_lan}/↑
              {syncReport.pushed_to_lan} · perfil atualizado: {syncReport.profile_updated ? 'Sim' : 'Não'}
            </div>
          )}
        </div>
      </div>

      {/* Main 2-Column Studio */}
      <div className="grid-studio">
        {/* LEFT: Interactive Sample PDF + Drag-and-Drop QR Canvas + Pre-Flight Badge */}
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-header-title">
                <QrCode size={16} />
                Estúdio Visual QR — Coexistência AGT &amp; Pré-Voo Ótico
              </h2>
              <div className="card-header-sub">
                {samplePdfName
                  ? `PDF modelo: ${samplePdfName}`
                  : 'Carregue uma fatura modelo (ex.: DS Facto) para validar zonas AGT e posicionamento.'}
              </div>
            </div>
            <div className="btn-group">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleLoadSampleDsFacto}
              >
                <Sparkles size={13} />
                Exemplo DS Facto
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => samplePdfInputRef.current?.click()}
              >
                <FileUp size={13} />
                Carregar PDF
              </button>
              <input
                ref={samplePdfInputRef}
                type="file"
                accept=".pdf,application/pdf"
                style={{ display: 'none' }}
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) await handleUploadSamplePdf(f);
                  e.target.value = '';
                }}
              />
            </div>
          </div>

          <div className="card-body">
            {/* Live Pre-Flight Optical Readability Guard Badge */}
            {preview && (
              <div className={`banner ${preview.passed && !collidedQr ? 'banner-valid' : 'banner-invalid'}`}>
                <div className="banner-content">
                  {preview.passed && !collidedQr ? (
                    <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
                  ) : (
                    <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 1 }} />
                  )}
                  <div style={{ fontSize: 12.5 }}>
                    <div style={{ fontWeight: 700 }}>
                      Pre-Flight Optical Readability Guard:{' '}
                      {preview.passed && !collidedQr ? 'PASS' : 'FAIL'}
                    </div>
                    {preview.report ? (
                      <div className="mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                        QR v{preview.report.qr_version} ({preview.report.total_modules_with_quiet_zone}{' '}
                        mód.) · <strong>{preview.report.module_size_mm.toFixed(3)} mm/mód</strong>{' '}
                        (&ge; {preview.report.min_module_size_mm.toFixed(2)} mm) ·{' '}
                        {preview.report.simulated_300dpi_px} px @ 300 DPI + rqrr OK · Rec.{' '}
                        {preview.report.recommended_size_mm} mm
                      </div>
                    ) : (
                      <div style={{ marginTop: 2 }}>
                        {preview.error_message ?? 'Configuração ótica reprovada no pré-voo.'}
                      </div>
                    )}
                  </div>
                </div>
                {!preview.passed && preview.recommended_size_mm && isAdmin && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() =>
                      setDraft((prev) => ({
                        ...prev,
                        qr_placement: {
                          ...prev.qr_placement,
                          size_mm: preview.recommended_size_mm!,
                        },
                      }))
                    }
                  >
                    Usar {preview.recommended_size_mm} mm
                  </button>
                )}
              </div>
            )}

            <PdfQrCanvas
              pdfBytes={samplePdfBytes}
              pageNumber={previewPage}
              onPageNumberChange={setPreviewPage}
              detectedQrs={detectedQrs}
              placement={draft.qr_placement}
              style={draft.qr_visual_style}
              onPlacementChange={
                isAdmin
                  ? (nextPlacement) =>
                      setDraft((prev) => ({ ...prev, qr_placement: nextPlacement }))
                  : undefined
              }
              onPageInfo={handlePageInfo}
              onCollisionChange={setCollidedQr}
              qrPreviewPngBase64={preview?.qr_png_base64}
              companyLogoPngBase64={companyProfile?.center_logo?.png_base64}
              shortCode={preview?.short_code ?? 'ACAP-9F86-D081'}
              orgName={workspace.legal_identity?.org_name}
              readOnly={!isAdmin}
            />
          </div>
        </div>

        {/* RIGHT: Template Metadata, QR Style Sliders & Critical Fields Schema Editor */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* Template Identity & Toggles */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-header-title">
                <Sliders size={16} />
                Metadados &amp; Estilo Visual QR
              </h2>
            </div>
            <div className="card-body">
              <div className="field-row">
                <div className="field-group">
                  <label className="field-label">ID do Template</label>
                  <input
                    className="input mono"
                    disabled={!isAdmin}
                    value={draft.template_id}
                    onChange={(e) => setDraft((p) => ({ ...p, template_id: e.target.value }))}
                  />
                </div>
                <div className="field-group">
                  <label className="field-label">Nome Comercial do Modelo</label>
                  <input
                    className="input"
                    disabled={!isAdmin}
                    value={draft.name}
                    onChange={(e) => setDraft((p) => ({ ...p, name: e.target.value }))}
                  />
                </div>
              </div>

              <div className="field-group">
                <label className="field-label">Descrição Operacional</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={draft.description ?? ''}
                  onChange={(e) => setDraft((p) => ({ ...p, description: e.target.value }))}
                  placeholder="Ex.: Fatura A4 DS Facto com selo compacto no topo central"
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={draft.include_visible_qr}
                    onChange={(e) =>
                      setDraft((p) => ({ ...p, include_visible_qr: e.target.checked }))
                    }
                  />
                  <span>
                    <strong>include_visible_qr</strong> — pré-ativar geração de{' '}
                    <code>.print.pdf</code> ao selecionar este template
                  </span>
                </label>

                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={draft.detect_agt_qr}
                    onChange={(e) => setDraft((p) => ({ ...p, detect_agt_qr: e.target.checked }))}
                  />
                  <span>
                    <strong>detect_agt_qr</strong> — detetar QR fiscal AGT e gravar{' '}
                    <code>agt_portal_url</code> em <code>context_claims</code>
                  </span>
                </label>
              </div>

              <div className="divider" />

              {/* Quick Anchor Buttons */}
              <div className="field-group">
                <label className="field-label">Âncoras Rápidas de Posicionamento</label>
                <div className="btn-group">
                  {(
                    [
                      ['top_center', 'Topo Central'],
                      ['top_left', 'Topo Esquerdo'],
                      ['top_right', 'Topo Direito'],
                      ['bottom_right', 'Rodapé Direito'],
                      ['custom_xy', 'Personalizado'],
                    ] as [QrAnchor, string][]
                  ).map(([anchor, label]) => (
                    <button
                      key={anchor}
                      type="button"
                      disabled={!isAdmin}
                      className={`btn btn-sm ${
                        draft.qr_placement.anchor === anchor ? 'btn-primary' : 'btn-secondary'
                      }`}
                      onClick={() => handleAnchorSelect(anchor)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="field-row">
                <div className="field-group">
                  <label className="field-label">Seleção de Página</label>
                  <select
                    className="select"
                    disabled={!isAdmin}
                    value={draft.qr_placement.page_selection.mode}
                    onChange={(e) =>
                      handlePageSelectionMode(e.target.value as PageSelection['mode'])
                    }
                  >
                    <option value="first">Primeira Página (Pág. 1)</option>
                    <option value="last">Última Página</option>
                    <option value="all">Todas as Páginas</option>
                    <option value="page_number">Página Específica (N)</option>
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label">Modo de Legenda</label>
                  <select
                    className="select"
                    disabled={!isAdmin}
                    value={draft.qr_visual_style.caption_mode}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        qr_visual_style: {
                          ...p.qr_visual_style,
                          caption_mode: e.target.value as QrCaptionMode,
                        },
                      }))
                    }
                  >
                    <option value="compact_code">Compacto (QR + ACAP-XXXX)</option>
                    <option value="expanded_banner">Banner Expandido</option>
                    <option value="qr_only">Só QR (Quiet Zone)</option>
                  </select>
                </div>
              </div>

              {/* Size Slider (18–50 mm) */}
              <div className="field-group">
                <label className="field-label">
                  <span>Tamanho Físico do QR (size_mm)</span>
                  <span className="mono">{draft.qr_placement.size_mm.toFixed(1)} mm</span>
                </label>
                <div className="range-row">
                  <span className="mono field-hint">18 mm</span>
                  <input
                    type="range"
                    min={18}
                    max={50}
                    step={0.5}
                    disabled={!isAdmin}
                    value={draft.qr_placement.size_mm}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        qr_placement: { ...p.qr_placement, size_mm: Number(e.target.value) },
                      }))
                    }
                  />
                  <span className="mono field-hint">50 mm</span>
                </div>
              </div>

              {/* Center Company Logo Toggle + Area Ratio Slider (8%–16% hard cap) */}
              <div className="field-group">
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={draft.qr_visual_style.use_company_logo}
                      onChange={(e) =>
                        setDraft((p) => ({
                          ...p,
                          qr_visual_style: {
                            ...p.qr_visual_style,
                            use_company_logo: e.target.checked,
                          },
                        }))
                      }
                    />
                    <strong>Logótipo central da empresa</strong>
                  </label>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={draft.qr_visual_style.border}
                      onChange={(e) =>
                        setDraft((p) => ({
                          ...p,
                          qr_visual_style: { ...p.qr_visual_style, border: e.target.checked },
                        }))
                      }
                    />
                    Moldura fina
                  </label>
                </div>

                {draft.qr_visual_style.use_company_logo && (
                  <div style={{ marginTop: 6 }}>
                    <div className="field-label">
                      <span>Área Reservada do Logótipo (teto rígido 16% — v1.6 §5.2)</span>
                      <span className="mono">
                        {Math.round(draft.qr_visual_style.logo_area_ratio * 100)}%
                      </span>
                    </div>
                    <div className="range-row">
                      <span className="mono field-hint">8%</span>
                      <input
                        type="range"
                        min={0.08}
                        max={MAX_LOGO_AREA_RATIO}
                        step={0.01}
                        disabled={!isAdmin}
                        value={draft.qr_visual_style.logo_area_ratio}
                        onChange={(e) =>
                          setDraft((p) => ({
                            ...p,
                            qr_visual_style: {
                              ...p.qr_visual_style,
                              logo_area_ratio: Math.min(
                                MAX_LOGO_AREA_RATIO,
                                Number(e.target.value),
                              ),
                            },
                          }))
                        }
                      />
                      <span className="mono field-hint">16% máx.</span>
                    </div>
                    {!companyProfile?.center_logo && (
                      <div className="field-hint" style={{ color: '#b45309', marginTop: 3 }}>
                        <AlertTriangle size={12} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        Carregue o logótipo PNG (&le; 32 KiB) em Perfil da Empresa &amp; Cofre para
                        o incluir na estampagem final.
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Typed critical_fields Schema Editor */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-header-title">Esquema Tipado de critical_fields</h2>
                <div className="card-header-sub">
                  Validação de pior caso CBOR &le; 256 B incluindo reserva de{' '}
                  <code>capture_device_uuid</code> (v1.6 §9.2).
                </div>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={!isAdmin}
                onClick={addField}
              >
                <Plus size={14} />
                Adicionar Campo
              </button>
            </div>
            <div className="card-body">
              <CborBudgetBar
                budget={worstBudget}
                label="Pior Caso CBOR do Template (+ capture_device_uuid)"
              />

              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {draft.critical_fields.map((field, idx) => (
                  <div
                    key={idx}
                    style={{
                      padding: 12,
                      borderRadius: 8,
                      border: '1px solid var(--border-default)',
                      background: 'var(--bg-subtle)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                    }}
                  >
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '1fr 1.2fr 0.95fr auto',
                        gap: 8,
                        alignItems: 'center',
                      }}
                    >
                      <input
                        className="input mono"
                        disabled={!isAdmin}
                        placeholder="key"
                        value={field.key}
                        onChange={(e) => updateField(idx, { key: e.target.value })}
                      />
                      <input
                        className="input"
                        disabled={!isAdmin}
                        placeholder="Etiqueta (ex.: Total Geral)"
                        value={field.label}
                        onChange={(e) => updateField(idx, { label: e.target.value })}
                      />
                      <select
                        className="select"
                        disabled={!isAdmin}
                        value={field.field_type}
                        onChange={(e) => {
                          const nextType = e.target.value as FieldType;
                          updateField(idx, {
                            field_type: nextType,
                            currency_code: nextType === 'currency' ? field.currency_code ?? 'AOA' : null,
                            max_length:
                              nextType === 'date'
                                ? 10
                                : nextType === 'enum'
                                  ? null
                                  : field.max_length ?? 20,
                            options:
                              nextType === 'enum'
                                ? field.options?.length
                                  ? field.options
                                  : ['Emitida', 'Paga']
                                : null,
                          });
                        }}
                      >
                        <option value="text">text</option>
                        <option value="currency">currency</option>
                        <option value="date">date</option>
                        <option value="enum">enum</option>
                      </select>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={!isAdmin}
                        onClick={() => removeField(idx)}
                        title="Remover campo"
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>

                    <div
                      style={{
                        display: 'flex',
                        gap: 10,
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        fontSize: 12,
                      }}
                    >
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                        <input
                          type="checkbox"
                          disabled={!isAdmin}
                          checked={field.required}
                          onChange={(e) => updateField(idx, { required: e.target.checked })}
                        />
                        Obrigatório
                      </label>

                      {(field.field_type === 'text' || field.field_type === 'currency') && (
                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          max_length:
                          <input
                            className="input mono"
                            type="number"
                            min={1}
                            max={120}
                            disabled={!isAdmin}
                            style={{ width: 68, padding: '4px 7px' }}
                            value={field.max_length ?? ''}
                            onChange={(e) =>
                              updateField(idx, {
                                max_length: e.target.value ? Number(e.target.value) : null,
                              })
                            }
                          />
                        </label>
                      )}

                      {field.field_type === 'currency' && (
                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          ISO 4217:
                          <input
                            className="input mono"
                            maxLength={3}
                            disabled={!isAdmin}
                            style={{ width: 64, padding: '4px 7px', textTransform: 'uppercase' }}
                            value={field.currency_code ?? 'AOA'}
                            onChange={(e) =>
                              updateField(idx, {
                                currency_code: e.target.value.toUpperCase(),
                              })
                            }
                          />
                        </label>
                      )}

                      {field.field_type === 'enum' && (
                        <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, flex: 1 }}>
                          Opções:
                          <input
                            className="input"
                            disabled={!isAdmin}
                            style={{ padding: '4px 8px' }}
                            placeholder="Emitida, Paga, Crédito"
                            value={(field.options ?? []).join(', ')}
                            onChange={(e) =>
                              updateField(idx, {
                                options: e.target.value
                                  .split(',')
                                  .map((s) => s.trim())
                                  .filter(Boolean),
                              })
                            }
                          />
                        </label>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
