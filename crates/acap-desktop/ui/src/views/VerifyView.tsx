import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  Camera,
  CameraOff,
  CheckCircle2,
  Clock,
  ExternalLink,
  Eye,
  FileSearch,
  Lock,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Upload,
} from 'lucide-react';
import { acapBridge } from '../api/acapBridge';
import {
  AcapIpcError,
  type DesktopVerifyResponse,
  type WorkspaceStatusDto,
} from '../api/types';
import { bytesToBase64, fileToUint8Array } from '../utils/base64';
import {
  formatShortHex,
  formatUtcDateTime,
  stalenessLabel,
} from '../utils/formatters';

export interface VerifyViewProps {
  workspace: WorkspaceStatusDto;
}

export const VerifyView: React.FC<VerifyViewProps> = ({ workspace }) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const [isDragging, setIsDragging] = useState(false);
  const [artifactName, setArtifactName] = useState<string | null>(null);
  const [previewImageUrl, setPreviewImageUrl] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DesktopVerifyResponse | null>(null);

  // Live Camera / Webcam Capture state
  const [cameraOpen, setCameraOpen] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);

  const stopCamera = useCallback(() => {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraOpen(false);
  }, []);

  useEffect(() => {
    return () => {
      stopCamera();
    };
  }, [stopCamera]);

  const runVerification = useCallback(
    async (bytes: Uint8Array, label: string, imageDataUrl: string | null = null) => {
      setVerifying(true);
      setError(null);
      setArtifactName(label);
      setPreviewImageUrl(imageDataUrl);
      try {
        const res = await acapBridge.verifyArtifact({
          input_base64: bytesToBase64(bytes),
          expected_context: {},
        });
        setResult(res);
      } catch (err) {
        setResult(null);
        if (err instanceof AcapIpcError) {
          setError(`[${err.code}] ${err.message}`);
        } else {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        setVerifying(false);
      }
    },
    [],
  );

  const handleFileSelected = async (file: File) => {
    const bytes = await fileToUint8Array(file);
    let imgUrl: string | null = null;
    if (file.type.startsWith('image/')) {
      imgUrl = URL.createObjectURL(file);
    }
    await runVerification(bytes, file.name, imgUrl);
  };

  const handleStartCamera = async () => {
    setCameraError(null);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setCameraError(
        'API de câmara indisponível neste ambiente. Carregue uma fotografia PNG/JPEG diretamente.',
      );
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: 'environment',
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      streamRef.current = stream;
      setCameraOpen(true);
      // Wait next frame for <video> element to mount
      window.requestAnimationFrame(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play().catch(() => {});
        }
      });
    } catch (err) {
      setCameraError(
        `Não foi possível aceder à câmara/webcam: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  };

  const handleCaptureFrame = async () => {
    const video = videoRef.current;
    if (!video || video.videoWidth === 0 || video.videoHeight === 0) {
      setCameraError('Aguardar inicialização do vídeo antes de capturar o fotograma.');
      return;
    }
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

    const dataUrl = canvas.toDataURL('image/png');
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob((b) => resolve(b), 'image/png'),
    );
    stopCamera();
    if (!blob) return;
    const bytes = new Uint8Array(await blob.arrayBuffer());
    await runVerification(bytes, `Captura_Camara_${new Date().toISOString().slice(11, 19)}.png`, dataUrl);
  };

  const v = result?.verification ?? null;
  const criticalFields = v?.envelope?.print_projection?.critical_fields ?? null;
  const criticalEntries = criticalFields ? Object.entries(criticalFields) : [];
  const isPrintedScan = v?.source.origin === 'printed_scan';

  const verdictClass =
    v?.status === 'VALID'
      ? 'valid'
      : v?.status === 'INDETERMINATE'
        ? 'indeterminate'
        : 'invalid';

  const staleness = v ? stalenessLabel(v.trust_data.staleness_tier) : null;

  return (
    <div className="page-container">
      {/* Input Card: Drag-and-Drop PDF/Image + Live Webcam Capture */}
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-header-title">
              <FileSearch size={16} />
              Verificar Autenticidade (PDF Assinado ou Digitalização / Câmara)
            </h2>
            <div className="card-header-sub">
              Verificação 100% offline sobre o <code>.acap-tb</code> local e{' '}
              <code>GenerationStore</code> — desbloqueada permanentemente (v1.0 §4.3).
            </div>
          </div>
          <div className="btn-group">
            {cameraOpen ? (
              <button type="button" className="btn btn-danger btn-sm" onClick={stopCamera}>
                <CameraOff size={14} />
                Fechar Câmara
              </button>
            ) : (
              <button type="button" className="btn btn-primary btn-sm" onClick={handleStartCamera}>
                <Camera size={14} />
                Capturar com Câmara / Webcam
              </button>
            )}
          </div>
        </div>

        <div className="card-body">
          {cameraError && (
            <div className="banner banner-warn" style={{ fontSize: 12.5 }}>
              <div className="banner-content">
                <AlertTriangle size={16} />
                <span>{cameraError}</span>
              </div>
            </div>
          )}

          {cameraOpen ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="webcam-viewfinder">
                <video ref={videoRef} playsInline muted />
                <div className="webcam-reticle" />
              </div>
              <div className="btn-group" style={{ justifyContent: 'space-between' }}>
                <span className="field-hint">
                  Enquadre o código QR ACAP (mesmo ao lado do QR da AGT — o leitor ignora códigos
                  não-AC1: automaticamente).
                </span>
                <div className="btn-group">
                  <button type="button" className="btn btn-secondary" onClick={stopCamera}>
                    Cancelar
                  </button>
                  <button type="button" className="btn btn-emerald" onClick={handleCaptureFrame}>
                    <ScanLine size={15} />
                    Capturar Fotograma PNG e Verificar
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div
              className={`dropzone ${isDragging ? 'dragging' : ''} ${artifactName ? 'loaded' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={async (e) => {
                e.preventDefault();
                setIsDragging(false);
                const f = e.dataTransfer.files?.[0];
                if (f) await handleFileSelected(f);
              }}
              onClick={() => fileInputRef.current?.click()}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".pdf,application/pdf,image/png,image/jpeg"
                style={{ display: 'none' }}
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) await handleFileSelected(f);
                  e.target.value = '';
                }}
              />
              <Upload size={26} color={artifactName ? '#059669' : '#64748b'} />
              <div className="dropzone-title">
                {verifying
                  ? 'A executar verificação criptográfica…'
                  : artifactName
                    ? `Último artefacto verificado: ${artifactName}`
                    : 'Arraste um PDF assinado (.signed.pdf) ou fotografia/scan (PNG/JPEG)'}
              </div>
              <div className="dropzone-sub">
                Deteção automática de canal digital JUMBF ou leitura ótica QR multi-símbolo (AC1: +
                coexistência AGT)
              </div>
            </div>
          )}

          {error && (
            <div className="banner banner-invalid">
              <div className="banner-content">
                <ShieldX size={18} />
                <span>{error}</span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Verification Output */}
      {result && v && (
        <>
          {/* Verdict Hero Banner */}
          <div className={`verdict-hero ${verdictClass}`}>
            <div className="verdict-hero-left">
              <div className="verdict-icon-circle">
                {v.status === 'VALID' ? (
                  <ShieldCheck size={28} />
                ) : v.status === 'INDETERMINATE' ? (
                  <ShieldAlert size={28} />
                ) : (
                  <ShieldX size={28} />
                )}
              </div>
              <div>
                <div className="verdict-status-label">
                  {v.status === 'VALID'
                    ? 'VALID — Documento Autêntico'
                    : v.status === 'INDETERMINATE'
                      ? 'INDETERMINATE — Verificação Parcial / Alerta'
                      : 'INVALID — Assinatura ou Integridade Rejeitada'}
                </div>
                <div className="verdict-summary-text">
                  Canal:{' '}
                  <strong>
                    {v.source.origin === 'digital_file'
                      ? 'Ficheiro Digital (JUMBF Hard-Binding)'
                      : 'Documento Impresso / Leitura Ótica QR (AC1:)'}
                  </strong>{' '}
                  · Índice LAN:{' '}
                  <strong>
                    {v.source.index_resolved ? 'Resolvido (Auditoria Completa)' : 'Externo / Não resolvido'}
                  </strong>
                  {v.envelope?.short_code && (
                    <>
                      {' '}
                      · Código Curto: <strong className="mono">{v.envelope.short_code}</strong>
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="btn-group">
              {result.agt_portal_url && (
                <a
                  href={result.agt_portal_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary"
                >
                  <ExternalLink size={15} />
                  Consultar Portal Oficial AGT
                </a>
              )}
              <span
                className={`badge ${
                  staleness?.tone === 'valid'
                    ? 'badge-valid'
                    : staleness?.tone === 'warn'
                      ? 'badge-warn'
                      : 'badge-invalid'
                } mono`}
              >
                Bundle seq #{v.trust_data.sequence} · {v.trust_data.age_days}d ·{' '}
                {staleness?.label}
              </span>
            </div>
          </div>

          {/* Advisories */}
          {v.advisories.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {v.advisories.map((adv, i) => (
                <div
                  key={`${adv.code}-${i}`}
                  className={`banner ${
                    adv.severity === 'ERROR'
                      ? 'banner-invalid'
                      : adv.severity === 'WARNING'
                        ? 'banner-warn'
                        : 'banner-info'
                  }`}
                >
                  <div className="banner-content">
                    <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <div>
                      <strong className="mono">{adv.code}</strong>: {adv.message}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* 5 Independent Cryptographic Check Cards */}
          <div className="grid-5">
            <div className={`check-card ${v.checks.integrity.passed ? 'pass' : 'fail'}`}>
              <div className="check-card-head">
                <span className="check-card-title">1. Integridade</span>
                <span
                  className={`badge ${v.checks.integrity.passed ? 'badge-valid' : 'badge-invalid'}`}
                >
                  {v.checks.integrity.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="check-card-detail">
                Cobertura exaustiva:{' '}
                <strong>{v.checks.integrity.coverage_exhaustive ? 'Sim (2 regiões)' : 'Não'}</strong>
              </div>
              <div className="check-card-detail mono">
                {formatShortHex(v.checks.integrity.envelope_hash, 10, 6)}
              </div>
            </div>

            <div className={`check-card ${v.checks.author_signature.passed ? 'pass' : 'fail'}`}>
              <div className="check-card-head">
                <span className="check-card-title">2. Assinatura do Autor</span>
                <span
                  className={`badge ${
                    v.checks.author_signature.passed ? 'badge-valid' : 'badge-invalid'
                  }`}
                >
                  {v.checks.author_signature.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="check-card-detail">
                Autor: <strong>{v.checks.author_signature.signer_id ?? '—'}</strong>
              </div>
              <div className="check-card-detail mono">
                {v.checks.author_signature.signer_kid ?? '—'}
              </div>
            </div>

            <div className={`check-card ${v.checks.corporate_authority.passed ? 'pass' : 'fail'}`}>
              <div className="check-card-head">
                <span className="check-card-title">3. Autoridade Corporativa</span>
                <span
                  className={`badge ${
                    v.checks.corporate_authority.passed ? 'badge-valid' : 'badge-invalid'
                  }`}
                >
                  {v.checks.corporate_authority.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="check-card-detail">
                Org: <strong>{v.checks.corporate_authority.organization_name ?? '—'}</strong>
              </div>
              <div className="check-card-detail mono">
                {v.checks.corporate_authority.mandate_id ?? '—'}
              </div>
            </div>

            <div className={`check-card ${v.checks.mandate_compliance.passed ? 'pass' : 'fail'}`}>
              <div className="check-card-head">
                <span className="check-card-title">4. Conformidade do Mandato</span>
                <span
                  className={`badge ${
                    v.checks.mandate_compliance.passed ? 'badge-valid' : 'badge-invalid'
                  }`}
                >
                  {v.checks.mandate_compliance.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="check-card-detail">
                Expirado: <strong>{v.checks.mandate_compliance.expired ? 'Sim' : 'Não'}</strong> ·
                Revogado: <strong>{v.checks.mandate_compliance.revoked ? 'Sim' : 'Não'}</strong>
              </div>
              {v.checks.mandate_compliance.context_divergences.length > 0 && (
                <div className="check-card-detail" style={{ color: '#991b1b' }}>
                  {v.checks.mandate_compliance.context_divergences.join('; ')}
                </div>
              )}
            </div>

            <div className={`check-card ${v.checks.format_consistency.passed ? 'pass' : 'fail'}`}>
              <div className="check-card-head">
                <span className="check-card-title">5. Consistência de Formato</span>
                <span
                  className={`badge ${
                    v.checks.format_consistency.passed ? 'badge-valid' : 'badge-invalid'
                  }`}
                >
                  {v.checks.format_consistency.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="check-card-detail mono">
                Declarado: {v.checks.format_consistency.declared}
              </div>
              <div className="check-card-detail mono">
                Detetado: {v.checks.format_consistency.detected}
              </div>
            </div>
          </div>

          {/* Visual Hierarchy: Legal Identity (.acap-tb) vs Operational Profile + Anti-Transplant Card */}
          <div className="grid-2">
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              {/* Verified Legal Identity (Primary Authority) */}
              <div className="card card-verified">
                <div className="card-header">
                  <div>
                    <h3 className="card-header-title" style={{ color: '#065f46' }}>
                      <Lock size={15} color="#059669" />
                      Identidade Legal Verificada (.acap-tb — Hangalo)
                    </h3>
                    <div className="card-header-sub">
                      Atributos blindados assinados pela chave raiz da Hangalo Tecnologias.
                    </div>
                  </div>
                  <span className="badge badge-valid">Autoridade Verificada</span>
                </div>
                <div className="card-body">
                  {result.legal_identity ? (
                    <div className="kv-list">
                      <span className="kv-key">Razão Social Legal</span>
                      <span className="kv-val" style={{ fontSize: 15 }}>
                        {result.legal_identity.org_name}
                      </span>
                      <span className="kv-key">NIF (Contribuinte)</span>
                      <span className="kv-val mono" style={{ fontSize: 14.5 }}>
                        {result.legal_identity.tax_id}
                      </span>
                      <span className="kv-key">Identificador Org</span>
                      <span className="kv-val mono">{result.legal_identity.org_id}</span>
                      {v.envelope?.mandate && (
                        <>
                          <span className="kv-key">Signatário / Cargo</span>
                          <span className="kv-val">
                            {v.envelope.mandate.author_id} — {v.envelope.mandate.role} (
                            {v.envelope.mandate.scope})
                          </span>
                        </>
                      )}
                    </div>
                  ) : (
                    <span className="field-hint">
                      Identidade legal não resolvida no <code>.acap-tb</code> local.
                    </span>
                  )}
                </div>
              </div>

              {/* Declared Operational Profile (Secondary — explicitly labeled) */}
              <div className="card">
                <div className="card-header">
                  <div>
                    <h3 className="card-header-title">
                      <Building2 size={15} />
                      Dados Operacionais Declarados pela Emissora
                    </h3>
                    <div className="card-header-sub">
                      Metadados de <code>context_claims.company_profile</code> (auto-declarados
                      pelo administrador da empresa cliente).
                    </div>
                  </div>
                  <span className="badge badge-neutral">Declarado</span>
                </div>
                <div className="card-body">
                  {result.declared_company_profile ? (
                    <div className="kv-list">
                      <span className="kv-key">Nome Comercial</span>
                      <span className="kv-val">
                        {result.declared_company_profile.trade_name ?? '—'}
                      </span>
                      <span className="kv-key">Filial / Agência</span>
                      <span className="kv-val">
                        {result.declared_company_profile.branch_name ?? '—'}
                      </span>
                      <span className="kv-key">Email Institucional</span>
                      <span className="kv-val">
                        {result.declared_company_profile.contacts?.email ?? '—'}
                      </span>
                      <span className="kv-key">Telefone</span>
                      <span className="kv-val mono">
                        {result.declared_company_profile.contacts?.phone ?? '—'}
                      </span>
                      <span className="kv-key">Endereço</span>
                      <span className="kv-val">
                        {result.declared_company_profile.contacts?.address ?? '—'}
                      </span>
                      {result.declared_company_profile.center_logo_sha256 && (
                        <>
                          <span className="kv-key">SHA-256 Logótipo QR</span>
                          <span className="kv-val mono">
                            {formatShortHex(result.declared_company_profile.center_logo_sha256)}
                          </span>
                        </>
                      )}
                    </div>
                  ) : (
                    <span className="field-hint">
                      Este documento não incluiu metadados opcionais de <code>company_profile</code>.
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Right: Anti-Transplant VISUAL CONFIRMATION + TrustFloor Audit */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <div className="anti-transplant-box">
                <div className="anti-transplant-header">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                    <Eye size={15} />
                    CONFIRMAÇÃO VISUAL OBRIGATÓRIA (Anti-Transplante)
                  </span>
                  <span className="badge badge-warn">
                    {isPrintedScan ? 'Scan Impresso' : 'Projeção de Impressão'}
                  </span>
                </div>
                <div className="anti-transplant-body">
                  <p style={{ margin: 0, fontSize: 12.5, color: '#334155' }}>
                    Compare cuidadosamente cada campo criptograficamente selado abaixo com o texto
                    impresso no papel físico para descartar colagem ou transplante de código QR
                    entre documentos distintos (v1.2 §6.2):
                  </p>

                  {previewImageUrl && (
                    <img
                      src={previewImageUrl}
                      alt="Imagem digitalizada capturada"
                      style={{
                        maxHeight: 170,
                        objectFit: 'contain',
                        borderRadius: 6,
                        border: '1px solid #cbd5e1',
                        background: '#ffffff',
                      }}
                    />
                  )}

                  {criticalEntries.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                      {criticalEntries.map(([k, val]) => (
                        <div className="critical-field-pill" key={k}>
                          <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                            {k}
                          </span>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 13.5 }}>
                            {String(val)}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="field-hint">
                      Sem <code>critical_fields</code> declarados neste envelope.
                    </div>
                  )}

                  {result.agt_portal_url && (
                    <div
                      style={{
                        marginTop: 6,
                        paddingTop: 10,
                        borderTop: '1px solid #fde68a',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 10,
                      }}
                    >
                      <div style={{ fontSize: 12 }}>
                        <strong>Cruzamento Fiscal AGT Autenticado:</strong>
                        <div className="mono" style={{ fontSize: 11, color: '#64748b', wordBreak: 'break-all' }}>
                          {result.agt_portal_url}
                        </div>
                      </div>
                      <a
                        href={result.agt_portal_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn btn-primary btn-sm"
                      >
                        <ExternalLink size={13} />
                        Abrir Portal AGT
                      </a>
                    </div>
                  )}
                </div>
              </div>

              {/* TrustBundle & Audit Trail */}
              <div className="card">
                <div className="card-header">
                  <h3 className="card-header-title">
                    <Clock size={15} />
                    Trilha de Auditoria, TrustBundle &amp; TrustFloor
                  </h3>
                  <span className="badge badge-neutral mono">
                    Motor v{v.audit_trail.engine_version}
                  </span>
                </div>
                <div className="card-body">
                  <div className="kv-list">
                    <span className="kv-key">TrustBundle Ativo</span>
                    <span className="kv-val mono">
                      v{v.trust_data.version} · seq #{v.trust_data.sequence} (
                      {v.trust_data.age_days} dias)
                    </span>
                    <span className="kv-key">TrustFloor (Anti-Rollback)</span>
                    <span className="kv-val mono">
                      {result.trust_floor ?? workspace.trust_floor
                        ? `max_seq #${
                            (result.trust_floor ?? workspace.trust_floor)!.max_sequence
                          } · ${formatUtcDateTime(
                            (result.trust_floor ?? workspace.trust_floor)!.max_issued_at,
                          )}`
                        : 'Não inicializado'}
                    </span>
                    <span className="kv-key">Estado do Relógio</span>
                    <span className="kv-val">
                      <span
                        className={`badge ${
                          v.audit_trail.clock_status === 'OK'
                            ? 'badge-valid'
                            : v.audit_trail.clock_status === 'DRIFT_WITHIN_TOLERANCE'
                              ? 'badge-warn'
                              : 'badge-invalid'
                        } mono`}
                      >
                        {v.audit_trail.clock_status}
                      </span>
                    </span>
                    <span className="kv-key">Verificado Em</span>
                    <span className="kv-val mono">{formatUtcDateTime(v.audit_trail.verified_at)}</span>
                    <span className="kv-key">Envelope SHA-256</span>
                    <span className="kv-val mono">
                      {formatShortHex(v.envelope?.envelope_sha256, 16, 12)}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {!result && !verifying && !error && (
        <div className="card">
          <div className="card-body" style={{ alignItems: 'center', padding: 30, textAlign: 'center' }}>
            <CheckCircle2 size={32} color="#94a3b8" />
            <div style={{ fontWeight: 700, fontSize: 15 }}>
              Pronto para verificação criptográfica offline
            </div>
            <div style={{ fontSize: 13, color: 'var(--text-muted)', maxWidth: 520 }}>
              Carregue um ficheiro <code>.signed.pdf</code>, uma fotografia de fatura impressa ou
              ative a câmara/webcam para validar as 5 verificações independentes ACAP.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
