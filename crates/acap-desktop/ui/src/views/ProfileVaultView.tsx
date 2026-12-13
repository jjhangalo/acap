import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Building2,
  CheckCircle2,
  FolderSync,
  ImagePlus,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Save,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import { acapBridge } from '../api/acapBridge';
import {
  AcapIpcError,
  type CompanyProfile,
  type QrCaptionMode,
  type SyncReport,
  type WorkspaceStatusDto,
} from '../api/types';
import { base64ToBytes, bytesToBase64, fileToUint8Array } from '../utils/base64';
import { MAX_COMPANY_LOGO_PNG_BYTES, MAX_LOGO_AREA_RATIO } from '../utils/cborBudget';
import {
  formatBytes,
  formatShortHex,
  formatUtcDateTime,
  stalenessLabel,
} from '../utils/formatters';

export interface ProfileVaultViewProps {
  workspace: WorkspaceStatusDto;
  companyProfile: CompanyProfile | null;
  adminToken: string | null;
  onRequestAdminUnlock: () => void;
  onAdminLocked: () => void;
  onWorkspaceChanged: () => void;
}

function emptyProfile(orgId: string): CompanyProfile {
  return {
    schema_version: '1.0',
    org_id: orgId,
    updated_at: new Date().toISOString(),
    trade_name: '',
    branch_name: '',
    contacts: { email: '', phone: '', website: '', address: '' },
    center_logo: null,
    default_qr_style: {
      caption_mode: 'compact_code',
      use_company_logo: false,
      logo_area_ratio: 0.14,
      default_size_mm: 24,
    },
  };
}

export const ProfileVaultView: React.FC<ProfileVaultViewProps> = ({
  workspace,
  companyProfile,
  adminToken,
  onRequestAdminUnlock,
  onAdminLocked,
  onWorkspaceChanged,
}) => {
  const bundleInputRef = useRef<HTMLInputElement | null>(null);
  const mandateInputRef = useRef<HTMLInputElement | null>(null);
  const logoInputRef = useRef<HTMLInputElement | null>(null);

  const isAdmin = Boolean(adminToken);

  const [profileDraft, setProfileDraft] = useState<CompanyProfile>(
    () => companyProfile ?? emptyProfile(workspace.local_org_id ?? ''),
  );
  const [profileFeedback, setProfileFeedback] = useState<{
    tone: 'valid' | 'invalid';
    text: string;
  } | null>(null);
  const [savingProfile, setSavingProfile] = useState(false);
  const [uploadingLogo, setUploadingLogo] = useState(false);

  // TrustBundle & Mandates & LAN sync state
  const [distPubHex, setDistPubHex] = useState(workspace.distributor_pubkey_hex ?? '');
  const [lanDir, setLanDir] = useState(workspace.lan_sync_dir ?? '');
  const [trustFeedback, setTrustFeedback] = useState<{
    tone: 'valid' | 'invalid' | 'warn';
    title: string;
    detail: string;
  } | null>(null);
  const [syncReport, setSyncReport] = useState<SyncReport | null>(null);
  const [syncing, setSyncing] = useState(false);

  // Vault Key creation / import state
  const [vaultMode, setVaultMode] = useState<'generate' | 'import'>('generate');
  const [newKid, setNewKid] = useState(
    `${workspace.local_org_id ?? 'org_ao_5412093'}:usr_operador:2026-11`,
  );
  const [newLabel, setNewLabel] = useState('');
  const [newPassphrase, setNewPassphrase] = useState('');
  const [importSecretHex, setImportSecretHex] = useState('');
  const [vaultFeedback, setVaultFeedback] = useState<{
    tone: 'valid' | 'invalid';
    text: string;
  } | null>(null);
  const [vaultBusy, setVaultBusy] = useState(false);

  useEffect(() => {
    setProfileDraft(
      companyProfile
        ? structuredClone(companyProfile)
        : emptyProfile(workspace.local_org_id ?? ''),
    );
  }, [companyProfile, workspace.local_org_id]);

  useEffect(() => {
    setDistPubHex(workspace.distributor_pubkey_hex ?? '');
  }, [workspace.distributor_pubkey_hex]);

  useEffect(() => {
    setLanDir(workspace.lan_sync_dir ?? '');
  }, [workspace.lan_sync_dir]);

  const handleSaveProfile = async () => {
    if (!adminToken) {
      onRequestAdminUnlock();
      return;
    }
    setSavingProfile(true);
    setProfileFeedback(null);
    try {
      const saved = await acapBridge.saveCompanyProfile(adminToken, {
        ...profileDraft,
        org_id: workspace.legal_identity?.org_id ?? profileDraft.org_id,
      });
      setProfileDraft(saved);
      onWorkspaceChanged();
      setProfileFeedback({
        tone: 'valid',
        text: 'Perfil operacional guardado em profile/company_profile.json e pronto para replicação LAN.',
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setProfileFeedback({ tone: 'invalid', text: msg });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleUploadLogo = async (file: File) => {
    if (!adminToken) {
      onRequestAdminUnlock();
      return;
    }
    setUploadingLogo(true);
    setProfileFeedback(null);
    try {
      const bytes = await fileToUint8Array(file);
      const logo = await acapBridge.uploadCompanyLogo(
        adminToken,
        bytesToBase64(bytes),
        profileDraft.default_qr_style.logo_area_ratio,
      );
      setProfileDraft((prev) => ({
        ...prev,
        center_logo: logo,
        default_qr_style: { ...prev.default_qr_style, use_company_logo: true },
      }));
      onWorkspaceChanged();
      const pngLen = base64ToBytes(logo.png_base64).length;
      setProfileFeedback({
        tone: 'valid',
        text: `Logótipo normalizado para PNG opaco (${formatBytes(pngLen)} / 32 KiB) e aprovado no Pre-Flight Optical Readability Guard!`,
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setProfileFeedback({ tone: 'invalid', text: msg });
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleSaveDistributorPubkey = async () => {
    setTrustFeedback(null);
    try {
      await acapBridge.configureDistributorPubkey(distPubHex);
      onWorkspaceChanged();
      setTrustFeedback({
        tone: 'valid',
        title: 'Chave Raiz Hangalo (hangalo.pub) atualizada',
        detail: 'Todos os pacotes .acap-tb serão verificados contra esta chave Ed25519.',
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setTrustFeedback({ tone: 'invalid', title: 'Erro ao configurar hangalo.pub', detail: msg });
    }
  };

  const handleApplyTrustBundle = async (file: File) => {
    setTrustFeedback(null);
    try {
      const bytes = await fileToUint8Array(file);
      const res = await acapBridge.applyTrustBundle(bytesToBase64(bytes));
      onWorkspaceChanged();
      setTrustFeedback({
        tone: 'valid',
        title: `TrustBundle v${res.trust_data.version} aplicado (sequence #${res.trust_data.sequence})`,
        detail: `TrustFloor avançado atomicamente para max_sequence #${res.trust_floor.max_sequence} (${res.organizations_count} organizações verificadas).`,
      });
    } catch (err) {
      if (err instanceof AcapIpcError && err.code === 'TRUST_BUNDLE_ROLLBACK_REJECTED') {
        const d = err.details ?? {};
        setTrustFeedback({
          tone: 'invalid',
          title: 'TrustBundleRollbackRejected — Tentativa de Downgrade Bloqueada!',
          detail: `${err.message}${
            d.floor_seq !== undefined
              ? ` (Recebido seq #${String(d.bundle_seq ?? '?')} < TrustFloor max_seq #${String(
                  d.floor_seq,
                )}).`
              : ''
          }`,
        });
      } else {
        const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
        setTrustFeedback({ tone: 'invalid', title: 'Falha ao aplicar .acap-tb', detail: msg });
      }
    }
  };

  const handleImportMandate = async (file: File) => {
    setTrustFeedback(null);
    try {
      const bytes = await fileToUint8Array(file);
      const mnd = await acapBridge.importMandate(bytesToBase64(bytes));
      onWorkspaceChanged();
      setTrustFeedback({
        tone: 'valid',
        title: `Mandato ${mnd.mandate_id} importado`,
        detail: `Signatário: ${mnd.author_id} (${mnd.role}) · Escopo: ${mnd.scope} · Válido até ${formatUtcDateTime(
          mnd.expires_at,
        )}.`,
      });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setTrustFeedback({ tone: 'invalid', title: 'Erro ao importar .acap-mnd', detail: msg });
    }
  };

  const handleSaveLanDirAndSync = async (runSync: boolean) => {
    setSyncing(true);
    setTrustFeedback(null);
    try {
      await acapBridge.setLanSyncDir(lanDir.trim() || null);
      if (runSync) {
        const report = await acapBridge.syncLanWorkspace();
        setSyncReport(report);
        setTrustFeedback({
          tone: 'valid',
          title: 'Sincronização LAN / USB concluída',
          detail: `Registos: +${report.pulled_from_lan} recebidos / ↑${report.pushed_to_lan} enviados · Templates: +${report.templates_pulled} / ↑${report.templates_pushed}.`,
        });
      } else {
        setTrustFeedback({
          tone: 'valid',
          title: 'Diretório LAN / USB guardado',
          detail: lanDir.trim()
            ? `Caminho configurado: ${lanDir.trim()}`
            : 'Sincronização LAN desativada.',
        });
      }
      onWorkspaceChanged();
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setTrustFeedback({ tone: 'invalid', title: 'Erro de Sincronização LAN', detail: msg });
    } finally {
      setSyncing(false);
    }
  };

  const handleVaultSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultBusy(true);
    setVaultFeedback(null);
    try {
      if (vaultMode === 'generate') {
        const created = await acapBridge.vaultGenerateKey(newKid, newLabel, newPassphrase);
        setVaultFeedback({
          tone: 'valid',
          text: `Par Ed25519 gerado e selado no cofre (${created.kid}). Chave pública: ${formatShortHex(
            created.public_key_hex,
            14,
            10,
          )} — registe esta chave pública junto da Hangalo para pré-registo no .acap-tb.`,
        });
      } else {
        const imported = await acapBridge.vaultImportKey(
          newKid,
          newLabel,
          newPassphrase,
          importSecretHex,
        );
        setVaultFeedback({
          tone: 'valid',
          text: `Chave privada importada e selada com Argon2id + ChaCha20-Poly1305 (${imported.kid}).`,
        });
        setImportSecretHex('');
      }
      setNewPassphrase('');
      setNewLabel('');
      onWorkspaceChanged();
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setVaultFeedback({ tone: 'invalid', text: msg });
    } finally {
      setVaultBusy(false);
    }
  };

  const handleDeleteVaultKey = async (kid: string) => {
    setVaultFeedback(null);
    try {
      await acapBridge.vaultDeleteKey(kid);
      onWorkspaceChanged();
      setVaultFeedback({ tone: 'valid', text: `Chave "${kid}" removida do cofre local.` });
    } catch (err) {
      const msg = err instanceof AcapIpcError ? `[${err.code}] ${err.message}` : String(err);
      setVaultFeedback({ tone: 'invalid', text: msg });
    }
  };

  const handleLockAdmin = async () => {
    await acapBridge.adminLock();
    onAdminLocked();
  };

  const bundleStale = workspace.trust_data
    ? stalenessLabel(workspace.trust_data.staleness_tier)
    : null;
  const logoBytesLen = profileDraft.center_logo
    ? base64ToBytes(profileDraft.center_logo.png_base64).length
    : 0;

  return (
    <div className="page-container">
      {/* TOP ROW: Strict Security Separation (v1.6 §8.1) */}
      <div className="grid-2">
        {/* 1. Legal Identity (Strictly Read-Only from Hangalo .acap-tb) */}
        <div className="card card-verified">
          <div className="card-header">
            <div>
              <h2 className="card-header-title" style={{ color: '#065f46' }}>
                <Lock size={16} color="#059669" />
                Identidade Legal (Somente Leitura — Hangalo .acap-tb)
              </h2>
              <div className="card-header-sub">
                Atributos jurídicos blindados — imutáveis na GUI local (v1.6 §8.1).
              </div>
            </div>
            <span className="badge badge-valid">Blindado</span>
          </div>
          <div className="card-body">
            {workspace.organizations.length > 1 && (
              <div className="field-group">
                <label className="field-label">Organização Local Ativa no Posto</label>
                <select
                  className="select"
                  value={workspace.local_org_id ?? ''}
                  onChange={async (e) => {
                    await acapBridge.setLocalOrgId(e.target.value);
                    onWorkspaceChanged();
                  }}
                >
                  {workspace.organizations.map((o) => (
                    <option key={o.org_id} value={o.org_id}>
                      {o.org_name} (NIF: {o.tax_id})
                    </option>
                  ))}
                </select>
              </div>
            )}

            {workspace.legal_identity ? (
              <div className="kv-list">
                <span className="kv-key">Identificador (org_id)</span>
                <span className="kv-val mono">{workspace.legal_identity.org_id}</span>
                <span className="kv-key">Razão Social (org_name)</span>
                <span className="kv-val" style={{ fontSize: 15 }}>
                  {workspace.legal_identity.org_name}
                </span>
                <span className="kv-key">NIF (tax_id)</span>
                <span className="kv-val mono" style={{ fontSize: 14.5 }}>
                  {workspace.legal_identity.tax_id}
                </span>
                <span className="kv-key">Chave Raiz Org</span>
                <span className="kv-val mono">
                  {formatShortHex(workspace.legal_org_root_pubkey, 16, 12)}
                </span>
              </div>
            ) : (
              <div className="banner banner-warn">
                <span>Nenhuma identidade legal ativa.</span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => bundleInputRef.current?.click()}
                >
                  <Upload size={13} />
                  Importar .acap-tb
                </button>
              </div>
            )}

            {Object.keys(workspace.pre_registered_author_keys).length > 0 && (
              <div>
                <div className="field-label" style={{ marginBottom: 6 }}>
                  Chaves de Signatário Pré-Registadas no .acap-tb
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  {Object.entries(workspace.pre_registered_author_keys).map(([kid, pub]) => (
                    <div
                      key={kid}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 8,
                        padding: '6px 9px',
                        borderRadius: 6,
                        background: '#ffffff',
                        border: '1px solid var(--verdict-valid-border)',
                        fontSize: 12,
                      }}
                    >
                      <span className="mono" style={{ fontWeight: 600 }}>
                        {kid}
                      </span>
                      <span className="mono" style={{ color: 'var(--text-muted)' }}>
                        {formatShortHex(pub, 8, 6)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="field-hint">
              Alterações à Razão Social, NIF ou chave raiz exigem revalidação documental e emissão
              de novo <code>.acap-tb</code> assinado pela Hangalo Tecnologias.
            </div>
          </div>
        </div>

        {/* 2. Operational Profile (Admin-Editable CompanyProfile) */}
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-header-title">
                <Building2 size={16} />
                Perfil Operacional (Editável por Administrador)
              </h2>
              <div className="card-header-sub">
                Gravado em <code>profile/company_profile.json</code> e injetado em{' '}
                <code>context_claims.company_profile</code>.
              </div>
            </div>
            {isAdmin ? (
              <span className="badge badge-valid">
                <Unlock size={11} />
                Admin Ativo
              </span>
            ) : (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={onRequestAdminUnlock}
              >
                <Lock size={12} />
                Desbloquear Admin
              </button>
            )}
          </div>
          <div className="card-body">
            <div className="field-row">
              <div className="field-group">
                <label className="field-label">Nome Comercial / Marca (trade_name)</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={profileDraft.trade_name ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({ ...p, trade_name: e.target.value }))
                  }
                />
              </div>
              <div className="field-group">
                <label className="field-label">Filial / Agência / Departamento</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={profileDraft.branch_name ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({ ...p, branch_name: e.target.value }))
                  }
                />
              </div>
            </div>

            <div className="field-row">
              <div className="field-group">
                <label className="field-label">Email Institucional</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={profileDraft.contacts.email ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      contacts: { ...p.contacts, email: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field-group">
                <label className="field-label">Telefone</label>
                <input
                  className="input mono"
                  disabled={!isAdmin}
                  value={profileDraft.contacts.phone ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      contacts: { ...p.contacts, phone: e.target.value },
                    }))
                  }
                />
              </div>
            </div>

            <div className="field-row">
              <div className="field-group">
                <label className="field-label">Website</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={profileDraft.contacts.website ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      contacts: { ...p.contacts, website: e.target.value },
                    }))
                  }
                />
              </div>
              <div className="field-group">
                <label className="field-label">Endereço Físico</label>
                <input
                  className="input"
                  disabled={!isAdmin}
                  value={profileDraft.contacts.address ?? ''}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      contacts: { ...p.contacts, address: e.target.value },
                    }))
                  }
                />
              </div>
            </div>

            <div className="divider" />

            {/* Center QR Logo Upload (<= 32 KiB + Pre-Flight) */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 14,
                padding: 12,
                borderRadius: 8,
                border: '1px solid var(--border-default)',
                background: 'var(--bg-subtle)',
              }}
            >
              <div
                style={{
                  width: 64,
                  height: 64,
                  borderRadius: 8,
                  border: '1px solid var(--border-strong)',
                  background: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  overflow: 'hidden',
                  flexShrink: 0,
                }}
              >
                {profileDraft.center_logo ? (
                  <img
                    src={`data:image/png;base64,${profileDraft.center_logo.png_base64}`}
                    alt="Logótipo central QR"
                    style={{ width: '100%', height: '100%', objectFit: 'contain' }}
                  />
                ) : (
                  <ImagePlus size={22} color="#94a3b8" />
                )}
              </div>

              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 700, fontSize: 13 }}>
                  Logótipo Central do QR (&le; {formatBytes(MAX_COMPANY_LOGO_PNG_BYTES)})
                </div>
                {profileDraft.center_logo ? (
                  <div className="mono field-hint" style={{ marginTop: 2 }}>
                    PNG opaco · {formatBytes(logoBytesLen)} · SHA-256:{' '}
                    {formatShortHex(profileDraft.center_logo.sha256_hex, 10, 6)} ·{' '}
                    <span style={{ color: '#059669', fontWeight: 700 }}>Pré-voo PASS</span>
                  </div>
                ) : (
                  <div className="field-hint">
                    PNG ou JPEG normalizado sobre fundo branco opaco e validado no Pre-Flight
                    Optical Guard (Nível H, &le; 16% área).
                  </div>
                )}
                <div className="btn-group" style={{ marginTop: 8 }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={!isAdmin || uploadingLogo}
                    onClick={() => logoInputRef.current?.click()}
                  >
                    <Upload size={13} />
                    {uploadingLogo ? 'A validar pré-voo…' : 'Carregar Logótipo PNG/JPEG'}
                  </button>
                  <input
                    ref={logoInputRef}
                    type="file"
                    accept="image/png,image/jpeg"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (f) await handleUploadLogo(f);
                      e.target.value = '';
                    }}
                  />
                  {profileDraft.center_logo && isAdmin && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() =>
                        setProfileDraft((p) => ({
                          ...p,
                          center_logo: null,
                          default_qr_style: { ...p.default_qr_style, use_company_logo: false },
                        }))
                      }
                    >
                      Remover
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* Default QR Style */}
            <div className="field-row">
              <div className="field-group">
                <label className="field-label">Estilo Padrão do QR</label>
                <select
                  className="select"
                  disabled={!isAdmin}
                  value={profileDraft.default_qr_style.caption_mode}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      default_qr_style: {
                        ...p.default_qr_style,
                        caption_mode: e.target.value as QrCaptionMode,
                      },
                    }))
                  }
                >
                  <option value="compact_code">Compacto (v1.6 Padrão)</option>
                  <option value="expanded_banner">Banner Expandido</option>
                  <option value="qr_only">Só QR</option>
                </select>
              </div>
              <div className="field-group">
                <label className="field-label">
                  Rácio Logótipo ({Math.round(profileDraft.default_qr_style.logo_area_ratio * 100)}
                  % &le; 16%)
                </label>
                <input
                  type="range"
                  min={0.08}
                  max={MAX_LOGO_AREA_RATIO}
                  step={0.01}
                  disabled={!isAdmin}
                  value={profileDraft.default_qr_style.logo_area_ratio}
                  onChange={(e) =>
                    setProfileDraft((p) => ({
                      ...p,
                      default_qr_style: {
                        ...p.default_qr_style,
                        logo_area_ratio: Math.min(MAX_LOGO_AREA_RATIO, Number(e.target.value)),
                      },
                    }))
                  }
                />
              </div>
            </div>

            {profileFeedback && (
              <div className={`banner banner-${profileFeedback.tone}`} style={{ fontSize: 12.5 }}>
                <span>{profileFeedback.text}</span>
              </div>
            )}

            <div className="btn-group" style={{ justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!isAdmin || savingProfile}
                onClick={handleSaveProfile}
              >
                <Save size={15} />
                {savingProfile ? 'A guardar…' : 'Guardar Perfil Operacional'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* BOTTOM ROW: Chaves do Cofre | Mandatos, TrustBundle/TrustFloor & LAN Sync + Sessão Admin */}
      <div className="grid-2">
        {/* Local Encrypted Vault */}
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-header-title">
                <KeyRound size={16} />
                Chaves do Cofre (Argon2id + ChaCha20-Poly1305)
              </h2>
              <div className="card-header-sub">
                Chaves privadas Ed25519 seladas em disco (0600) com zeroização automática após
                assinatura.
              </div>
            </div>
            <span className="badge badge-neutral mono">{workspace.vault_keys.length} chaves</span>
          </div>
          <div className="card-body">
            {/* Existing Sealed Keys */}
            {workspace.vault_keys.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {workspace.vault_keys.map((k) => (
                  <div
                    key={k.kid}
                    style={{
                      padding: '10px 12px',
                      borderRadius: 8,
                      border: '1px solid var(--border-default)',
                      background: 'var(--bg-subtle)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 10,
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div className="mono" style={{ fontWeight: 700, fontSize: 12.5 }}>
                        {k.kid}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{k.label}</div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        Pub: {formatShortHex(k.public_key_hex, 12, 8)} · {k.kdf} · {k.cipher}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleDeleteVaultKey(k.kid)}
                      title="Eliminar chave selada do cofre"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="banner banner-warn" style={{ fontSize: 12.5 }}>
                <div className="banner-content">
                  <AlertTriangle size={16} />
                  <span>
                    Nenhuma chave de signatário selada no cofre local. Gere um novo par
                    Ed25519 no formulário abaixo.
                  </span>
                </div>
              </div>
            )}

            <div className="divider" />

            {/* Generate or Import Key Form */}
            <div className="btn-group">
              <button
                type="button"
                className={`btn btn-sm ${
                  vaultMode === 'generate' ? 'btn-primary' : 'btn-secondary'
                }`}
                onClick={() => setVaultMode('generate')}
              >
                <Plus size={13} />
                Gerar Novo Par Ed25519
              </button>
              <button
                type="button"
                className={`btn btn-sm ${
                  vaultMode === 'import' ? 'btn-primary' : 'btn-secondary'
                }`}
                onClick={() => setVaultMode('import')}
              >
                <Upload size={13} />
                Importar Chave Existente (Hex)
              </button>
            </div>

            <form onSubmit={handleVaultSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="field-row">
                <div className="field-group">
                  <label className="field-label">Identificador da Chave (KID)</label>
                  <input
                    className="input mono"
                    required
                    value={newKid}
                    onChange={(e) => setNewKid(e.target.value)}
                    placeholder="org_ao_5412093:usr_ana:2026-11"
                  />
                </div>
                <div className="field-group">
                  <label className="field-label">Etiqueta / Titular</label>
                  <input
                    className="input"
                    value={newLabel}
                    onChange={(e) => setNewLabel(e.target.value)}
                    placeholder="Ana Silva — Contabilidade"
                  />
                </div>
              </div>

              {vaultMode === 'import' && (
                <div className="field-group">
                  <label className="field-label">Chave Privada Ed25519 (64 hex / 32 bytes)</label>
                  <input
                    className="input mono"
                    type="password"
                    required
                    value={importSecretHex}
                    onChange={(e) => setImportSecretHex(e.target.value)}
                    placeholder="64 caracteres hexadecimais (zeroizados após selagem)"
                  />
                </div>
              )}

              <div className="field-group">
                <label className="field-label">Frase-Passe de Selagem Argon2id</label>
                <input
                  className="input"
                  type="password"
                  required
                  minLength={6}
                  value={newPassphrase}
                  onChange={(e) => setNewPassphrase(e.target.value)}
                  placeholder="Mínimo 6 caracteres (protege o ficheiro .acap-vault)"
                />
              </div>

              {vaultFeedback && (
                <div className={`banner banner-${vaultFeedback.tone}`} style={{ fontSize: 12.5 }}>
                  <span>{vaultFeedback.text}</span>
                </div>
              )}

              <div className="btn-group" style={{ justifyContent: 'flex-end' }}>
                <button type="submit" className="btn btn-emerald btn-sm" disabled={vaultBusy}>
                  <KeyRound size={14} />
                  {vaultBusy
                    ? 'A selar com Argon2id…'
                    : vaultMode === 'generate'
                      ? 'Gerar e Selar Chave no Cofre'
                      : 'Importar e Selar Chave no Cofre'}
                </button>
              </div>
            </form>
          </div>
        </div>

        {/* Mandatos, TrustBundle/TrustFloor & LAN Sync + Sessão Admin */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* TrustBundle, TrustFloor, Mandates & LAN Sync */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-header-title">
                  <Shield size={16} />
                  Mandatos, TrustBundle/TrustFloor (.acap-tb) &amp; Sincronização LAN
                </h2>
                <div className="card-header-sub">
                  Piso monotónico anti-rollback persistente (<code>trust_floor.json</code>) e
                  repositório de mandatos <code>.acap-mnd</code>.
                </div>
              </div>
            </div>
            <div className="card-body">
              {trustFeedback && (
                <div className={`banner banner-${trustFeedback.tone}`}>
                  <div className="banner-content">
                    {trustFeedback.tone === 'valid' ? (
                      <CheckCircle2 size={17} style={{ flexShrink: 0, marginTop: 1 }} />
                    ) : (
                      <ShieldAlert size={17} style={{ flexShrink: 0, marginTop: 1 }} />
                    )}
                    <div style={{ fontSize: 12.5 }}>
                      <div style={{ fontWeight: 700 }}>{trustFeedback.title}</div>
                      <div>{trustFeedback.detail}</div>
                    </div>
                  </div>
                </div>
              )}

              {/* Active TrustBundle & TrustFloor */}
              <div
                style={{
                  padding: 13,
                  borderRadius: 8,
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-default)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong style={{ fontSize: 13 }}>TrustBundle Ativo &amp; TrustFloor</strong>
                  {bundleStale && (
                    <span
                      className={`badge ${
                        bundleStale.tone === 'valid'
                          ? 'badge-valid'
                          : bundleStale.tone === 'warn'
                            ? 'badge-warn'
                            : 'badge-invalid'
                      }`}
                    >
                      {bundleStale.label}
                    </span>
                  )}
                </div>

                <div className="kv-list" style={{ fontSize: 12.5 }}>
                  <span className="kv-key">Versão / Sequence</span>
                  <span className="kv-val mono">
                    {workspace.trust_data
                      ? `v${workspace.trust_data.version} · seq #${workspace.trust_data.sequence} (${workspace.trust_data.age_days}d)`
                      : 'Não carregado'}
                  </span>
                  <span className="kv-key">Emitido Em</span>
                  <span className="kv-val mono">
                    {formatUtcDateTime(workspace.trust_data?.issued_at)}
                  </span>
                  <span className="kv-key">TrustFloor (High-Water)</span>
                  <span className="kv-val mono">
                    {workspace.trust_floor
                      ? `max_seq #${workspace.trust_floor.max_sequence} · v${workspace.trust_floor.last_version}`
                      : 'Ainda sem piso gravado'}
                  </span>
                </div>

                <div className="btn-group" style={{ marginTop: 4 }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => bundleInputRef.current?.click()}
                  >
                    <Upload size={13} />
                    Aplicar Novo .acap-tb
                  </button>
                  <input
                    ref={bundleInputRef}
                    type="file"
                    accept=".acap-tb,.cbor,.json,application/octet-stream"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (f) await handleApplyTrustBundle(f);
                      e.target.value = '';
                    }}
                  />

                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => mandateInputRef.current?.click()}
                  >
                    <Upload size={13} />
                    Importar Mandato .acap-mnd
                  </button>
                  <input
                    ref={mandateInputRef}
                    type="file"
                    accept=".acap-mnd,.cbor,application/octet-stream"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (f) await handleImportMandate(f);
                      e.target.value = '';
                    }}
                  />
                </div>
              </div>

              {/* Pinned Distributor Key (hangalo.pub) */}
              <div className="field-group">
                <label className="field-label">Chave Pública Raiz Hangalo (hangalo.pub · 64 hex)</label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    className="input mono"
                    value={distPubHex}
                    onChange={(e) => setDistPubHex(e.target.value)}
                    placeholder="64 caracteres hexadecimais Ed25519"
                  />
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleSaveDistributorPubkey}
                  >
                    Guardar
                  </button>
                </div>
              </div>

              {/* Imported Mandates Table */}
              <div>
                <div className="field-label" style={{ marginBottom: 6 }}>
                  Mandatos Corporativos Importados ({workspace.mandates.length})
                </div>
                {workspace.mandates.length > 0 ? (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Mandato</th>
                        <th>Signatário / Cargo</th>
                        <th>Validade</th>
                        <th>Estado</th>
                      </tr>
                    </thead>
                    <tbody>
                      {workspace.mandates.map((m) => (
                        <tr key={m.mandate_id}>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {m.mandate_id}
                          </td>
                          <td>
                            <div style={{ fontWeight: 600 }}>{m.author_id}</div>
                            <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{m.role}</div>
                          </td>
                          <td className="mono" style={{ fontSize: 11.5 }}>
                            {m.expires_at.slice(0, 10)}
                          </td>
                          <td>
                            {m.is_revoked ? (
                              <span className="badge badge-invalid">Revogado</span>
                            ) : m.is_expired ? (
                              <span className="badge badge-warn">Expirado</span>
                            ) : (
                              <span className="badge badge-valid">
                                Ativo{m.has_vault_key ? ' + Chave' : ''}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <div className="field-hint">
                    Nenhum mandato .acap-mnd importado neste posto.{' '}
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => mandateInputRef.current?.click()}
                    >
                      <Upload size={13} />
                      Importar Mandato .acap-mnd
                    </button>
                  </div>
                )}
              </div>

              <div className="divider" />

              {/* LAN / USB Workspace Sync */}
              <div className="field-group">
                <label className="field-label">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <FolderSync size={14} />
                    Diretório Partilhado LAN / Unidade USB (GenerationStore + Templates)
                  </span>
                  <span className="mono field-hint">{workspace.records_count} registos locais</span>
                </label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    className="input mono"
                    value={lanDir}
                    onChange={(e) => setLanDir(e.target.value)}
                    placeholder="/mnt/lan-acap/sede ou \\servidor\acap-store"
                  />
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={syncing}
                    onClick={() => handleSaveLanDirAndSync(false)}
                  >
                    Definir
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={syncing || !lanDir.trim()}
                    onClick={() => handleSaveLanDirAndSync(true)}
                  >
                    <RefreshCw size={13} />
                    {syncing ? 'A sincronizar…' : 'Sincronizar Agora'}
                  </button>
                </div>
                <div className="field-hint mono">
                  Última sincronização:{' '}
                  {formatUtcDateTime(syncReport?.synced_at ?? workspace.sync_state.last_sync_at)}
                </div>
              </div>
            </div>
          </div>

          {/* Admin Governance Card */}
          <div className="card">
            <div className="card-header">
              <h2 className="card-header-title">
                <ShieldCheck size={16} />
                Controlo de Sessão — Modo Administrador (v1.6 §9.3)
              </h2>
              <span className={`badge ${isAdmin ? 'badge-valid' : 'badge-warn'}`}>
                {isAdmin ? 'Desbloqueado' : 'Operador Comum'}
              </span>
            </div>
            <div className="card-body">
              <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
                {workspace.admin_configured
                  ? isAdmin
                    ? 'Sessão de Administrador ativa neste posto. Bloqueie antes de entregar o posto a um operador comum.'
                    : 'Credencial de Administrador configurada. Desbloqueie para editar templates (.acap-tpl) e o perfil operacional.'
                  : 'O Modo Administrador ainda não está configurado neste posto. Configure uma credencial local para proteger templates e perfil.'}
              </p>
              <div className="btn-group">
                {isAdmin ? (
                  <button type="button" className="btn btn-danger btn-sm" onClick={handleLockAdmin}>
                    <Lock size={14} />
                    Bloquear Modo Administrador
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={onRequestAdminUnlock}
                  >
                    <Unlock size={14} />
                    {workspace.admin_configured
                      ? 'Desbloquear Modo Administrador'
                      : 'Configurar Credencial de Administrador'}
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
