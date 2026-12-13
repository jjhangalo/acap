import React, { useCallback, useEffect, useState } from 'react';
import {
  Building2,
  Cpu,
  FileSearch,
  FileSignature,
  LayoutTemplate,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
  type LucideIcon,
} from 'lucide-react';
import { acapBridge } from './api/acapBridge';
import type {
  CompanyProfile,
  DocumentTemplate,
  WorkspaceStatusDto,
} from './api/types';
import { AdminUnlockModal } from './components/AdminUnlockModal';
import { ProfileVaultView } from './views/ProfileVaultView';
import { SignView } from './views/SignView';
import { TemplatesStudioView } from './views/TemplatesStudioView';
import { VerifyView } from './views/VerifyView';

type NavTab = 'sign' | 'verify' | 'studio' | 'profile';

const NAV_ITEMS: {
  id: NavTab;
  title: string;
  desc: string;
  topbarSub: string;
  icon: LucideIcon;
}[] = [
  {
    id: 'sign',
    title: 'Assinar Documento',
    desc: 'PDF JUMBF + QR opcional',
    topbarSub: 'Assinatura offline Ed25519 com cobertura exaustiva e projeção CBOR ≤ 256 B',
    icon: FileSignature,
  },
  {
    id: 'verify',
    title: 'Verificar Documento',
    desc: 'PDF, Scan ou Câmara',
    topbarSub: '5 verificações independentes, anti-transplante e cruzamento Portal AGT',
    icon: FileSearch,
  },
  {
    id: 'studio',
    title: 'Templates & Estúdio QR',
    desc: '.acap-tpl + Drag-and-Drop',
    topbarSub: 'Posicionamento seguro com zona AGT (+4 mm) e Pre-Flight Optical Guard',
    icon: LayoutTemplate,
  },
  {
    id: 'profile',
    title: 'Perfil da Empresa & Cofre',
    desc: '.acap-tb, Mandatos & Chaves',
    topbarSub: 'Identidade legal blindada, perfil operacional, TrustFloor e cofre Argon2id',
    icon: Building2,
  },
];

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>('sign');
  const [workspace, setWorkspace] = useState<WorkspaceStatusDto | null>(null);
  const [templates, setTemplates] = useState<DocumentTemplate[]>([]);
  const [companyProfile, setCompanyProfile] = useState<CompanyProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [adminModalOpen, setAdminModalOpen] = useState(false);

  const refreshAll = useCallback(async () => {
    try {
      setLoadError(null);
      const [ws, tpls, prof] = await Promise.all([
        acapBridge.getWorkspaceStatus(),
        acapBridge.listTemplates(),
        acapBridge.getCompanyProfile(),
      ]);
      setWorkspace(ws);
      setTemplates(tpls);
      setCompanyProfile(prof);
      if (!ws.admin_unlocked) {
        setAdminToken(null);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleLockAdmin = async () => {
    await acapBridge.adminLock();
    setAdminToken(null);
    void refreshAll();
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];
  const isNative = acapBridge.isNative();

  return (
    <div className="app-shell">
      {/* Dark Navy Institutional Sidebar */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-row">
            <div className="brand-mark">AC</div>
            <div>
              <div className="brand-title">ACAP Desktop</div>
              <div className="brand-subtitle">Hangalo Tecnologias · v1.6</div>
            </div>
          </div>
        </div>

        {/* Verified Legal Identity Card */}
        <div className="sidebar-org-card">
          <div className="sidebar-org-label">
            <ShieldCheck size={12} />
            Identidade Legal (.acap-tb)
          </div>
          <div className="sidebar-org-name">
            {workspace?.legal_identity?.org_name ?? 'Sem organização ativa'}
          </div>
          <div className="sidebar-org-meta">
            {workspace?.legal_identity
              ? `NIF: ${workspace.legal_identity.tax_id} · ${workspace.legal_identity.org_id}`
              : 'Importe .acap-tb em Perfil & Cofre'}
          </div>
        </div>

        {/* Navigation Menu */}
        <nav className="sidebar-nav">
          <div className="nav-section-label">Operação Documental</div>
          {NAV_ITEMS.slice(0, 2).map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
              >
                <Icon size={18} className="nav-icon" />
                <span className="nav-item-text">
                  <span>{item.title}</span>
                  <span className="nav-item-desc">{item.desc}</span>
                </span>
              </button>
            );
          })}

          <div className="nav-section-label" style={{ marginTop: 8 }}>
            Administração &amp; Segurança
          </div>
          {NAV_ITEMS.slice(2).map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => setActiveTab(item.id)}
              >
                <Icon size={18} className="nav-icon" />
                <span className="nav-item-text">
                  <span>{item.title}</span>
                  <span className="nav-item-desc">{item.desc}</span>
                </span>
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer Status */}
        <div className="sidebar-footer">
          <div className="status-pill-row">
            <span>Motor Runtime</span>
            <span className={`runtime-chip ${isNative ? 'native' : 'browser'}`}>
              <Cpu size={11} />
              {isNative ? 'Tauri v2 Nativo' : 'Simulação Browser'}
            </span>
          </div>
          <div className="status-pill-row">
            <span>TrustBundle / Floor</span>
            <span className="mono" style={{ color: '#e2e8f0', fontSize: 11 }}>
              {workspace?.trust_data
                ? `seq #${workspace.trust_data.sequence} / ≥${
                    workspace.trust_floor?.max_sequence ?? workspace.trust_data.sequence
                  }`
                : 'Não carregado'}
            </span>
          </div>
          <div className="status-pill-row">
            <span>Templates · Registos</span>
            <span className="mono" style={{ color: '#cbd5e1', fontSize: 11 }}>
              {workspace ? `${workspace.templates_count} tpl · ${workspace.records_count} reg` : '—'}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Area */}
      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <h1 className="topbar-title">{currentNav.title}</h1>
            <span className="topbar-subtitle">{currentNav.topbarSub}</span>
          </div>

          <div className="topbar-right">
            {adminToken ? (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleLockAdmin}
                title="Bloquear sessão de Administrador"
              >
                <Unlock size={13} color="#059669" />
                Modo Administrador (Bloquear)
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setAdminModalOpen(true)}
                title="Desbloquear sessão de Administrador"
              >
                <Lock size={13} color="#d97706" />
                Operador Comum · Desbloquear Admin
              </button>
            )}

            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void refreshAll()}
              title="Atualizar estado do espaço de trabalho"
            >
              <RefreshCw size={13} />
            </button>
          </div>
        </header>

        <main className="content-scroll">
          {loading && !workspace ? (
            <div className="page-container">
              <div className="card">
                <div className="card-body" style={{ padding: 36, alignItems: 'center' }}>
                  <span>A carregar espaço de trabalho ACAP Desktop…</span>
                </div>
              </div>
            </div>
          ) : loadError && !workspace ? (
            <div className="page-container">
              <div className="banner banner-invalid">
                <span>Erro ao inicializar ACAP Desktop: {loadError}</span>
              </div>
            </div>
          ) : workspace ? (
            <>
              {activeTab === 'sign' && (
                <SignView
                  workspace={workspace}
                  templates={templates}
                  companyProfile={companyProfile}
                  onWorkspaceChanged={() => void refreshAll()}
                />
              )}
              {activeTab === 'verify' && <VerifyView workspace={workspace} />}
              {activeTab === 'studio' && (
                <TemplatesStudioView
                  workspace={workspace}
                  templates={templates}
                  companyProfile={companyProfile}
                  adminToken={adminToken}
                  onRequestAdminUnlock={() => setAdminModalOpen(true)}
                  onTemplatesChanged={() => void refreshAll()}
                />
              )}
              {activeTab === 'profile' && (
                <ProfileVaultView
                  workspace={workspace}
                  companyProfile={companyProfile}
                  adminToken={adminToken}
                  onRequestAdminUnlock={() => setAdminModalOpen(true)}
                  onAdminLocked={() => {
                    setAdminToken(null);
                    void refreshAll();
                  }}
                  onWorkspaceChanged={() => void refreshAll()}
                />
              )}
            </>
          ) : null}
        </main>
      </div>

      <AdminUnlockModal
        open={adminModalOpen}
        adminConfigured={workspace?.admin_configured ?? false}
        onClose={() => setAdminModalOpen(false)}
        onUnlocked={(token) => {
          setAdminToken(token);
          void refreshAll();
        }}
        onConfigured={() => void refreshAll()}
      />
    </div>
  );
};

export default App;
