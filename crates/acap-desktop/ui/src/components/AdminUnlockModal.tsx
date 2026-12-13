import React, { useState } from 'react';
import { KeyRound, Lock, ShieldCheck, X } from 'lucide-react';
import { acapBridge } from '../api/acapBridge';
import { AcapIpcError } from '../api/types';
import { useModalDialog } from '../utils/useModalDialog';

export interface AdminUnlockModalProps {
  open: boolean;
  adminConfigured: boolean;
  onClose: () => void;
  onUnlocked: (token: string) => void;
  onConfigured?: () => void;
}

export const AdminUnlockModal: React.FC<AdminUnlockModalProps> = ({
  open,
  adminConfigured,
  onClose,
  onUnlocked,
  onConfigured,
}) => {
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { ref, handleCancel, handleClick } = useModalDialog(open, onClose);

  const isSetupMode = !adminConfigured;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (passphrase.trim().length < 6) {
      setError('A credencial de Administrador deve ter pelo menos 6 caracteres.');
      return;
    }
    if (isSetupMode && passphrase !== confirmPassphrase) {
      setError('A confirmação da credencial não coincide.');
      return;
    }

    setBusy(true);
    try {
      if (isSetupMode) {
        await acapBridge.adminConfigurePassphrase(passphrase);
        onConfigured?.();
      }
      const res = await acapBridge.adminUnlock(passphrase);
      setPassphrase('');
      setConfirmPassphrase('');
      onUnlocked(res.admin_token);
      onClose();
    } catch (err) {
      if (err instanceof AcapIpcError) {
        setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={ref} className="modal-card" onCancel={handleCancel} onClick={handleClick} aria-label={isSetupMode ? 'Configurar Modo Administrador' : 'Desbloquear Modo Administrador'}>
      <div>
        <div className="card-header">
          <h3 className="card-header-title">
            {isSetupMode ? <KeyRound size={17} /> : <Lock size={17} />}
            {isSetupMode
              ? 'Configurar Modo Administrador'
              : 'Desbloquear Modo Administrador'}
          </h3>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <form className="card-body" onSubmit={handleSubmit}>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
            {isSetupMode
              ? 'Defina a credencial administrativa local (v1.6 §8.1 / §9.3) para proteger a edição de modelos (.acap-tpl) e do perfil operacional da empresa.'
              : 'A edição de modelos corporativos, posicionamento de QR e perfil operacional exige sessão autenticada de Administrador da Organização.'}
          </p>

          {!acapBridge.isNative() && !isSetupMode && (
            <div className="banner banner-info" style={{ fontSize: 12 }}>
              <span>
                Modo simulação browser ativo — credencial demo predefinida:{' '}
                <strong className="mono">admin1234</strong>
              </span>
            </div>
          )}

          <div className="field-group">
            <label className="field-label" htmlFor="admin-pass-input">
              Credencial / PIN de Administrador
            </label>
            <input
              id="admin-pass-input"
              className="input"
              type="password"
              autoFocus
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Introduza a credencial administrativa"
            />
          </div>

          {isSetupMode && (
            <div className="field-group">
              <label className="field-label" htmlFor="admin-pass-confirm">
                Confirmar Credencial
              </label>
              <input
                id="admin-pass-confirm"
                className="input"
                type="password"
                value={confirmPassphrase}
                onChange={(e) => setConfirmPassphrase(e.target.value)}
                placeholder="Repita a credencial administrativa"
              />
            </div>
          )}

          {error && (
            <div className="banner banner-invalid" style={{ fontSize: 12.5 }}>
              <span>{error}</span>
            </div>
          )}

          <div className="btn-group" style={{ justifyContent: 'flex-end', marginTop: 4 }}>
            <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
              Cancelar
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              <ShieldCheck size={15} />
              {busy
                ? 'A verificar…'
                : isSetupMode
                  ? 'Configurar e Desbloquear'
                  : 'Desbloquear Sessão Admin'}
            </button>
          </div>
        </form>
      </div>
    </dialog>
  );
};
