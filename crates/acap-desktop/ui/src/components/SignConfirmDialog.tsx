import React from 'react';
import { ShieldCheck } from 'lucide-react';
import type { SignReview } from '../utils/signReview';
import { useModalDialog } from '../utils/useModalDialog';

export interface SignConfirmDialogProps {
  open: boolean;
  review: SignReview;
  qrPreviewPngBase64?: string | null;
  signing: boolean;
  onClose: () => void;
  onConfirm: () => void;
}

export const SignConfirmDialog: React.FC<SignConfirmDialogProps> = ({
  open,
  review,
  qrPreviewPngBase64,
  signing,
  onClose,
  onConfirm,
}) => {
  const { ref, handleCancel, handleClick } = useModalDialog(open, onClose);
  return (
    <dialog
      ref={ref}
      className="modal-card modal-card-wide"
      onCancel={handleCancel}
      onClick={handleClick}
      aria-label="Confirmar assinatura"
    >
      <div>
        <div className="card-header">
          <h3 className="card-header-title">
            <ShieldCheck size={17} />
            Confirmar assinatura
          </h3>
        </div>
        <div className="card-body">
          <div className="kv-list">
            <span className="kv-key">Signatário (KID)</span>
            <span className="kv-val mono">{review.signerKid || '—'}</span>
            <span className="kv-key">Mandato</span>
            <span className="kv-val mono">{review.mandateId || '—'}</span>
            <span className="kv-key">Modelo</span>
            <span className="kv-val">{review.templateName ?? 'Modo Livre / Ad-Hoc'}</span>
            <span className="kv-key">Campos críticos</span>
            <span className="kv-val">{review.criticalFieldCount}</span>
            <span className="kv-key">CBOR (críticos selados)</span>
            <span className="kv-val mono">
              {review.cborBytes} / {review.cborMaxBytes} B
            </span>
            <span className="kv-key">QR visível</span>
            <span className="kv-val">
              {review.includeVisibleQr
                ? (review.qrPlacementSummary ?? '—')
                : 'Não — apenas .signed.pdf digital'}
            </span>
          </div>

          {review.includeVisibleQr && qrPreviewPngBase64 && (
            <img
              src={`data:image/png;base64,${qrPreviewPngBase64}`}
              alt="Pré-visualização do QR"
              style={{ width: 96, height: 96, objectFit: 'contain' }}
            />
          )}

          <div className="btn-group" style={{ justifyContent: 'flex-end', marginTop: 4 }}>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={onClose}
              disabled={signing}
              autoFocus
            >
              Cancelar
            </button>
            <button
              type="button"
              className="btn btn-emerald"
              onClick={onConfirm}
              disabled={!review.canSign || signing}
            >
              <ShieldCheck size={15} />
              {signing ? 'A assinar criptograficamente…' : 'Assinar'}
            </button>
          </div>
        </div>
      </div>
    </dialog>
  );
};
