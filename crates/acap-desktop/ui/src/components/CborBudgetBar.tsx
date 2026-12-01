import React from 'react';
import { AlertCircle, CheckCircle2 } from 'lucide-react';
import type { CborBudgetDto } from '../api/types';

export interface CborBudgetBarProps {
  budget: CborBudgetDto;
  label?: string;
}

export const CborBudgetBar: React.FC<CborBudgetBarProps> = ({
  budget,
  label = 'Orçamento CBOR determinístico (critical_fields)',
}) => {
  const pct = Math.min(100, Math.round((budget.bytes / budget.max_bytes) * 100));
  const over = !budget.within_budget || budget.bytes > budget.max_bytes;
  const near = !over && pct >= 82;
  const fillClass = over ? 'over' : near ? 'near' : 'ok';

  return (
    <div className={`cbor-meter ${over ? 'over' : ''}`}>
      <div className="cbor-meter-header">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          {over ? (
            <AlertCircle size={14} color="#dc2626" />
          ) : (
            <CheckCircle2 size={14} color={near ? '#d97706' : '#059669'} />
          )}
          {label}
        </span>
        <span
          className="mono"
          style={{
            color: over ? '#dc2626' : near ? '#b45309' : '#065f46',
            fontWeight: 700,
          }}
        >
          {budget.bytes} / {budget.max_bytes} B ({pct}%)
        </span>
      </div>

      <div className="cbor-bar-track">
        <div className={`cbor-bar-fill ${fillClass}`} style={{ width: `${pct}%` }} />
      </div>

      {budget.validation_errors.length > 0 && (
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: 3,
            fontSize: 12,
            color: '#991b1b',
            marginTop: 2,
          }}
        >
          {budget.validation_errors.map((err, idx) => (
            <div key={idx}>• {err}</div>
          ))}
        </div>
      )}
    </div>
  );
};
