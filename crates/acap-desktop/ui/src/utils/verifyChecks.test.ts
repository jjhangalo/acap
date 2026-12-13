import { describe, expect, it } from 'vitest';
import {
  buildVerifyCheckRows,
  selectCheckRow,
  selectedRow,
  type VerifyCheckExtras,
  type VerifyCheckSource,
} from './verifyChecks';

const v: VerifyCheckSource = {
  checks: {
    integrity: { passed: true },
    author_signature: { passed: true },
    corporate_authority: { passed: false },
    mandate_compliance: { passed: true },
    format_consistency: { passed: true },
  },
  audit_trail: { clock_status: 'DRIFT_WITHIN_TOLERANCE' },
};

const result: VerifyCheckExtras = {
  legal_identity: { org_id: 'org-1', org_name: 'Hangalo', tax_id: '5000' },
  declared_company_profile: null,
  agt_portal_url: null,
};

describe('buildVerifyCheckRows', () => {
  it('returns rows in plan order with literal states (agt absent and drift indeterminate)', () => {
    const rows = buildVerifyCheckRows(v, result);
    expect(rows.map((r) => r.id)).toEqual([
      'integrity',
      'author_signature',
      'corporate_authority',
      'mandate_compliance',
      'format_consistency',
      'legal_identity',
      'declared_profile',
      'agt_crosscheck',
      'trust_clock',
    ]);
    expect(rows.map((r) => r.state)).toEqual([
      'pass',
      'pass',
      'fail',
      'pass',
      'pass',
      'pass',
      'indeterminate',
      'indeterminate',
      'indeterminate',
    ]);
    expect(rows).toEqual([
      { id: 'integrity', title: 'Integridade', state: 'pass' },
      { id: 'author_signature', title: 'Assinatura do Signatário', state: 'pass' },
      { id: 'corporate_authority', title: 'Autoridade Corporativa', state: 'fail' },
      { id: 'mandate_compliance', title: 'Conformidade do Mandato', state: 'pass' },
      { id: 'format_consistency', title: 'Consistência de Formato', state: 'pass' },
      { id: 'legal_identity', title: 'Identidade Legal Verificada', state: 'pass' },
      {
        id: 'declared_profile',
        title: 'Perfil Declarado pela Emissora',
        state: 'indeterminate',
      },
      { id: 'agt_crosscheck', title: 'Cruzamento Fiscal AGT', state: 'indeterminate' },
      { id: 'trust_clock', title: 'Estado do Relógio', state: 'indeterminate' },
    ]);
  });

  it('agt present passes and clock OK passes', () => {
    const rows = buildVerifyCheckRows(
      { ...v, audit_trail: { clock_status: 'OK' } },
      { ...result, agt_portal_url: 'https://agt.example/portal' },
    );
    expect(rows.find((r) => r.id === 'agt_crosscheck')?.state).toBe('pass');
    expect(rows.find((r) => r.id === 'trust_clock')?.state).toBe('pass');
  });

  it('clock anomaly fails', () => {
    const rows = buildVerifyCheckRows(
      { ...v, audit_trail: { clock_status: 'ANOMALY_DETECTED' } },
      result,
    );
    expect(rows.find((r) => r.id === 'trust_clock')?.state).toBe('fail');
  });
});

describe('selectCheckRow / selectedRow', () => {
  it('reducer selects the agt row purely and selectedRow returns it', () => {
    const rows = buildVerifyCheckRows(v, result);
    const initial = { selectedId: null } as const;
    const next = selectCheckRow(initial, 'agt_crosscheck');
    expect(next).toEqual({ selectedId: 'agt_crosscheck' });
    expect(initial).toEqual({ selectedId: null });
    expect(selectedRow(rows, next.selectedId)).toEqual({
      id: 'agt_crosscheck',
      title: 'Cruzamento Fiscal AGT',
      state: 'indeterminate',
    });
  });

  it('selectedRow falls back to the first row', () => {
    const rows = buildVerifyCheckRows(v, result);
    expect(selectedRow(rows, null)).toEqual({
      id: 'integrity',
      title: 'Integridade',
      state: 'pass',
    });
  });
});
