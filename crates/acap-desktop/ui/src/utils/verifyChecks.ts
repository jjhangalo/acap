/**
 * Pure verification-check rows: the existing 5 checks first, then
 * legal identity / declared profile / AGT cross-check / trust clock.
 */
import type { ClockStatus, DesktopVerifyResponse } from '../api/types';

export type CheckRowId =
  | 'integrity'
  | 'author_signature'
  | 'corporate_authority'
  | 'mandate_compliance'
  | 'format_consistency'
  | 'legal_identity'
  | 'declared_profile'
  | 'agt_crosscheck'
  | 'trust_clock';

export type CheckState = 'pass' | 'fail' | 'indeterminate';

export interface VerifyCheckRow {
  id: CheckRowId;
  title: string;
  state: CheckState;
}

/** Structural subset of `VerificationResult` this module reads. */
export interface VerifyCheckSource {
  checks: {
    integrity: { passed: boolean };
    author_signature: { passed: boolean };
    corporate_authority: { passed: boolean };
    mandate_compliance: { passed: boolean };
    format_consistency: { passed: boolean };
  };
  audit_trail: { clock_status: ClockStatus };
}

/** Structural subset of `DesktopVerifyResponse` this module reads. */
export type VerifyCheckExtras = Pick<
  DesktopVerifyResponse,
  'legal_identity' | 'declared_company_profile' | 'agt_portal_url'
>;

const passed = (ok: boolean): CheckState => (ok ? 'pass' : 'fail');
const present = (value: unknown): CheckState => (value ? 'pass' : 'indeterminate');

export function buildVerifyCheckRows(
  v: VerifyCheckSource,
  result: VerifyCheckExtras,
): VerifyCheckRow[] {
  return [
    { id: 'integrity', title: 'Integridade', state: passed(v.checks.integrity.passed) },
    {
      id: 'author_signature',
      title: 'Assinatura do Signatário',
      state: passed(v.checks.author_signature.passed),
    },
    {
      id: 'corporate_authority',
      title: 'Autoridade Corporativa',
      state: passed(v.checks.corporate_authority.passed),
    },
    {
      id: 'mandate_compliance',
      title: 'Conformidade do Mandato',
      state: passed(v.checks.mandate_compliance.passed),
    },
    {
      id: 'format_consistency',
      title: 'Consistência de Formato',
      state: passed(v.checks.format_consistency.passed),
    },
    {
      id: 'legal_identity',
      title: 'Identidade Legal Verificada',
      state: present(result.legal_identity),
    },
    {
      id: 'declared_profile',
      title: 'Perfil Declarado pela Emissora',
      state: present(result.declared_company_profile),
    },
    // Absence != failure: no AGT QR detected is only indeterminate.
    {
      id: 'agt_crosscheck',
      title: 'Cruzamento Fiscal AGT',
      state: present(result.agt_portal_url),
    },
    {
      id: 'trust_clock',
      title: 'Estado do Relógio',
      state:
        v.audit_trail.clock_status === 'OK'
          ? 'pass'
          : v.audit_trail.clock_status === 'DRIFT_WITHIN_TOLERANCE'
            ? 'indeterminate'
            : 'fail',
    },
  ];
}

export interface CheckRowSelectionState {
  selectedId: CheckRowId | null;
}

export function selectCheckRow(
  state: CheckRowSelectionState,
  id: CheckRowId,
): CheckRowSelectionState {
  return { ...state, selectedId: id };
}

export function selectedRow(
  rows: readonly VerifyCheckRow[],
  selectedId: CheckRowId | null,
): VerifyCheckRow | undefined {
  return rows.find((row) => row.id === selectedId) ?? rows[0];
}
