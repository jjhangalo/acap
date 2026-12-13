/**
 * Pure sign-review summary mirroring SignView's `canSign` logic
 * (without its `!signing` flag, which the caller adds).
 */

export interface SignReviewInput {
  hasPdf: boolean;
  authorKid: string;
  mandateId: string;
  passphrase: string;
  cborBudget: { within_budget: boolean; validation_errors: unknown[] };
  includeVisibleQr: boolean;
  collidedQr: boolean;
  /** `null` (no preview yet) passes, exactly as in SignView. */
  qrPreviewPassed: boolean | null;
  templateName: string | null;
  criticalFieldCount: number;
  cborBytes: number;
  cborMaxBytes: number;
  placement: { anchor: string; size_mm: number };
}

export interface SignReview {
  canSign: boolean;
  signerKid: string;
  mandateId: string;
  templateName: string | null;
  criticalFieldCount: number;
  cborBytes: number;
  cborMaxBytes: number;
  includeVisibleQr: boolean;
  qrPlacementSummary: string | null;
  qrSizeMm: number | null;
}

export function buildSignReview(input: SignReviewInput): SignReview {
  const canSign =
    Boolean(input.hasPdf) &&
    Boolean(input.authorKid) &&
    Boolean(input.mandateId) &&
    input.passphrase.length > 0 &&
    input.cborBudget.within_budget &&
    input.cborBudget.validation_errors.length === 0 &&
    (!input.includeVisibleQr ||
      (!input.collidedQr && input.qrPreviewPassed !== false));

  return {
    canSign,
    signerKid: input.authorKid,
    mandateId: input.mandateId,
    templateName: input.templateName,
    criticalFieldCount: input.criticalFieldCount,
    cborBytes: input.cborBytes,
    cborMaxBytes: input.cborMaxBytes,
    includeVisibleQr: input.includeVisibleQr,
    qrPlacementSummary: input.includeVisibleQr
      ? `${input.placement.anchor} · ${input.placement.size_mm} mm`
      : null,
    qrSizeMm: input.includeVisibleQr ? input.placement.size_mm : null,
  };
}
