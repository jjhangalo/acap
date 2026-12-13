import { describe, expect, it } from 'vitest';
import { buildSignReview, type SignReviewInput } from './signReview';

const complete: SignReviewInput = {
  hasPdf: true,
  authorKid: 'kid-author-001',
  mandateId: 'mandate-2026-001',
  passphrase: 'correct horse battery staple',
  cborBudget: { within_budget: true, validation_errors: [] },
  includeVisibleQr: true,
  collidedQr: false,
  qrPreviewPassed: true,
  templateName: 'Fatura AGT',
  criticalFieldCount: 3,
  cborBytes: 128,
  cborMaxBytes: 256,
  placement: { anchor: 'bottom_right', size_mm: 32 },
};

describe('buildSignReview', () => {
  it('(a) complete fixture can sign and echoes literal fields', () => {
    const review = buildSignReview(complete);
    expect(review).toEqual({
      canSign: true,
      signerKid: 'kid-author-001',
      mandateId: 'mandate-2026-001',
      templateName: 'Fatura AGT',
      criticalFieldCount: 3,
      cborBytes: 128,
      cborMaxBytes: 256,
      includeVisibleQr: true,
      qrPlacementSummary: 'bottom_right · 32 mm',
      qrSizeMm: 32,
    });
    expect(review.qrPlacementSummary).toContain('bottom_right');
    expect(review.qrPlacementSummary).toContain('32');
  });

  it('(a2) qrPreviewPassed null (no preview yet) still passes', () => {
    expect(buildSignReview({ ...complete, qrPreviewPassed: null }).canSign).toBe(true);
  });

  it('(b) empty passphrase cannot sign', () => {
    expect(buildSignReview({ ...complete, passphrase: '' }).canSign).toBe(false);
  });

  it('(c) over-budget cbor cannot sign', () => {
    const input: SignReviewInput = {
      ...complete,
      cborBudget: { within_budget: false, validation_errors: [] },
    };
    expect(buildSignReview(input).canSign).toBe(false);
  });

  it('(d) visible QR with collision cannot sign', () => {
    expect(buildSignReview({ ...complete, collidedQr: true }).canSign).toBe(false);
  });

  it('(e) visible QR with failed preview cannot sign', () => {
    expect(buildSignReview({ ...complete, qrPreviewPassed: false }).canSign).toBe(false);
  });

  it('(f) no visible QR: placement summary/size null and collision ignored', () => {
    const review = buildSignReview({
      ...complete,
      includeVisibleQr: false,
      collidedQr: true,
      qrPreviewPassed: false,
    });
    expect(review.canSign).toBe(true);
    expect(review.qrPlacementSummary).toBeNull();
    expect(review.qrSizeMm).toBeNull();
    expect(review.includeVisibleQr).toBe(false);
  });
});
