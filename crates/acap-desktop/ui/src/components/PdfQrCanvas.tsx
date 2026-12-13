import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as pdfjsLib from 'pdfjs-dist';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Move,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type { DetectedPageQr, QrPlacement, QrVisualStyle } from '../api/types';
import {
  checkQrCollisionMm,
  COMPACT_CAPTION_HEIGHT_MM,
  EXPANDED_PAD_MM,
  MAX_LOGO_AREA_RATIO,
  QR_COLLISION_MARGIN_MM,
  resolveStampRectMm,
  stampBoxDimensionsMm,
} from '../utils/cborBudget';

// Configure PDF.js worker strictly as a locally bundled Vite asset (zero CDN dependencies).
pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

const PT_PER_MM = 72 / 25.4;

export interface PdfPageInfo {
  pageCount: number;
  currentPage: number;
  widthMm: number;
  heightMm: number;
}

export interface PdfQrCanvasProps {
  pdfBytes: Uint8Array | null;
  pageNumber?: number;
  onPageNumberChange?: (page: number) => void;
  detectedQrs: DetectedPageQr[];
  placement: QrPlacement;
  style: QrVisualStyle;
  onPlacementChange?: (next: QrPlacement) => void;
  onPageInfo?: (info: PdfPageInfo) => void;
  onCollisionChange?: (collidedQr: DetectedPageQr | null) => void;
  qrPreviewPngBase64?: string | null;
  companyLogoPngBase64?: string | null;
  shortCode?: string;
  orgName?: string;
  authorRole?: string;
  readOnly?: boolean;
  hideQrOverlay?: boolean;
}

function round1(v: number): number {
  return Math.round(v * 10) / 10;
}

/** Crisp fallback SVG QR matrix when backend preview PNG has not yet arrived. */
function FallbackQrSvg({
  useLogo,
  logoAreaRatio,
  companyLogoPngBase64,
}: {
  useLogo: boolean;
  logoAreaRatio: number;
  companyLogoPngBase64?: string | null;
}) {
  const modules = 21;
  const cells: React.ReactElement[] = [];

  const isFinder = (r: number, c: number) => {
    const inBox = (br: number, bc: number) => {
      const dr = r - br;
      const dc = c - bc;
      if (dr < 0 || dr > 6 || dc < 0 || dc > 6) return false;
      if (dr === 0 || dr === 6 || dc === 0 || dc === 6) return true;
      return dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
    };
    return inBox(0, 0) || inBox(0, modules - 7) || inBox(modules - 7, 0);
  };

  for (let r = 0; r < modules; r++) {
    for (let c = 0; c < modules; c++) {
      const inCorner =
        (r < 8 && c < 8) || (r < 8 && c >= modules - 8) || (r >= modules - 8 && c < 8);
      const dark = inCorner ? isFinder(r, c) : ((r * 19 + c * 37 + r * c * 5) % 9) < 4;
      if (dark) {
        cells.push(<rect key={`${r}-${c}`} x={c + 2} y={r + 2} width={1} height={1} fill="#000" />);
      }
    }
  }

  const clampedRatio = Math.min(MAX_LOGO_AREA_RATIO, Math.max(0.08, logoAreaRatio));
  const boxSide = Math.sqrt(clampedRatio) * modules;
  const boxOffset = 2 + (modules - boxSide) / 2;

  return (
    <svg viewBox="0 0 25 25" style={{ width: '100%', height: '100%', display: 'block' }}>
      <rect x="0" y="0" width="25" height="25" fill="#ffffff" />
      {cells}
      {useLogo && (
        <g>
          <rect
            x={boxOffset}
            y={boxOffset}
            width={boxSide}
            height={boxSide}
            fill="#ffffff"
            rx="0.6"
          />
          {companyLogoPngBase64 ? (
            <image
              href={`data:image/png;base64,${companyLogoPngBase64}`}
              x={boxOffset + 0.6}
              y={boxOffset + 0.6}
              width={Math.max(1, boxSide - 1.2)}
              height={Math.max(1, boxSide - 1.2)}
              preserveAspectRatio="xMidYMid meet"
            />
          ) : (
            <>
              <rect
                x={boxOffset + 0.7}
                y={boxOffset + 0.7}
                width={Math.max(1, boxSide - 1.4)}
                height={Math.max(1, boxSide - 1.4)}
                fill="#0f172a"
                rx="0.4"
              />
              <text
                x="12.5"
                y="13.8"
                textAnchor="middle"
                fill="#ffffff"
                fontSize="3.4"
                fontWeight="700"
                fontFamily="sans-serif"
              >
                AC
              </text>
            </>
          )}
        </g>
      )}
    </svg>
  );
}

export const PdfQrCanvas: React.FC<PdfQrCanvasProps> = ({
  pdfBytes,
  pageNumber = 1,
  onPageNumberChange,
  detectedQrs,
  placement,
  style,
  onPlacementChange,
  onPageInfo,
  onCollisionChange,
  qrPreviewPngBase64,
  companyLogoPngBase64,
  shortCode = 'ACAP-9F86-D081',
  orgName = 'Hangalo Tecnologias, Lda',
  authorRole = 'Diretor Financeiro',
  readOnly = false,
  hideQrOverlay = false,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [pageCount, setPageCount] = useState(1);
  const [internalPage, setInternalPage] = useState(pageNumber);
  const [zoom, setZoom] = useState(1.0);
  const [pageSizeMm, setPageSizeMm] = useState<{ widthMm: number; heightMm: number }>({
    widthMm: 210,
    heightMm: 297,
  });
  const [renderError, setRenderError] = useState<string | null>(null);
  const [isRendering, setIsRendering] = useState(false);

  const activePage = Math.max(1, Math.min(pageCount, pageNumber ?? internalPage));

  useEffect(() => {
    setInternalPage(pageNumber);
  }, [pageNumber]);

  const baseDisplayWidthPx = 490;
  const displayWidthPx = Math.round(baseDisplayWidthPx * zoom);
  const pxPerMm = displayWidthPx / pageSizeMm.widthMm;
  const displayHeightPx = Math.round(pageSizeMm.heightMm * pxPerMm);

  // Render PDF page with pdfjs-dist whenever pdfBytes, activePage, or zoom changes.
  useEffect(() => {
    if (!pdfBytes || pdfBytes.length === 0) {
      setPageCount(1);
      setPageSizeMm({ widthMm: 210, heightMm: 297 });
      setRenderError(null);
      return;
    }

    let cancelled = false;
    let loadingTask: pdfjsLib.PDFDocumentLoadingTask | null = null;
    let renderTask: pdfjsLib.RenderTask | null = null;

    async function renderPdf() {
      setIsRendering(true);
      setRenderError(null);
      try {
        // Clone bytes because PDF.js transfers the ArrayBuffer to its worker.
        const cloned = new Uint8Array(pdfBytes!.byteLength);
        cloned.set(pdfBytes!);
        loadingTask = pdfjsLib.getDocument({ data: cloned });
        const pdfDoc = await loadingTask.promise;
        if (cancelled) {
          await pdfDoc.destroy();
          return;
        }

        const totalPages = pdfDoc.numPages;
        const targetPage = Math.max(1, Math.min(totalPages, activePage));
        const page = await pdfDoc.getPage(targetPage);
        if (cancelled) {
          await pdfDoc.destroy();
          return;
        }

        const viewport1 = page.getViewport({ scale: 1 });
        const widthMm = viewport1.width / PT_PER_MM;
        const heightMm = viewport1.height / PT_PER_MM;

        setPageCount(totalPages);
        setPageSizeMm({ widthMm, heightMm });
        onPageInfo?.({
          pageCount: totalPages,
          currentPage: targetPage,
          widthMm,
          heightMm,
        });

        const canvas = canvasRef.current;
        if (!canvas) {
          await pdfDoc.destroy();
          return;
        }

        const cssWidth = Math.round(baseDisplayWidthPx * zoom);
        const cssScale = cssWidth / viewport1.width;
        const dpr = Math.min(2, window.devicePixelRatio || 1);
        const scaledViewport = page.getViewport({ scale: cssScale * dpr });

        canvas.width = Math.ceil(scaledViewport.width);
        canvas.height = Math.ceil(scaledViewport.height);
        canvas.style.width = `${cssWidth}px`;
        canvas.style.height = `${Math.round(viewport1.height * cssScale)}px`;

        const ctx = canvas.getContext('2d');
        if (ctx) {
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          renderTask = page.render({ canvasContext: ctx, viewport: scaledViewport });
          await renderTask.promise;
        }

        await pdfDoc.destroy();
      } catch (err) {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : String(err);
          if (!msg.includes('Rendering cancelled')) {
            setRenderError(`Falha ao renderizar PDF: ${msg}`);
          }
        }
      } finally {
        if (!cancelled) {
          setIsRendering(false);
        }
      }
    }

    void renderPdf();

    return () => {
      cancelled = true;
      try {
        renderTask?.cancel();
      } catch {
        // ignore cancel error
      }
      try {
        void loadingTask?.destroy();
      } catch {
        // ignore destroy error
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pdfBytes, activePage, zoom]);

  const pageQrs = useMemo(
    () => detectedQrs.filter((q) => q.page === activePage),
    [detectedQrs, activePage],
  );

  const stampRectMm = useMemo(
    () =>
      resolveStampRectMm(
        placement,
        style.caption_mode,
        pageSizeMm.widthMm,
        pageSizeMm.heightMm,
      ),
    [placement, style.caption_mode, pageSizeMm.widthMm, pageSizeMm.heightMm],
  );

  const collidedQr = useMemo(
    () => (hideQrOverlay ? null : checkQrCollisionMm(stampRectMm, pageQrs, QR_COLLISION_MARGIN_MM)),
    [hideQrOverlay, stampRectMm, pageQrs],
  );

  useEffect(() => {
    onCollisionChange?.(collidedQr);
  }, [collidedQr, onCollisionChange]);

  // Drag & resize interaction state
  const dragRef = useRef<{
    mode: 'move' | 'resize';
    startClientX: number;
    startClientY: number;
    origXMm: number;
    origYMm: number;
    origSizeMm: number;
  } | null>(null);

  const handlePointerDownMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (readOnly || !onPlacementChange) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      mode: 'move',
      startClientX: e.clientX,
      startClientY: e.clientY,
      origXMm: stampRectMm[0],
      origYMm: stampRectMm[1],
      origSizeMm: placement.size_mm,
    };
  };

  const handlePointerDownResize = (e: React.PointerEvent<HTMLDivElement>) => {
    if (readOnly || !onPlacementChange) return;
    e.stopPropagation();
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      mode: 'resize',
      startClientX: e.clientX,
      startClientY: e.clientY,
      origXMm: stampRectMm[0],
      origYMm: stampRectMm[1],
      origSizeMm: placement.size_mm,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || !onPlacementChange) return;
    const dxMm = (e.clientX - drag.startClientX) / pxPerMm;
    const dyMm = (e.clientY - drag.startClientY) / pxPerMm;

    if (drag.mode === 'move') {
      const { widthMm, heightMm } = stampBoxDimensionsMm(drag.origSizeMm, style.caption_mode);
      const nextX = Math.max(0, Math.min(pageSizeMm.widthMm - widthMm, drag.origXMm + dxMm));
      const nextY = Math.max(0, Math.min(pageSizeMm.heightMm - heightMm, drag.origYMm + dyMm));
      onPlacementChange({
        ...placement,
        anchor: 'custom_xy',
        x_mm: round1(nextX),
        y_mm: round1(nextY),
      });
    } else {
      const delta = Math.max(dxMm, dyMm);
      const rawSize = Math.max(18, Math.min(50, drag.origSizeMm + delta));
      const nextSize = round1(rawSize);
      const { widthMm, heightMm } = stampBoxDimensionsMm(nextSize, style.caption_mode);
      const clampedX = Math.max(0, Math.min(pageSizeMm.widthMm - widthMm, drag.origXMm));
      const clampedY = Math.max(0, Math.min(pageSizeMm.heightMm - heightMm, drag.origYMm));
      onPlacementChange({
        ...placement,
        anchor: 'custom_xy',
        x_mm: round1(clampedX),
        y_mm: round1(clampedY),
        size_mm: nextSize,
      });
    }
  };

  const handlePointerUp = () => {
    dragRef.current = null;
  };

  const goPage = (p: number) => {
    const clamped = Math.max(1, Math.min(pageCount, p));
    setInternalPage(clamped);
    onPageNumberChange?.(clamped);
  };

  const [sxMm, syMm, swMm, shMm] = stampRectMm;
  const qrSquarePx = placement.size_mm * pxPerMm;
  const captionStripPx = COMPACT_CAPTION_HEIGHT_MM * pxPerMm;
  const padPx = EXPANDED_PAD_MM * pxPerMm;

  return (
    <div className="pdf-canvas-shell">
      <div className="pdf-canvas-toolbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={activePage <= 1}
            onClick={() => goPage(activePage - 1)}
            title="Página anterior"
          >
            <ChevronLeft size={14} />
          </button>
          <span className="mono" style={{ fontWeight: 600 }}>
            Pág. {activePage} / {pageCount}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={activePage >= pageCount}
            onClick={() => goPage(activePage + 1)}
            title="Página seguinte"
          >
            <ChevronRight size={14} />
          </button>
          <span className="badge badge-neutral mono">
            {pageSizeMm.widthMm.toFixed(0)} × {pageSizeMm.heightMm.toFixed(0)} mm
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {!hideQrOverlay && (
            <span className="badge badge-accent mono">
              <Move size={11} />
              X:{sxMm.toFixed(1)} Y:{syMm.toFixed(1)} · {placement.size_mm.toFixed(1)} mm
            </span>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setZoom((z) => Math.max(0.7, round1(z - 0.15)))}
            title="Reduzir zoom"
          >
            <ZoomOut size={13} />
          </button>
          <span className="mono" style={{ minWidth: 38, textAlign: 'center' }}>
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setZoom((z) => Math.min(1.5, round1(z + 0.15)))}
            title="Aumentar zoom"
          >
            <ZoomIn size={13} />
          </button>
        </div>
      </div>

      {collidedQr && !hideQrOverlay && (
        <div className="banner banner-invalid">
          <div className="banner-content">
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              <strong>Colisão com Zona Protegida AGT (+4,0 mm)!</strong> O selo ACAP está a
              intersetar o código QR pré-existente na página {collidedQr.page}. Arraste o selo ACAP
              para uma zona livre (ex.: Topo Central) — o QR da AGT nunca pode ser coberto nem
              alterado (v1.6 §7.1).
            </div>
          </div>
        </div>
      )}

      {renderError && (
        <div className="banner banner-invalid">
          <div className="banner-content">
            <AlertTriangle size={16} />
            <span>{renderError}</span>
          </div>
        </div>
      )}

      <div className="pdf-stage-wrapper">
        <div
          className="pdf-page-container"
          style={{
            width: displayWidthPx,
            height: displayHeightPx,
          }}
        >
          {pdfBytes ? (
            <canvas ref={canvasRef} />
          ) : (
            <div
              style={{
                width: '100%',
                height: '100%',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#94a3b8',
                padding: 28,
                textAlign: 'center',
                background:
                  'radial-gradient(circle, rgba(226,232,240,0.45) 1px, transparent 1px)',
                backgroundSize: '18px 18px',
              }}
            >
              <div style={{ fontWeight: 700, color: '#475569', marginBottom: 4 }}>
                Pré-visualização A4 (210 × 297 mm)
              </div>
              <div style={{ fontSize: 12.5, maxWidth: 280 }}>
                Carregue um PDF real ou a fatura exemplo DS Facto para visualizar o conteúdo da
                página e as zonas fiscais AGT.
              </div>
            </div>
          )}

          {isRendering && (
            <div
              style={{
                position: 'absolute',
                inset: 0,
                background: 'rgba(255,255,255,0.65)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: 12.5,
                fontWeight: 600,
                color: '#334155',
                zIndex: 20,
              }}
            >
              A renderizar página PDF…
            </div>
          )}

          {/* Protected AGT / Pre-existing QR Zones (+4mm isolation buffer) */}
          {pageQrs
            .filter((q) => !q.is_acap)
            .map((qr, idx) => {
              const [ex, ey, ew, eh] = qr.bbox_mm;
              const margin = QR_COLLISION_MARGIN_MM;
              const outerLeft = Math.max(0, ex - margin) * pxPerMm;
              const outerTop = Math.max(0, ey - margin) * pxPerMm;
              const outerRight = Math.min(pageSizeMm.widthMm, ex + ew + margin) * pxPerMm;
              const outerBottom = Math.min(pageSizeMm.heightMm, ey + eh + margin) * pxPerMm;

              return (
                <div
                  key={`agt-${idx}`}
                  className="agt-zone-overlay"
                  style={{
                    left: outerLeft,
                    top: outerTop,
                    width: Math.max(10, outerRight - outerLeft),
                    height: Math.max(10, outerBottom - outerTop),
                  }}
                >
                  <div className="agt-zone-tag">
                    {qr.is_agt_candidate
                      ? 'Zona Protegida AGT (+4mm)'
                      : 'QR Pré-Existente (+4mm)'}
                  </div>
                  <div
                    className="agt-zone-inner"
                    style={{
                      left: ex * pxPerMm - outerLeft,
                      top: ey * pxPerMm - outerTop,
                      width: ew * pxPerMm,
                      height: eh * pxPerMm,
                    }}
                  />
                </div>
              );
            })}

          {/* Interactive Draggable & Resizable ACAP QR Stamp Overlay */}
          {!hideQrOverlay && (
            <div
              className={`acap-qr-overlay ${collidedQr ? 'collision' : ''} ${
                readOnly ? 'readonly' : ''
              }`}
              style={{
                left: sxMm * pxPerMm,
                top: syMm * pxPerMm,
                width: swMm * pxPerMm,
                height: shMm * pxPerMm,
                borderWidth: style.border ? 2 : 1.5,
                padding: style.caption_mode === 'expanded_banner' ? padPx : 0,
                flexDirection: style.caption_mode === 'expanded_banner' ? 'row' : 'column',
                alignItems: 'center',
                gap: style.caption_mode === 'expanded_banner' ? padPx : 0,
              }}
              onPointerDown={handlePointerDownMove}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              title={
                readOnly
                  ? 'Selo ACAP (somente leitura no modo Operador)'
                  : 'Arraste para posicionar o selo ACAP ou redimensione pelo canto inferior direito'
              }
            >
              <div className="acap-qr-overlay-tag">
                {collidedQr
                  ? 'COLISÃO AGT (+4mm)'
                  : `ACAP · ${placement.size_mm.toFixed(1)}mm`}
              </div>

              <div
                style={{
                  width: qrSquarePx,
                  height: qrSquarePx,
                  flexShrink: 0,
                  overflow: 'hidden',
                  background: '#ffffff',
                }}
              >
                {qrPreviewPngBase64 ? (
                  <img
                    src={`data:image/png;base64,${qrPreviewPngBase64}`}
                    alt="Pré-visualização QR ACAP"
                    draggable={false}
                    style={{
                      width: '100%',
                      height: '100%',
                      objectFit: 'contain',
                      display: 'block',
                      imageRendering: 'pixelated',
                    }}
                  />
                ) : (
                  <FallbackQrSvg
                    useLogo={style.use_company_logo}
                    logoAreaRatio={style.logo_area_ratio}
                    companyLogoPngBase64={companyLogoPngBase64}
                  />
                )}
              </div>

              {style.caption_mode === 'compact_code' && (
                <div
                  className="mono"
                  style={{
                    height: captionStripPx,
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: Math.max(6.5, Math.min(9.5, qrSquarePx * 0.135)),
                    fontWeight: 700,
                    color: '#0f172a',
                    background: '#ffffff',
                    letterSpacing: '0.02em',
                    overflow: 'hidden',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {shortCode}
                </div>
              )}

              {style.caption_mode === 'expanded_banner' && (
                <div
                  style={{
                    flex: 1,
                    minWidth: 0,
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'center',
                    gap: 2,
                    textAlign: 'left',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    className="mono"
                    style={{
                      fontSize: Math.max(8, Math.min(10.5, pxPerMm * 3.1)),
                      fontWeight: 800,
                      color: '#0f172a',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                  >
                    {shortCode}
                  </div>
                  <div
                    style={{
                      fontSize: Math.max(7, Math.min(9.5, pxPerMm * 2.7)),
                      fontWeight: 600,
                      color: '#334155',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                  >
                    {orgName}
                  </div>
                  <div
                    style={{
                      fontSize: Math.max(6.5, Math.min(8.5, pxPerMm * 2.4)),
                      color: '#64748b',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                    }}
                  >
                    {authorRole} · ACAP v1.6
                  </div>
                </div>
              )}

              {!readOnly && onPlacementChange && (
                <div
                  className="acap-qr-resize-handle"
                  onPointerDown={handlePointerDownResize}
                  title="Arrastar para redimensionar (18–50 mm)"
                />
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
