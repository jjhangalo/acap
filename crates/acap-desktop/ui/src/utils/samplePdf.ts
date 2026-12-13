/**
 * Generates a realistic, standards-compliant minimal A4 PDF (210 x 297 mm) in memory
 * resembling an Angolan DS Facto fiscal invoice with a simulated AGT QR matrix in the
 * top-right header (`x=168mm, y=12mm, 28x28mm`) so `pdfjs-dist` renders an authentic
 * invoice preview in both Templates Studio and browser simulation mode.
 */

export const SAMPLE_AGT_BBOX_MM: [number, number, number, number] = [168, 12, 28, 28];
export const SAMPLE_AGT_PORTAL_URL =
  'https://portaldocontribuinte.minfin.gov.ao/consultar-fatura?nif=5412093104&doc=FT2026%2F00142&hash=A8F9';

const PT_PER_MM = 72 / 25.4;

function mm(v: number): string {
  return (v * PT_PER_MM).toFixed(2);
}

/** Converts top-left page mm Y coordinate to PDF bottom-left pt coordinate (A4 height 297mm). */
function pdfY(topMm: number, heightMm = 0): string {
  return ((297 - topMm - heightMm) * PT_PER_MM).toFixed(2);
}

function buildSimulatedAgtQrOps(xMm: number, yMm: number, sizeMm: number): string {
  const modules = 21;
  const modMm = sizeMm / modules;
  const ops: string[] = [];
  // White box + thin border
  ops.push(`1 1 1 rg ${mm(xMm)} ${pdfY(yMm, sizeMm)} ${mm(sizeMm)} ${mm(sizeMm)} re f`);
  ops.push(`0.8 0.8 0.8 RG 0.5 w ${mm(xMm)} ${pdfY(yMm, sizeMm)} ${mm(sizeMm)} ${mm(sizeMm)} re S`);
  ops.push('0.08 0.08 0.08 rg');

  const isFinder = (r: number, c: number): boolean => {
    const inBox = (br: number, bc: number) => {
      const dr = r - br;
      const dc = c - bc;
      if (dr < 0 || dr > 6 || dc < 0 || dc > 6) return false;
      if (dr === 0 || dr === 6 || dc === 0 || dc === 6) return true;
      if (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) return true;
      return false;
    };
    return inBox(0, 0) || inBox(0, modules - 7) || inBox(modules - 7, 0);
  };

  for (let r = 0; r < modules; r++) {
    for (let c = 0; c < modules; c++) {
      const inQuietFinderZone =
        (r < 8 && c < 8) || (r < 8 && c >= modules - 8) || (r >= modules - 8 && c < 8);
      const dark = inQuietFinderZone
        ? isFinder(r, c)
        : ((r * 31 + c * 17 + r * c * 7) % 11) < 5;
      if (dark) {
        const rx = xMm + c * modMm;
        const ry = yMm + r * modMm;
        ops.push(`${mm(rx)} ${pdfY(ry, modMm)} ${mm(modMm)} ${mm(modMm)} re f`);
      }
    }
  }
  return ops.join('\n');
}

export function generateSampleDsFactoInvoicePdf(): Uint8Array {
  const [agtX, agtY, agtW] = SAMPLE_AGT_BBOX_MM;

  const stream = [
    // Header divider & company logo block (top-left)
    '0.07 0.14 0.28 rg',
    `${mm(14)} ${pdfY(14, 12)} ${mm(12)} ${mm(12)} re f`,
    '1 1 1 rg',
    'BT /F2 11 Tf',
    `${mm(16.8)} ${pdfY(22.2)} Td (HT) Tj ET`,

    '0.07 0.14 0.28 rg',
    'BT /F2 12 Tf',
    `${mm(29)} ${pdfY(18.5)} Td (HANGALO TECNOLOGIAS, LDA) Tj ET`,
    '0.35 0.40 0.48 rg',
    'BT /F1 8.5 Tf',
    `${mm(29)} ${pdfY(23.2)} Td (NIF: 5412093104  |  Talatona, Luanda - Angola) Tj ET`,
    'BT /F1 8 Tf',
    `${mm(29)} ${pdfY(27.5)} Td (Tel: +244 923 000 000  |  documentos@hangalo.co.ao) Tj ET`,

    // Simulated AGT Fiscal QR at top-right (untouched protected area)
    buildSimulatedAgtQrOps(agtX, agtY, agtW),
    '0.35 0.40 0.48 rg',
    'BT /F1 6.5 Tf',
    `${mm(agtX + 2)} ${pdfY(agtY + agtW + 3.2)} Td (QR Fiscal AGT - Intocado) Tj ET`,

    // Horizontal rule
    '0.82 0.85 0.90 RG 0.8 w',
    `${mm(14)} ${pdfY(46)} m ${mm(196)} ${pdfY(46)} l S`,

    // Invoice Title & Meta
    '0.07 0.14 0.28 rg',
    'BT /F2 14 Tf',
    `${mm(14)} ${pdfY(55)} Td (FATURA  FT 2026/00142) Tj ET`,
    '0.30 0.35 0.42 rg',
    'BT /F1 9 Tf',
    `${mm(14)} ${pdfY(61)} Td (Data de Emissao: 2026-11-26    |    Moeda: AOA    |    Software Certificado AGT: DS Facto #0412/AGT/2025) Tj ET`,

    // Client box
    '0.96 0.97 0.99 rg',
    `${mm(14)} ${pdfY(67, 22)} ${mm(182)} ${mm(22)} re f`,
    '0.84 0.87 0.92 RG 0.6 w',
    `${mm(14)} ${pdfY(67, 22)} ${mm(182)} ${mm(22)} re S`,
    '0.07 0.14 0.28 rg',
    'BT /F2 9 Tf',
    `${mm(18)} ${pdfY(73.5)} Td (EXMO(S). SR(S).: BANCO COMERCIAL ATLANTICO, S.A.) Tj ET`,
    '0.30 0.35 0.42 rg',
    'BT /F1 8.5 Tf',
    `${mm(18)} ${pdfY(79)} Td (NIF Cliente: 5401198201   |   Av. 4 de Fevereiro, Luanda) Tj ET`,
    'BT /F1 8.5 Tf',
    `${mm(18)} ${pdfY(84.5)} Td (Ref. Encomenda: PO-2026-8841   |   Condicao de Pagamento: 30 Dias) Tj ET`,

    // Table header
    '0.09 0.15 0.26 rg',
    `${mm(14)} ${pdfY(96, 9)} ${mm(182)} ${mm(9)} re f`,
    '1 1 1 rg',
    'BT /F2 8.5 Tf',
    `${mm(18)} ${pdfY(102)} Td (DESCRICAO DOS SERVICOS) Tj ET`,
    'BT /F2 8.5 Tf',
    `${mm(118)} ${pdfY(102)} Td (QTD) Tj ET`,
    'BT /F2 8.5 Tf',
    `${mm(136)} ${pdfY(102)} Td (PRECO UNIT.) Tj ET`,
    'BT /F2 8.5 Tf',
    `${mm(168)} ${pdfY(102)} Td (TOTAL AOA) Tj ET`,

    // Table rows
    '0.15 0.20 0.28 rg',
    'BT /F1 8.8 Tf',
    `${mm(18)} ${pdfY(112)} Td (Licenca Corporativa ACAP Desktop - Sede + 4 Filiais) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(120)} ${pdfY(112)} Td (1) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(136)} ${pdfY(112)} Td (320 000.00) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(168)} ${pdfY(112)} Td (320 000.00) Tj ET`,

    '0.88 0.90 0.93 RG 0.5 w',
    `${mm(14)} ${pdfY(117)} m ${mm(196)} ${pdfY(117)} l S`,

    '0.15 0.20 0.28 rg',
    'BT /F1 8.8 Tf',
    `${mm(18)} ${pdfY(124)} Td (Integracao ACAP SDK ERP & Suporte Tecnico Anual) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(120)} ${pdfY(124)} Td (1) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(136)} ${pdfY(124)} Td (118 596.49) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(168)} ${pdfY(124)} Td (118 596.49) Tj ET`,

    '0.88 0.90 0.93 RG 0.5 w',
    `${mm(14)} ${pdfY(130)} m ${mm(196)} ${pdfY(130)} l S`,

    // Totals box
    '0.96 0.97 0.99 rg',
    `${mm(122)} ${pdfY(138, 30)} ${mm(74)} ${mm(30)} re f`,
    '0.82 0.85 0.90 RG 0.6 w',
    `${mm(122)} ${pdfY(138, 30)} ${mm(74)} ${mm(30)} re S`,
    '0.30 0.35 0.42 rg',
    'BT /F1 8.8 Tf',
    `${mm(126)} ${pdfY(145)} Td (Incidencia IVA (14%):     438 596.49 AOA) Tj ET`,
    'BT /F1 8.8 Tf',
    `${mm(126)} ${pdfY(152)} Td (IVA 14%:                    61 403.51 AOA) Tj ET`,
    '0.07 0.14 0.28 rg',
    'BT /F2 10.5 Tf',
    `${mm(126)} ${pdfY(162)} Td (TOTAL GERAL:     500 000.00 AOA) Tj ET`,

    // Footer compliance note
    '0.45 0.50 0.58 rg',
    'BT /F1 7.5 Tf',
    `${mm(14)} ${pdfY(275)} Td (A8F9 - Processado por programa validado n.o 412/AGT/2025 | Coordenadas bancarias: IBAN AO06 0040 0000 1234 5678 9012 3) Tj ET`,
    'BT /F1 7.5 Tf',
    `${mm(14)} ${pdfY(281)} Td (Documento de exemplo para validacao de coexistencia de QR Fiscal AGT e Selo Criptografico ACAP v1.6) Tj ET`,
  ].join('\n');

  const encoder = new TextEncoder();
  const streamBytes = encoder.encode(stream);

  const objects: string[] = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
    `6 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${stream}\nendstream\nendobj\n`,
  ];

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(encoder.encode(pdf).length);
    pdf += obj;
  }

  const xrefOffset = encoder.encode(pdf).length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n';
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return encoder.encode(pdf);
}
