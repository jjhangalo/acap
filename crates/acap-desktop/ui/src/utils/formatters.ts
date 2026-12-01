/** Formatting helpers for Portuguese (pt-AO) institutional UI display. */

export function formatUtcDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('pt-AO', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'UTC',
  }) + ' UTC';
}

export function formatShortHex(hex?: string | null, head = 12, tail = 8): string {
  if (!hex) return '—';
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export function stripPdfExtension(filename: string): string {
  return filename
    .replace(/\.signed\.pdf$/i, '')
    .replace(/\.print\.pdf$/i, '')
    .replace(/\.pdf$/i, '');
}

export function stalenessLabel(tier: string): { label: string; tone: 'valid' | 'warn' | 'invalid' } {
  switch (tier) {
    case 'FRESH':
      return { label: 'Atualizado (0–30 dias)', tone: 'valid' };
    case 'SHORT_NOTICE':
      return { label: 'Aviso de Rotina (31–45 dias)', tone: 'warn' };
    case 'MEDIUM_STALE':
      return { label: 'Desatualizado (46–365 dias)', tone: 'warn' };
    case 'EXPIRED_FOR_SIGN':
      return { label: 'Expirado p/ Assinatura (> 365 dias)', tone: 'invalid' };
    default:
      return { label: tier, tone: 'warn' };
  }
}
