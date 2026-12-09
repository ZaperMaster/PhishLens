import { getHeaders } from './headers';
import type { Header } from './types';

/** Un salto de la ruta del correo, sacado de una cabecera Received. */
export interface ReceivedHop {
  raw: string;
  /** Servidor que entregó el correo (cláusula "from"). */
  from: string | null;
  /** IP del servidor que entregó el correo, si aparece. */
  fromIp: string | null;
  /** Servidor que lo recibió (cláusula "by"). */
  by: string | null;
  /** Protocolo (SMTP, ESMTPS, LMTP...). */
  protocol: string | null;
  /** Fecha del salto en milisegundos desde 1970, o null si no se puede leer. */
  timestamp: number | null;
}

const IPV4 = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/;
const IPV6_BRACKET = /\[(?:IPv6:)?([0-9a-fA-F]*:[0-9a-fA-F:.]+)\]/i;

/** Parsea el valor de una cabecera Received. */
export function parseReceived(value: string): ReceivedHop {
  const semicolon = value.lastIndexOf(';');
  const route = semicolon >= 0 ? value.slice(0, semicolon) : value;
  const dateText = semicolon >= 0 ? value.slice(semicolon + 1) : '';

  const clause = (keyword: string): string | null => {
    const m = new RegExp(`(?:^|\\s)${keyword}\\s+([^\\s;()]+)`, 'i').exec(route);
    return m?.[1] ?? null;
  };

  // La IP de origen está en la cláusula "from", antes de "by"
  const byIdx = route.search(/(?:^|\s)by\s/i);
  const fromPart = byIdx >= 0 ? route.slice(0, byIdx) : route;
  const fromIp = IPV6_BRACKET.exec(fromPart)?.[1] ?? IPV4.exec(fromPart)?.[1] ?? null;

  const cleanDate = dateText.replace(/\([^)]*\)/g, '').trim();
  const parsed = cleanDate ? Date.parse(cleanDate) : NaN;

  return {
    raw: value,
    from: clause('from'),
    fromIp: /(?:^|\s)from\s/i.test(fromPart) ? fromIp : null,
    by: clause('by'),
    protocol: clause('with'),
    timestamp: Number.isNaN(parsed) ? null : parsed,
  };
}

/**
 * Devuelve los saltos en orden cronológico: la cabecera Received de más
 * abajo es la primera que se añadió.
 */
export function parseReceivedChain(headers: Header[]): ReceivedHop[] {
  return getHeaders(headers, 'received')
    .map((h) => parseReceived(h.value))
    .reverse();
}
