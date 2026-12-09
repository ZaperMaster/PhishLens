import { binaryToText, decodeCharset, decodeEncodedWords, percentDecode } from './encoding';
import type { Header } from './types';

/** Nombre de cabecera válido según RFC 5322: ASCII imprimible sin ":" ni espacios. */
const HEADER_NAME = /^[!-9;-~]+$/;

/**
 * Parsea un bloque de cabeceras (cadena binaria con saltos "\n").
 * Despliega las líneas que empiezan por espacio o tabulador.
 */
export function parseHeaderBlock(block: string): Header[] {
  const headers: Header[] = [];
  let current: string | null = null;

  const push = (line: string | null): void => {
    if (line === null) return;
    const idx = line.indexOf(':');
    if (idx <= 0) return;
    const name = line.slice(0, idx).trim();
    if (!HEADER_NAME.test(name)) return;
    const raw = binaryToText(line.slice(idx + 1)).trim();
    headers.push({ name, raw, value: decodeEncodedWords(raw).replace(/\s+/g, ' ').trim() });
  };

  for (const line of block.split('\n')) {
    if (/^[ \t]/.test(line) && current !== null) {
      current += line;
    } else {
      push(current);
      current = line;
    }
  }
  push(current);
  return headers;
}

/** Devuelve la primera cabecera con ese nombre (sin distinguir mayúsculas). */
export function getHeader(headers: Header[], name: string): Header | undefined {
  const lower = name.toLowerCase();
  return headers.find((h) => h.name.toLowerCase() === lower);
}

/** Devuelve todas las cabeceras con ese nombre, en orden. */
export function getHeaders(headers: Header[], name: string): Header[] {
  const lower = name.toLowerCase();
  return headers.filter((h) => h.name.toLowerCase() === lower);
}

/**
 * Divide por un separador ignorando lo que va entre comillas, entre
 * ángulos <...> o entre paréntesis (comentarios).
 */
export function splitTopLevel(input: string, separator: string): string[] {
  const parts: string[] = [];
  let buf = '';
  let inQuotes = false;
  let angle = 0;
  let paren = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (inQuotes) {
      buf += ch;
      if (ch === '\\' && i + 1 < input.length) buf += input[++i];
      else if (ch === '"') inQuotes = false;
      continue;
    }
    if (ch === '"') inQuotes = true;
    else if (ch === '<') angle++;
    else if (ch === '>' && angle > 0) angle--;
    else if (ch === '(') paren++;
    else if (ch === ')' && paren > 0) paren--;
    else if (ch === separator && angle === 0 && paren === 0) {
      parts.push(buf);
      buf = '';
      continue;
    }
    buf += ch;
  }
  parts.push(buf);
  return parts;
}

/** Quita las comillas de una cadena "entrecomillada" y sus escapes. */
export function unquote(value: string): string {
  const v = value.trim();
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    return v.slice(1, -1).replace(/\\(.)/g, '$1');
  }
  return v;
}

export interface StructuredValue {
  /** Valor principal en minúsculas, p. ej. "multipart/mixed". */
  value: string;
  params: Record<string, string>;
}

/**
 * Parsea cabeceras con parámetros como Content-Type o Content-Disposition.
 * Soporta parámetros RFC 2231 (filename*=utf-8''...) y continuaciones
 * (filename*0=..., filename*1=...).
 */
export function parseStructured(raw: string): StructuredValue {
  const parts = splitTopLevel(raw, ';');
  const value = (parts.shift() ?? '').trim().toLowerCase();
  const params: Record<string, string> = {};
  const continued = new Map<string, { idx: number; val: string; encoded: boolean }[]>();

  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const val = unquote(part.slice(eq + 1));
    const m = /^([^*]+)\*(\d+)?(\*)?$/.exec(key);
    if (m) {
      const list = continued.get(m[1]!) ?? [];
      list.push({ idx: m[2] ? Number(m[2]) : 0, val, encoded: m[3] !== undefined || m[2] === undefined });
      continued.set(m[1]!, list);
    } else if (key) {
      params[key] = decodeEncodedWords(val);
    }
  }

  const encoder = new TextEncoder();
  for (const [name, segments] of continued) {
    segments.sort((a, b) => a.idx - b.idx);
    let charset = 'utf-8';
    const chunks: Uint8Array[] = [];
    segments.forEach((seg, i) => {
      let v = seg.val;
      if (seg.encoded && i === 0) {
        const cm = /^([^']*)'[^']*'(.*)$/.exec(v);
        if (cm) {
          charset = cm[1] || 'utf-8';
          v = cm[2] ?? '';
        }
      }
      chunks.push(seg.encoded ? percentDecode(v) : encoder.encode(v));
    });
    const total = chunks.reduce((s, c) => s + c.length, 0);
    const bytes = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      bytes.set(c, off);
      off += c.length;
    }
    params[name] = decodeCharset(bytes, charset);
  }

  return { value, params };
}
