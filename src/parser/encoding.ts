/**
 * Decodificaciones de bajo nivel para correos: base64, quoted-printable,
 * juegos de caracteres y palabras codificadas RFC 2047 (=?utf-8?B?...?=).
 *
 * El correo se maneja internamente como "cadena binaria": cada carácter
 * representa un byte (0-255). Así no se pierden bytes al trocear el MIME y
 * el texto se decodifica con su charset real solo al final.
 */

const utf8Strict = new TextDecoder('utf-8', { fatal: true });

/** Convierte bytes a cadena binaria (un carácter por byte). */
export function bytesToBinary(bytes: Uint8Array): string {
  let out = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return out;
}

/** Convierte una cadena binaria de vuelta a bytes. */
export function binaryToBytes(binary: string): Uint8Array {
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i) & 0xff;
  return bytes;
}

/**
 * Interpreta una cadena binaria como texto: UTF-8 si es válido
 * (cabeceras RFC 6532) y Windows-1252 en caso contrario.
 */
export function binaryToText(binary: string): string {
  if (!/[\x80-\xff]/.test(binary)) return binary;
  const bytes = binaryToBytes(binary);
  try {
    return utf8Strict.decode(bytes);
  } catch {
    return decodeCharset(bytes, 'windows-1252');
  }
}

/** Decodifica base64 de forma tolerante (ignora saltos de línea y basura). */
export function decodeBase64(input: string): Uint8Array {
  let clean = input.replace(/[^A-Za-z0-9+/]/g, '');
  const rem = clean.length % 4;
  if (rem === 1) clean = clean.slice(0, -1);
  else if (rem !== 0) clean += '='.repeat(4 - rem);
  try {
    return binaryToBytes(atob(clean));
  } catch {
    return new Uint8Array(0);
  }
}

/**
 * Decodifica quoted-printable. Con `underscoreAsSpace` se aplica la variante
 * "Q" de RFC 2047, donde "_" representa un espacio.
 */
export function decodeQuotedPrintable(input: string, underscoreAsSpace = false): Uint8Array {
  const text = input.replace(/=[ \t]*\r?\n/g, ''); // saltos de línea suaves
  const out = new Uint8Array(text.length);
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '=') {
      const hex = text.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        out[n++] = parseInt(hex, 16);
        i += 2;
        continue;
      }
    } else if (underscoreAsSpace && ch === '_') {
      out[n++] = 0x20;
      continue;
    }
    out[n++] = text.charCodeAt(i) & 0xff;
  }
  return out.subarray(0, n);
}

/** Decodifica bytes con el charset indicado; si no se conoce, usa UTF-8. */
export function decodeCharset(bytes: Uint8Array, charset?: string): string {
  const label = (charset ?? 'utf-8').trim().replace(/^"|"$/g, '').toLowerCase() || 'utf-8';
  try {
    return new TextDecoder(label).decode(bytes);
  } catch {
    return new TextDecoder('utf-8').decode(bytes);
  }
}

/** Decodifica %XX (usado en los parámetros RFC 2231). */
export function percentDecode(input: string): Uint8Array {
  const out = new Uint8Array(input.length);
  let n = 0;
  for (let i = 0; i < input.length; i++) {
    const hex = input.slice(i + 1, i + 3);
    if (input[i] === '%' && /^[0-9A-Fa-f]{2}$/.test(hex)) {
      out[n++] = parseInt(hex, 16);
      i += 2;
    } else {
      out[n++] = input.charCodeAt(i) & 0xff;
    }
  }
  return out.subarray(0, n);
}

const ENCODED_WORD = /=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=/g;

/**
 * Decodifica las palabras codificadas RFC 2047 de una cabecera.
 * Las palabras contiguas con el mismo charset se unen antes de decodificar,
 * para no romper caracteres multibyte repartidos entre dos palabras.
 */
export function decodeEncodedWords(value: string): string {
  let result = '';
  let last = 0;
  let pending: { charset: string; chunks: Uint8Array[] } | null = null;

  const flush = (): void => {
    if (!pending) return;
    const total = pending.chunks.reduce((sum, c) => sum + c.length, 0);
    const joined = new Uint8Array(total);
    let offset = 0;
    for (const c of pending.chunks) {
      joined.set(c, offset);
      offset += c.length;
    }
    result += decodeCharset(joined, pending.charset);
    pending = null;
  };

  for (const m of value.matchAll(ENCODED_WORD)) {
    const index = m.index ?? 0;
    const between = value.slice(last, index);
    // Entre dos palabras codificadas, el espacio en blanco no cuenta (RFC 2047 §6.2)
    if (!(pending && /^\s*$/.test(between))) {
      flush();
      result += between;
    }
    const charset = (m[1] ?? 'utf-8').split('*')[0]!.toLowerCase();
    const payload = m[3] ?? '';
    const bytes =
      (m[2] ?? 'B').toUpperCase() === 'B' ? decodeBase64(payload) : decodeQuotedPrintable(payload, true);
    const current = pending as { charset: string; chunks: Uint8Array[] } | null;
    if (current && current.charset === charset) {
      current.chunks.push(bytes);
    } else {
      flush();
      pending = { charset, chunks: [bytes] };
    }
    last = index + m[0].length;
  }
  flush();
  return result + value.slice(last);
}
