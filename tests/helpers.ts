import { parseEml } from '../src/parser';
import type { ParsedEmail } from '../src/parser';

/** Construye un correo de prueba a partir de líneas de cabecera y un cuerpo. */
export function email(headers: string[], body = 'Hola.', contentType = 'text/plain; charset=utf-8'): ParsedEmail {
  return parseEml([...headers, `Content-Type: ${contentType}`, '', body].join('\r\n'));
}

/** Bytes de un texto ASCII/latin1. */
export const bytes = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);

/** ZIP mínimo (sin datos) con el directorio central que lista estos nombres. */
export function fakeZip(names: string[], encrypted = false): Uint8Array {
  const u16 = (n: number) => [n & 0xff, (n >> 8) & 0xff];
  const u32 = (n: number) => [...u16(n & 0xffff), ...u16(n >>> 16)];
  const local = [0x50, 0x4b, 0x03, 0x04, ...new Array(26).fill(0)];
  const central: number[] = [];
  for (const name of names) {
    const nameBytes = [...bytes(name)];
    central.push(0x50, 0x4b, 0x01, 0x02, 0, 0, 0, 0, ...u16(encrypted ? 1 : 0), ...new Array(18).fill(0));
    central.push(...u16(nameBytes.length), ...u16(0), ...u16(0), ...new Array(12).fill(0), ...nameBytes);
  }
  const eocd = [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, ...u16(names.length), ...u16(names.length), ...u32(central.length), ...u32(local.length), 0, 0];
  return Uint8Array.from([...local, ...central, ...eocd]);
}
