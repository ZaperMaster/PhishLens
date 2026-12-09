import {
  binaryToBytes,
  bytesToBinary,
  decodeBase64,
  decodeCharset,
  decodeQuotedPrintable,
} from './encoding';
import { getHeader, parseHeaderBlock, parseStructured } from './headers';
import type { Header, ParsedEmail } from './types';

/** Límites para que un correo malicioso no bloquee el navegador. */
export const MAX_DEPTH = 20;
export const MAX_PARTS = 500;

interface Context {
  email: ParsedEmail;
  parts: number;
}

/**
 * Parsea un correo .eml completo o solo un bloque de cabeceras pegadas.
 * Acepta el texto pegado (string) o los bytes del archivo.
 */
export function parseEml(input: string | Uint8Array | ArrayBuffer): ParsedEmail {
  const bytes =
    typeof input === 'string'
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);

  // Normalizamos los finales de línea y quitamos líneas vacías iniciales (texto pegado)
  const binary = bytesToBinary(bytes).replace(/\r\n?/g, '\n').replace(/^\s*\n/, '');

  const email: ParsedEmail = { headers: [], textBodies: [], htmlBodies: [], attachments: [], warnings: [] };
  const { headers, body } = splitEntity(binary);
  email.headers = headers;
  walk(headers, body, 0, { email, parts: 0 });
  return email;
}

/** Separa cabeceras y cuerpo de una entidad MIME por la primera línea vacía. */
export function splitEntity(entity: string): { headers: Header[]; body: string } {
  if (entity.startsWith('\n')) return { headers: [], body: entity.slice(1) };
  const idx = entity.indexOf('\n\n');
  if (idx < 0) return { headers: parseHeaderBlock(entity), body: '' };
  return { headers: parseHeaderBlock(entity.slice(0, idx)), body: entity.slice(idx + 2) };
}

/** Trocea el cuerpo de un multipart por su boundary. */
export function splitMultipart(body: string, boundary: string): { parts: string[]; closed: boolean } {
  const delimiter = `--${boundary}`;
  const parts: string[] = [];
  let current: string[] | null = null;
  for (const line of body.split('\n')) {
    const trimmed = line.replace(/[ \t]+$/, '');
    if (trimmed === `${delimiter}--`) {
      if (current) parts.push(current.join('\n'));
      return { parts, closed: true };
    }
    if (trimmed === delimiter) {
      if (current) parts.push(current.join('\n'));
      current = [];
      continue;
    }
    current?.push(line);
  }
  if (current) parts.push(current.join('\n'));
  return { parts, closed: false };
}

/** Deshace el Content-Transfer-Encoding de una parte. */
export function decodeTransfer(body: string, encoding: string): Uint8Array {
  switch (encoding.trim().toLowerCase()) {
    case 'base64':
      return decodeBase64(body);
    case 'quoted-printable':
      return decodeQuotedPrintable(body);
    default:
      return binaryToBytes(body);
  }
}

function warn(ctx: Context, message: string): void {
  if (!ctx.email.warnings.includes(message)) ctx.email.warnings.push(message);
}

function walk(headers: Header[], body: string, depth: number, ctx: Context): void {
  if (++ctx.parts > MAX_PARTS) {
    warn(ctx, `El correo tiene más de ${MAX_PARTS} partes MIME; el resto no se ha analizado.`);
    return;
  }

  const contentType = parseStructured(getHeader(headers, 'content-type')?.raw ?? 'text/plain');
  const type = contentType.value || 'text/plain';
  const dispHeader = getHeader(headers, 'content-disposition');
  const disposition = dispHeader ? parseStructured(dispHeader.raw) : undefined;

  if (type.startsWith('multipart/')) {
    const boundary = contentType.params.boundary;
    if (!boundary) {
      warn(ctx, 'Hay una parte multipart sin boundary; se trata como texto.');
      ctx.email.textBodies.push(decodeCharset(binaryToBytes(body)));
      return;
    }
    if (depth >= MAX_DEPTH) {
      warn(ctx, `El anidamiento MIME supera ${MAX_DEPTH} niveles; el resto no se ha analizado.`);
      return;
    }
    const { parts, closed } = splitMultipart(body, boundary);
    if (!closed) warn(ctx, 'Una parte multipart no tiene boundary de cierre (estructura MIME incompleta).');
    for (const raw of parts) {
      const sub = splitEntity(raw);
      walk(sub.headers, sub.body, depth + 1, ctx);
    }
    return;
  }

  const encoding = getHeader(headers, 'content-transfer-encoding')?.value ?? '7bit';
  const data = decodeTransfer(body, encoding);
  const filename = disposition?.params.filename ?? contentType.params.name ?? '';
  const isBody =
    disposition?.value !== 'attachment' && !filename && (type === 'text/plain' || type === 'text/html');

  if (isBody) {
    const text = decodeCharset(data, contentType.params.charset);
    if (type === 'text/html') ctx.email.htmlBodies.push(text);
    else ctx.email.textBodies.push(text);
    return;
  }

  ctx.email.attachments.push({
    filename,
    contentType: type,
    disposition: disposition?.value || 'inline',
    size: data.length,
    data,
  });
}
