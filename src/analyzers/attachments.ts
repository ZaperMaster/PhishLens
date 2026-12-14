import {
  DANGEROUS_EXTENSIONS,
  DECOY_EXTENSIONS,
  EXTENSION_MIME,
  GENERIC_MIME,
  MACRO_EXTENSIONS,
} from '../data/lists';
import type { RuleId } from '../scoring/rules';
import { binaryToText, bytesToBinary } from '../parser/encoding';
import { firstAddress } from '../parser/address';
import { getHeader } from '../parser/headers';
import { inspectAttachmentContent } from '../utils/attachment-content';
import { htmlToText } from '../utils/html';
import { defineAnalyzer, type Finding } from './types';

export interface AttachmentIssue {
  rule: RuleId;
  message: string;
}

export interface AttachmentInfo {
  filename: string;
  contentType: string;
  size: number;
  sha256: string;
  /** Tipo real según los primeros bytes (null si no se reconoce). */
  detectedType: string | null;
  /** Ficheros que hay dentro, si es un ZIP. */
  archiveEntries: string[];
  /** URL encontradas dentro (PDF, HTML, SVG). No se abren. */
  urls: string[];
  issues: AttachmentIssue[];
}

export interface AttachmentsData {
  attachments: AttachmentInfo[];
}

/** Caracteres de control bidireccional: invierten cómo se ve el nombre ("fdp.exe" → "exe.pdf"). */
const BIDI_CHARS = /[‪-‮⁦-⁩‎‏]/;

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(data));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const startsWith = (data: Uint8Array, bytes: number[], offset = 0) =>
  data.length >= offset + bytes.length && bytes.every((b, i) => data[offset + i] === b);

/** Reconoce el tipo real de un fichero por su firma ("número mágico"). */
export function sniffType(data: Uint8Array): string | null {
  if (startsWith(data, [0x4d, 0x5a])) return 'exe';
  if (startsWith(data, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
  if (startsWith(data, [0x25, 0x50, 0x44, 0x46])) return 'pdf';
  if (startsWith(data, [0x50, 0x4b, 0x03, 0x04]) || startsWith(data, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (startsWith(data, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
  if (startsWith(data, [0x43, 0x44, 0x30, 0x30, 0x31], 0x8001)) return 'iso';
  if (startsWith(data, [0x7b, 0x5c, 0x72, 0x74, 0x66])) return 'rtf';
  if (startsWith(data, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
  if (startsWith(data, [0x52, 0x61, 0x72, 0x21])) return 'rar';
  if (startsWith(data, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) return 'lnk';
  if (startsWith(data, [0x89, 0x50, 0x4e, 0x47])) return 'png';
  if (startsWith(data, [0xff, 0xd8, 0xff])) return 'jpg';
  if (startsWith(data, [0x47, 0x49, 0x46, 0x38])) return 'gif';
  const head = bytesToBinary(data.subarray(0, 512)).replace(/^﻿|^\xef\xbb\xbf/, '').trimStart().toLowerCase();
  // Solo detecta el tipo de archivo (no filtra HTML); la «i» sobra tras toLowerCase, pero lo deja explícito
  if (/^(<!doctype html|<html|<script|<svg|<\?xml[^>]*>\s*<svg)/i.test(head)) return head.includes('<svg') ? 'svg' : 'html';
  return null;
}

/** Lista los nombres de un ZIP leyendo su directorio central (sin descomprimir nada). */
export function listZipEntries(data: Uint8Array, max = 200): { names: string[]; encrypted: boolean } {
  const names: string[] = [];
  let encrypted = false;
  // Fin del directorio central: firma PK\x05\x06 en los últimos ~64 KB
  let eocd = -1;
  for (let i = data.length - 22; i >= Math.max(0, data.length - 65557); i--) {
    if (startsWith(data, [0x50, 0x4b, 0x05, 0x06], i)) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return { names, encrypted };
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let pos = view.getUint32(eocd + 16, true);
  const count = view.getUint16(eocd + 10, true);
  for (let n = 0; n < count && names.length < max; n++) {
    if (pos + 46 > data.length || !startsWith(data, [0x50, 0x4b, 0x01, 0x02], pos)) break;
    const flags = view.getUint16(pos + 8, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    if (flags & 1) encrypted = true;
    names.push(binaryToText(bytesToBinary(data.subarray(pos + 46, pos + 46 + nameLen))));
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return { names, encrypted };
}

/** ¿Hay un proyecto VBA dentro de un documento OLE (Office 97-2003)? */
function oleHasMacros(data: Uint8Array): boolean {
  // Los nombres de los flujos OLE van en UTF-16LE
  const needle = [...'_VBA_PROJECT'].flatMap((c) => [c.charCodeAt(0), 0]);
  const limit = Math.min(data.length, 20 * 1024 * 1024);
  for (let i = 0; i + needle.length <= limit; i++) {
    if (data[i] === needle[0] && startsWith(data, needle, i)) return true;
  }
  return false;
}

export function extensionsOf(filename: string): string[] {
  const base = filename.trim().replace(/[\s.]+$/, '').split(/[\\/]/).pop() ?? '';
  return base.split('.').slice(1).map((e) => e.toLowerCase().trim());
}

/** Analiza un adjunto sin abrirlo ni ejecutarlo: solo se leen sus bytes. */
export async function analyzeAttachment(
  filename: string,
  contentType: string,
  data: Uint8Array,
  recipient?: string,
): Promise<AttachmentInfo> {
  const issues: AttachmentIssue[] = [];
  const name = filename || '(sin nombre)';
  const exts = extensionsOf(name);
  const ext = exts[exts.length - 1] ?? '';
  const detected = sniffType(data);
  const mime = contentType.toLowerCase();
  let archiveEntries: string[] = [];

  if (BIDI_CHARS.test(name)) {
    issues.push({
      rule: 'attachments.dangerous',
      message: 'El nombre lleva caracteres invisibles que invierten el texto para disimular la extensión real.',
    });
  }
  if (DANGEROUS_EXTENSIONS.has(ext)) {
    const prev = exts[exts.length - 2];
    issues.push({
      rule: 'attachments.dangerous',
      message:
        prev && DECOY_EXTENSIONS.has(prev)
          ? `Doble extensión: parece un .${prev}, pero en realidad es un .${ext}.`
          : `La extensión .${ext} puede ejecutar código al abrirse.`,
    });
  } else if (detected && ['exe', 'elf', 'lnk', 'iso'].includes(detected)) {
    issues.push({ rule: 'attachments.dangerous', message: `Se presenta como .${ext || '¿?'} pero por dentro es un fichero ${detected.toUpperCase()}.` });
  } else if ((detected === 'html' || detected === 'svg') && !['html', 'htm', 'svg', 'txt'].includes(ext)) {
    issues.push({ rule: 'attachments.dangerous', message: `Por dentro es ${detected.toUpperCase()}: al abrirlo se ejecutaría en el navegador.` });
  }

  if (MACRO_EXTENSIONS.has(ext)) {
    issues.push({ rule: 'attachments.macros', message: `Las extensiones .${ext} son documentos de Office con macros.` });
  }

  if (detected === 'zip') {
    const zip = listZipEntries(data);
    archiveEntries = zip.names;
    if (zip.names.some((n) => /(^|\/)vbaProject\.bin$/i.test(n)) && !MACRO_EXTENSIONS.has(ext)) {
      issues.push({ rule: 'attachments.macros', message: 'El documento contiene un proyecto de macros (vbaProject.bin).' });
    }
    const inner = zip.names.filter((n) => DANGEROUS_EXTENSIONS.has(extensionsOf(n).pop() ?? ''));
    if (inner.length) {
      issues.push({ rule: 'attachments.dangerous', message: `El comprimido contiene ficheros peligrosos: ${inner.slice(0, 5).join(', ')}.` });
    }
    if (zip.encrypted) {
      issues.push({
        rule: 'attachments.encrypted-archive',
        message: 'Es un ZIP protegido con contraseña: así los antivirus no pueden ver lo que hay dentro. Es un truco habitual para colar malware.',
      });
    } else if (!['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'odt', 'ods', 'odp', 'jar', 'apk'].includes(ext)) {
      issues.push({ rule: 'attachments.archive', message: `Es un ZIP con ${zip.names.length} fichero(s).` });
    }
  } else if (detected === 'ole' && oleHasMacros(data) && !MACRO_EXTENSIONS.has(ext)) {
    issues.push({ rule: 'attachments.macros', message: 'El documento de Office antiguo contiene macros (_VBA_PROJECT).' });
  } else if (detected === '7z' || detected === 'rar') {
    issues.push({ rule: 'attachments.archive', message: `Es un comprimido ${detected.toUpperCase()}: PhishLens no puede ver su contenido.` });
  }

  // Tipo declarado vs. extensión vs. contenido real
  const expected = EXTENSION_MIME[ext];
  if (expected && mime && !GENERIC_MIME.has(mime) && !expected.includes(mime)) {
    issues.push({ rule: 'attachments.type-mismatch', message: `Se declara como ${mime}, pero la extensión .${ext} corresponde a ${expected[0]}.` });
  }
  const sniffMatches: Record<string, string[]> = {
    pdf: ['pdf'],
    zip: ['zip', 'docx', 'xlsx', 'pptx'],
    ole: ['doc', 'xls', 'ppt'],
    png: ['png'],
    jpg: ['jpg', 'jpeg'],
    gif: ['gif'],
  };
  const realExtOk = Object.entries(sniffMatches).find(([, list]) => list.includes(ext));
  if (realExtOk && detected && detected !== realExtOk[0] && !['exe', 'elf', 'lnk', 'iso', 'html', 'svg'].includes(detected)) {
    issues.push({ rule: 'attachments.type-mismatch', message: `La extensión es .${ext} pero el contenido real es ${detected.toUpperCase()}.` });
  }

  // Lo que hay dentro de los PDF, HTML y SVG
  const inspection = inspectAttachmentContent(data, detected, /calendar/i.test(mime) ? 'ics' : ext, recipient);
  if (inspection) issues.push(...inspection.issues);

  return {
    filename: name,
    contentType: mime,
    size: data.length,
    sha256: await sha256Hex(data),
    detectedType: detected,
    archiveEntries,
    urls: inspection?.urls ?? [],
    issues,
  };
}

export const attachmentsAnalyzer = defineAnalyzer({
  id: 'attachments',
  title: 'Adjuntos',
  async run(email) {
    const recipient = firstAddress(getHeader(email.headers, 'to')?.raw)?.address;
    const attachments = await Promise.all(email.attachments.map((a) => analyzeAttachment(a.filename, a.contentType, a.data, recipient)));
    const findings: Finding[] = attachments.flatMap((a) => a.issues.map((i) => ({ rule: i.rule, message: `${a.filename}: ${i.message}` })));
    // Comprimido + contraseña escrita en el cuerpo: el cifrado solo sirve para esquivar el antivirus
    const body = [...email.textBodies, ...email.htmlBodies.map(htmlToText)].join('\n');
    const password = /(?:contrase(?:ñ|n)a|password|passwd|clave|pwd|pass|senha|mot de passe|kennwort)\s*(?:del? (?:archivo|fichero|zip|documento)\s*)?(?:es|is|:|=)\s*[«"'“]?([^\s«»"'“”]{3,30})/i.exec(body);
    const archive = attachments.find((a) => ['zip', '7z', 'rar'].includes(a.detectedType ?? '') || /\.(zip|7z|rar|gz|tgz|ace|arj|cab|iso|img)$/i.test(a.filename));
    if (password && archive && !findings.some((f) => f.rule === 'attachments.encrypted-archive')) {
      findings.push({
        rule: 'attachments.encrypted-archive',
        message: `${archive.filename}: el correo da la contraseña del comprimido («${password[1]}»). Se cifra solo para que el antivirus no pueda revisarlo.`,
      });
    }
    const data: AttachmentsData = { attachments };
    return { findings, data };
  },
});
