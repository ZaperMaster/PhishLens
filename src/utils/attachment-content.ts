/**
 * Inspección estática del contenido de adjuntos HTML, SVG y PDF.
 * Solo se leen los bytes como texto: nada se ejecuta, se renderiza ni se abre.
 */
import type { RuleId } from '../scoring/rules';
import { binaryToText, bytesToBinary } from '../parser/encoding';
import { decodeEntities, parseAttributes, scanHtml } from './html';

export interface ContentIssue {
  rule: RuleId;
  message: string;
}

export interface ContentInspection {
  issues: ContentIssue[];
  /** URL que contiene el adjunto (enlaces, formularios, redirecciones). */
  urls: string[];
}

/** Máximo de bytes que se revisan de cada adjunto. */
const MAX_SCAN = 10 * 1024 * 1024;
const MAX_URLS = 100;

/** Funciones de JavaScript típicas del «HTML smuggling»: fabrican un fichero dentro del navegador. */
const SMUGGLING_APIS: [RegExp, string][] = [
  [/\batob\s*\(/, 'atob()'],
  [/\bnew\s+Blob\s*\(/, 'new Blob()'],
  [/\bURL\.createObjectURL\s*\(/, 'URL.createObjectURL()'],
  [/\bmsSaveOrOpenBlob\b|\bmsSaveBlob\b/, 'msSaveOrOpenBlob()'],
  [/\.download\s*=|\bdownload\s*=\s*["'][^"']+\.[a-z0-9]{2,5}["']/i, 'atributo download'],
  [/data:application\/(?:octet-stream|x-msdownload|zip|x-zip-compressed)[;,]/i, 'data:application/octet-stream'],
];

/** Señales de JavaScript ofuscado. */
const OBFUSCATION: [RegExp, string][] = [
  [/\beval\s*\(/, 'eval()'],
  [/\bunescape\s*\(/, 'unescape()'],
  [/document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)/, 'document.write() de texto codificado'],
  [/String\.fromCharCode\s*\((?:\s*\d+\s*,){20,}/, 'String.fromCharCode() con muchos números'],
];

const REDIRECTS = [
  /<meta\b[^>]*http-equiv\s*=\s*["']?refresh[^>]*content\s*=\s*["']?\s*\d*\s*;?\s*url\s*=\s*([^"'>\s]+)/i,
  /(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["'`]([^"'`]+)["'`]/,
  /location\.(?:replace|assign)\s*\(\s*["'`]([^"'`]+)["'`]/,
  /window\.open\s*\(\s*["'`](https?:[^"'`]+)["'`]/,
];

const uniq = (values: string[]) => [...new Set(values)];

/** Revisa un adjunto HTML o SVG. `recipient` es la dirección del destinatario, si se conoce. */
export function inspectHtmlAttachment(data: Uint8Array, recipient?: string): ContentInspection {
  const issues: ContentIssue[] = [];
  const raw = binaryToText(bytesToBinary(data.subarray(0, MAX_SCAN)));
  const html = decodeEntities(raw);
  const scripts = [...raw.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)].map((m) => m[1] ?? '').join('\n');
  const handlers = [...raw.matchAll(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi)].map((m) => m[1] ?? '').join('\n');
  const code = `${scripts}\n${handlers}`;

  // 1. HTML smuggling: con JavaScript fabrica y descarga un fichero
  const smuggling = SMUGGLING_APIS.filter(([re]) => re.test(code) || (re.source.startsWith('data:') && re.test(raw))).map(([, name]) => name);
  const bigBase64 = /["'`][A-Za-z0-9+/=]{5000,}["'`]/.test(code);
  if (smuggling.length >= 2 || (smuggling.length >= 1 && bigBase64)) {
    issues.push({
      rule: 'attachments.html-smuggling',
      message: `Al abrirlo, su JavaScript fabrica un fichero dentro de tu navegador (${smuggling.join(', ')}${bigBase64 ? ', datos en base64 muy largos' : ''}): es la técnica «HTML smuggling» para colar malware sin que lo vea el antivirus del correo.`,
    });
  }

  // 2. Código ofuscado
  const obfuscated = OBFUSCATION.filter(([re]) => re.test(code)).map(([, name]) => name);
  const hexNames = (code.match(/\b_0x[0-9a-f]{4,}\b/gi) ?? []).length;
  if (hexNames >= 20) obfuscated.push(`${hexNames} variables tipo _0x…`);
  if (obfuscated.length) {
    issues.push({
      rule: 'attachments.html-smuggling',
      message: `Lleva JavaScript ofuscado (${obfuscated.join(', ')}): se esconde para que no se pueda leer qué hace.`,
    });
  }

  // 3. Página falsa de inicio de sesión
  const passwordField = [...html.matchAll(/<input\b([^>]*)>/gi)].some((m) => /^password$/i.test(parseAttributes(m[1] ?? '').type ?? ''));
  const scan = scanHtml(html);
  const posts = scan.forms.filter((a) => /^\s*https?:/i.test(a));
  if (passwordField) {
    issues.push({
      rule: 'attachments.phish-page',
      message: 'Es una página con un campo de contraseña: un formulario de inicio de sesión falso que se abre desde tu propio equipo.',
    });
  } else if (posts.length) {
    issues.push({ rule: 'attachments.phish-page', message: `Tiene un formulario que envía lo que escribas a ${posts[0]}.` });
  }
  const ajaxPost = /\b(fetch|XMLHttpRequest|\$\.(?:ajax|post))\b/.test(code) && /pass(word)?|pwd|contrase/i.test(code);
  if (ajaxPost && !passwordField) {
    issues.push({ rule: 'attachments.phish-page', message: 'Su JavaScript envía datos que parecen contraseñas a un servidor.' });
  }

  // 4. Redirección automática a otra web
  const redirects = uniq(
    REDIRECTS.map((re) => re.exec(html)?.[1] ?? re.exec(code)?.[1] ?? '').filter((u) => /^(https?:)?\/\//i.test(u.trim())),
  );
  if (redirects.length) {
    issues.push({ rule: 'attachments.phish-page', message: `Al abrirlo te redirige a ${redirects[0]}: el adjunto solo sirve para llevarte a una web.` });
  }

  // 5. Lleva tu dirección escrita para rellenar el formulario (phishing dirigido)
  if (recipient && (passwordField || posts.length || scripts) && html.toLowerCase().includes(recipient.toLowerCase())) {
    issues.push({
      rule: 'attachments.phish-page',
      message: `Lleva tu dirección (${recipient}) escrita dentro, para que el formulario falso parezca personalizado.`,
    });
  }

  const urls = uniq([
    ...scan.anchors.map((a) => a.href),
    ...posts,
    ...redirects,
    ...[...raw.matchAll(/\bhttps?:\/\/[^\s"'`<>()\\]+/gi)].map((m) => m[0]),
  ])
    .map((u) => u.trim())
    .filter((u) => /^(https?:)?\/\//i.test(u))
    .map((u) => (u.startsWith('//') ? `https:${u}` : u));

  return { issues, urls: urls.slice(0, MAX_URLS) };
}

/** Revisa un PDF buscando contenido activo y enlaces (solo los objetos no comprimidos). */
export function inspectPdf(data: Uint8Array): ContentInspection {
  const issues: ContentIssue[] = [];
  const text = bytesToBinary(data.subarray(0, MAX_SCAN));
  // Los nombres PDF pueden escribirse con #XX: /J#61vaScript = /JavaScript
  const names = text.replace(/#([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
  const active: string[] = [];
  if (/\/(JavaScript|JS)\b/.test(names)) active.push('JavaScript');
  if (/\/Launch\b/.test(names)) active.push('una acción que abre programas (/Launch)');
  if (/\/EmbeddedFiles?\b/.test(names)) active.push('ficheros incrustados');
  if (/\/(OpenAction|AA)\b/.test(names) && active.length) active.push('se ejecuta solo al abrirlo');
  if (/\/XFA\b/.test(names)) active.push('formularios XFA');
  if (active.length) {
    issues.push({
      rule: 'attachments.pdf-active',
      message: `El PDF contiene ${active.join(', ')}. Un PDF normal (una factura, un documento) no lo necesita.`,
    });
  }
  const urls = uniq(
    [...names.matchAll(/\/URI\s*\(((?:\\.|[^\\)])*)\)/g)].map((m) => m[1]!.replace(/\\(.)/g, '$1').trim()),
  ).filter((u) => /^(https?:\/\/|www\.)/i.test(u));
  return { issues, urls: urls.slice(0, MAX_URLS) };
}

/** Elige la inspección según el tipo real (`detected`) o la extensión. */
export function inspectAttachmentContent(data: Uint8Array, detected: string | null, ext: string, recipient?: string): ContentInspection | null {
  if (detected === 'pdf') return inspectPdf(data);
  if (detected === 'html' || detected === 'svg' || ['html', 'htm', 'shtml', 'xhtml', 'svg', 'mht', 'mhtml'].includes(ext)) {
    return inspectHtmlAttachment(data, recipient);
  }
  return null;
}
