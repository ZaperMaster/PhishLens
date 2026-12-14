/**
 * Utilidades para leer HTML hostil como TEXTO, con expresiones regulares.
 * Nunca se crea un DOM con el HTML del correo: así no se ejecuta nada ni se
 * carga ningún recurso remoto, y el mismo código funciona en los tests.
 */

const NAMED_ENTITIES: Record<string, string> = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', euro: '€',
  aacute: 'á', eacute: 'é', iacute: 'í', oacute: 'ó', uacute: 'ú', ntilde: 'ñ', Ntilde: 'Ñ', uuml: 'ü',
  iexcl: '¡', iquest: '¿', ordm: 'º', ordf: 'ª', hellip: '…', laquo: '«', raquo: '»', middot: '·',
};

export function decodeEntities(text: string): string {
  return text.replace(/&(#[xX][0-9a-fA-F]+|#\d+|[a-zA-Z]+);?/g, (match, entity: string) => {
    if (entity.startsWith('#')) {
      const code = entity[1] === 'x' || entity[1] === 'X' ? parseInt(entity.slice(2), 16) : parseInt(entity.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return match.endsWith(';') ? (NAMED_ENTITIES[entity] ?? match) : match;
  });
}

/** Quita comentarios, <script>, <style> y <head>, que no son contenido visible. */
export function removeInvisible(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|head|title)\b[\s\S]*?<\/\1\s*>/gi, ' ');
}

/** Convierte un fragmento HTML en texto plano visible. */
export function htmlToText(html: string): string {
  return decodeEntities(
    removeInvisible(html)
      .replace(/<(br|\/p|\/div|\/tr|\/li|\/h[1-6])\b[^>]*>/gi, '\n')
      .replace(/<[^>]*>/g, ' '),
  )
    .replace(/[ \t ]+/g, ' ')
    .replace(/\s*\n\s*/g, '\n')
    .trim();
}

/** Parsea los atributos de una etiqueta. Gana la primera aparición de cada uno. */
export function parseAttributes(source: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const m of source.matchAll(re)) {
    const name = m[1]!.toLowerCase();
    if (name in attrs) continue;
    attrs[name] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return attrs;
}

export interface HtmlAnchor {
  href: string;
  text: string;
  /** El propio <a> está oculto con estilos (display:none, font-size:0...). */
  hidden: boolean;
}

const HIDDEN_STYLE = /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|max-height\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])/i;

/** Caracteres que no se ven: anchos cero, guion blando, marcas de dirección, etiquetas Unicode. */
export const INVISIBLE_CHARS = /[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁩ㅤ﻿ﾠ]|\udb40[\udc00-\udc7f]/g;

/**
 * Texto que el HTML esconde con estilos (display:none, tamaño 0, opacidad 0...).
 * Los spammers meten ahí párrafos de relleno para engañar a los filtros.
 */
export function hiddenText(html: string): string {
  const clean = removeInvisible(html);
  const parts: string[] = [];
  const re = /<(div|span|p|td|table|font|center)\b([^>]*)>([\s\S]*?)<\/\1\s*>/gi;
  for (const m of clean.matchAll(re)) {
    if (isHiddenByAttributes(parseAttributes(m[2] ?? ''))) parts.push(htmlToText(m[3] ?? ''));
  }
  return parts.join(' ').replace(INVISIBLE_CHARS, '').replace(/\s+/g, ' ').trim();
}

/** El HTML sin los elementos ocultos con estilos: lo que de verdad se ve. */
export function stripHidden(html: string): string {
  // Se busca cada etiqueta de apertura oculta (aunque esté dentro de otra visible) y se quita
  // hasta su cierre. Los anidados del mismo tipo se cuentan para cerrar en el sitio correcto.
  const open = /<(div|span|p|td|table|font|center)\b([^>]*)>/gi;
  let out = '';
  let last = 0;
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = open.exec(html)) && guard++ < 5000) {
    if (!isHiddenByAttributes(parseAttributes(m[2] ?? ''))) continue;
    const tag = m[1]!.toLowerCase();
    const re = new RegExp(`<(/?)${tag}\\b[^>]*>`, 'gi');
    re.lastIndex = open.lastIndex;
    let depth = 1;
    let end = html.length;
    let t: RegExpExecArray | null;
    while ((t = re.exec(html))) {
      depth += t[1] ? -1 : 1;
      if (depth === 0) {
        end = re.lastIndex;
        break;
      }
    }
    out += html.slice(last, m.index);
    last = end;
    open.lastIndex = end;
  }
  return out + html.slice(last);
}

/**
 * Trozos ocultos metidos en mitad de una palabra («con<span hidden>xq</span>traseña»):
 * el lector ve «contraseña», pero los filtros leen «conxqtraseña».
 */
export function hiddenInsideWords(html: string): number {
  let count = 0;
  for (const m of removeInvisible(html).matchAll(/\p{L}<(div|span|font)\b([^>]*)>([\s\S]*?)<\/\1\s*>(?=\p{L})/giu)) {
    if (isHiddenByAttributes(parseAttributes(m[2] ?? '')) && htmlToText(m[3] ?? '').trim()) count++;
  }
  return count;
}

/** ¿Los atributos de una etiqueta la ocultan? */
export function isHiddenByAttributes(attrs: Record<string, string>): boolean {
  return 'hidden' in attrs || HIDDEN_STYLE.test(attrs.style ?? '');
}

export interface HtmlScan {
  anchors: HtmlAnchor[];
  /** Destinos de los <form action>. */
  forms: string[];
  /** URL de imágenes remotas (no se cargan nunca). */
  remoteImages: string[];
  /** Webs incrustadas (iframe, frame, embed, object) y redirecciones automáticas (meta refresh). */
  embeds: { url: string; kind: string }[];
}

/** Resuelve un enlace relativo con la etiqueta <base href> del HTML, si la hay. */
function resolveWithBase(href: string, base: string | null): string {
  if (!base || /^\s*[a-z][a-z0-9+.-]*:/i.test(href) || /^\s*(#|$)/.test(href)) return href;
  try {
    return new URL(href.trim(), base).href;
  } catch {
    return href;
  }
}

/** Recorre el HTML y saca enlaces, formularios e imágenes remotas. */
export function scanHtml(html: string): HtmlScan {
  const clean = removeInvisible(html);
  const anchors: HtmlAnchor[] = [];
  const baseTag = /<base\b([^>]*)>/i.exec(html);
  const baseHref = baseTag ? (parseAttributes(baseTag[1] ?? '').href ?? '').trim() : '';
  const base = /^https?:\/\//i.test(baseHref) ? baseHref : null;
  for (const m of clean.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    const href = attrs.href;
    if (href === undefined) continue;
    // Quita también los caracteres invisibles (espacio de ancho cero, guion blando...)
    let text = htmlToText(m[2] ?? '')
      .replace(INVISIBLE_CHARS, '')
      .replace(/\s+/g, ' ');
    if (!text.trim() && /<img\b/i.test(m[2] ?? '')) text = '[imagen]';
    anchors.push({ href: resolveWithBase(href, base), text, hidden: isHiddenByAttributes(attrs) });
  }
  for (const m of clean.matchAll(/<area\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    if (attrs.href) anchors.push({ href: resolveWithBase(attrs.href, base), text: attrs.alt ?? '', hidden: false });
  }
  const forms = [...clean.matchAll(/<form\b([^>]*)>/gi)].map((m) => parseAttributes(m[1] ?? '').action ?? '');
  const remoteImages: string[] = [];
  for (const m of clean.matchAll(/<(?:img|image|input)\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    const src = attrs.src ?? attrs.href ?? '';
    if (/^\s*(https?:)?\/\//i.test(src)) remoteImages.push(src.trim());
  }
  for (const m of clean.matchAll(/url\(\s*['"]?((?:https?:)?\/\/[^'")\s]+)/gi)) remoteImages.push(m[1]!);
  const embeds: { url: string; kind: string }[] = [];
  for (const m of clean.matchAll(/<(iframe|frame|embed|object)\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[2] ?? '');
    const url = (attrs.src ?? attrs.data ?? '').trim();
    if (url && !/^(cid|about):/i.test(url)) embeds.push({ url: resolveWithBase(url, base), kind: m[1]!.toLowerCase() });
  }
  // meta refresh (puede ir en <head>, por eso se busca en el HTML original)
  for (const m of html.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    const target = /^\s*\d*\s*;?\s*url\s*=\s*['"]?([^'"\s]+)/i.exec(attrs.content ?? '')?.[1];
    if (/^refresh$/i.test(attrs['http-equiv'] ?? '') && target) embeds.push({ url: resolveWithBase(target, base), kind: 'meta refresh' });
  }
  return { anchors, forms, remoteImages, embeds };
}
