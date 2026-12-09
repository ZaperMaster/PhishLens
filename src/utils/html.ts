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
}

export interface HtmlScan {
  anchors: HtmlAnchor[];
  /** Destinos de los <form action>. */
  forms: string[];
  /** URL de imágenes remotas (no se cargan nunca). */
  remoteImages: string[];
}

/** Recorre el HTML y saca enlaces, formularios e imágenes remotas. */
export function scanHtml(html: string): HtmlScan {
  const clean = removeInvisible(html);
  const anchors: HtmlAnchor[] = [];
  for (const m of clean.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi)) {
    const href = parseAttributes(m[1] ?? '').href;
    if (href === undefined) continue;
    let text = htmlToText(m[2] ?? '').replace(/\s+/g, ' ');
    if (!text && /<img\b/i.test(m[2] ?? '')) text = '[imagen]';
    anchors.push({ href, text });
  }
  for (const m of clean.matchAll(/<area\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    if (attrs.href) anchors.push({ href: attrs.href, text: attrs.alt ?? '' });
  }
  const forms = [...clean.matchAll(/<form\b([^>]*)>/gi)].map((m) => parseAttributes(m[1] ?? '').action ?? '');
  const remoteImages: string[] = [];
  for (const m of clean.matchAll(/<(?:img|image|input)\b([^>]*)>/gi)) {
    const attrs = parseAttributes(m[1] ?? '');
    const src = attrs.src ?? attrs.href ?? '';
    if (/^\s*(https?:)?\/\//i.test(src)) remoteImages.push(src.trim());
  }
  for (const m of clean.matchAll(/url\(\s*['"]?((?:https?:)?\/\/[^'")\s]+)/gi)) remoteImages.push(m[1]!);
  return { anchors, forms, remoteImages };
}
