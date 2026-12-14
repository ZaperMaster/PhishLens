import { BRANDS, type Brand } from '../data/brands';
import { MULTI_LEVEL_SUFFIXES } from '../data/lists';
import { RESERVED_TLDS, VALID_TLDS } from '../data/tlds';

// ---------------------------------------------------------------------------
// Punycode (RFC 3492): convierte xn--... a Unicode para ver el dominio real
// ---------------------------------------------------------------------------

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;

function adapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASE - T_MIN) * T_MAX) >> 1) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

function digitValue(cp: number): number {
  if (cp >= 48 && cp <= 57) return cp - 22; // 0-9 → 26-35
  if (cp >= 65 && cp <= 90) return cp - 65; // A-Z
  if (cp >= 97 && cp <= 122) return cp - 97; // a-z
  return BASE;
}

/** Decodifica la parte posterior a "xn--" de una etiqueta. Lanza si no es válida. */
export function punycodeDecode(input: string): string {
  const output: number[] = [];
  const basic = Math.max(input.lastIndexOf('-'), 0);
  for (let j = 0; j < basic; j++) {
    const cp = input.charCodeAt(j);
    if (cp >= 0x80) throw new Error('Punycode no válido');
    output.push(cp);
  }
  let n = 128;
  let bias = 72;
  let i = 0;
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldI = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new Error('Punycode no válido');
      const digit = digitValue(input.charCodeAt(idx++));
      if (digit >= BASE) throw new Error('Punycode no válido');
      i += digit * w;
      const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
      if (w > 0x7fffffff) throw new Error('Punycode no válido');
    }
    const len = output.length + 1;
    bias = adapt(i - oldI, len, oldI === 0);
    n += Math.floor(i / len);
    i %= len;
    if (n > 0x10ffff) throw new Error('Punycode no válido');
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

/** Convierte un host con etiquetas xn-- a Unicode (las inválidas se dejan igual). */
export function toUnicodeHost(host: string): string {
  return host
    .toLowerCase()
    .split('.')
    .map((label) => {
      if (!label.startsWith('xn--')) return label;
      try {
        return punycodeDecode(label.slice(4));
      } catch {
        return label;
      }
    })
    .join('.');
}

/** ¿El dominio es internacionalizado (punycode o caracteres no ASCII)? */
export function isIdn(host: string): boolean {
  return /(^|\.)xn--/i.test(host) || /[^\x00-\x7f]/.test(host);
}

// ---------------------------------------------------------------------------
// Dominios registrables e IP
// ---------------------------------------------------------------------------

export function isIpv4(host: string): boolean {
  return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(host);
}

export function isIp(host: string): boolean {
  return isIpv4(host) || /^\[?[0-9a-f]*:[0-9a-f:.]+\]?$/i.test(host);
}

/**
 * Dominio registrable aproximado (eTLD+1): "mail.soporte.banco.co.uk" → "banco.co.uk".
 * Usa una lista corta de sufijos de dos niveles en vez de la Public Suffix List completa.
 */
export function registrableDomain(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (isIp(h)) return h;
  const labels = h.split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const n = MULTI_LEVEL_SUFFIXES.has(labels.slice(-2).join('.')) ? 3 : 2;
  return labels.slice(-n).join('.');
}

/** ¿El host es uno de la lista o un subdominio suyo? Devuelve la entrada que coincide. */
export function matchHostList(host: string, list: readonly string[]): string | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  return list.find((d) => h === d || h.endsWith(`.${d}`)) ?? null;
}

/** ¿La terminación del dominio existe (lista de IANA o reservada para pruebas)? */
export function hasValidTld(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (!h.includes('.') || isIp(h)) return true;
  const tld = topLevelDomain(h);
  if (/[^\x00-\x7f]/.test(tld)) return true; // TLD internacionalizado en Unicode: no se comprueba
  return VALID_TLDS.has(tld) || RESERVED_TLDS.has(tld);
}

/**
 * Motivo por el que un dominio parece generado al azar, o null:
 * etiquetas repetidas ("x7k.x7k.x7k.us"), letras y números mezclados ("kd47rw")
 * o una ristra de consonantes ("qzvkt").
 */
export function randomDomainReason(host: string): string | null {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  const names = labels.slice(0, -1);
  const counts = new Map<string, number>();
  for (const l of names) counts.set(l, (counts.get(l) ?? 0) + 1);
  const repeated = [...counts].find(([, n]) => n >= 2);
  if (repeated) return `repite la etiqueta «${repeated[0]}» ${repeated[1]} veces`;
  const main = registrableDomain(host).split('.')[0] ?? '';
  if (/^[a-z0-9]{5,12}$/.test(main)) {
    const digits = main.replace(/\D/g, '').length;
    if (digits >= 2 && main.length - digits >= 2 && /\d[a-z]/.test(main)) return `«${main}» mezcla letras y números al azar`;
    if (digits === 0 && !/[aeiouy]/.test(main)) return `«${main}» es una ristra de consonantes`;
  }
  return null;
}

export function topLevelDomain(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  return labels[labels.length - 1] ?? '';
}

// ---------------------------------------------------------------------------
// Homógrafos y dominios parecidos
// ---------------------------------------------------------------------------

/** Letras de otros alfabetos que se confunden con letras latinas. */
const CONFUSABLES: Record<string, string> = {
  // Cirílico
  а: 'a', в: 'b', е: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x',
  і: 'i', ј: 'j', ѕ: 's', һ: 'h', ԁ: 'd', ԛ: 'q', ԝ: 'w', ӏ: 'l', ɡ: 'g', ү: 'y', ѵ: 'v',
  // Griego
  α: 'a', β: 'b', ε: 'e', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', ω: 'w',
  // Latín extendido
  ı: 'i', ɑ: 'a', ɩ: 'i', ʟ: 'l', ⅼ: 'l',
};

/**
 * "Esqueleto" visual de un texto: cambia letras de otros alfabetos y trucos
 * habituales (0→o, 1→l, rn→m, vv→w) por la letra latina que imitan.
 */
/** Cambia solo las letras de otros alfabetos que imitan a las latinas (сuenta → cuenta). */
export function foldConfusables(text: string): string {
  let out = '';
  for (const ch of text) out += CONFUSABLES[ch] ?? CONFUSABLES[ch.toLowerCase()] ?? ch;
  return out;
}

export function skeleton(text: string): string {
  let out = '';
  for (const ch of text.normalize('NFKC').toLowerCase()) out += CONFUSABLES[ch] ?? ch;
  return out.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l');
}

const LATIN = /\p{Script=Latin}/u;
const CYRILLIC = /\p{Script=Cyrillic}/u;
const GREEK = /\p{Script=Greek}/u;

/**
 * Explica por qué un dominio es un posible homógrafo, o devuelve null.
 * Un dominio internacionalizado normal (p. ej. "españa.es") no se marca.
 */
export function homographReason(host: string): string | null {
  const unicode = toUnicodeHost(host);
  for (const label of unicode.split('.')) {
    const scripts = [LATIN, CYRILLIC, GREEK].filter((re) => re.test(label)).length;
    if (scripts > 1) return `«${label}» mezcla letras de distintos alfabetos (latino, cirílico o griego)`;
    if (/[^\x00-\x7f]/.test(label)) {
      const sk = skeleton(label);
      if (/^[\x00-\x7f]+$/.test(sk)) return `«${label}» usa letras de otro alfabeto que imitan a «${sk}»`;
    }
  }
  return null;
}

/** Distancia de edición de Levenshtein. */
export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const curr = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j]! + 1, curr[j - 1]! + 1, prev[j - 1]! + cost);
    }
    prev = curr;
  }
  return prev[b.length]!;
}

/** Marca cuyo dominio legítimo es este, si la hay. */
export function brandOfDomain(host: string): Brand | null {
  const reg = registrableDomain(toUnicodeHost(host));
  return BRANDS.find((b) => b.domains.includes(reg)) ?? null;
}

export interface LookalikeMatch {
  brand: Brand;
  legitDomain: string;
  reason: string;
}

/**
 * Detecta dominios que imitan a una marca conocida sin ser suyos:
 * homógrafos, erratas (Levenshtein), el nombre de la marca con añadidos
 * ("banco-aurora-seguridad") o la marca usada como subdominio.
 */
export function findLookalike(host: string): LookalikeMatch | null {
  const unicode = toUnicodeHost(host).replace(/\.$/, '');
  if (!unicode || isIp(unicode) || brandOfDomain(unicode)) return null;
  const reg = registrableDomain(unicode);
  const regLabels = reg.split('.');
  const label = regLabels[0] ?? '';
  const sk = skeleton(label);
  const tokens = sk.split('-');
  const subLabels = unicode.split('.').slice(0, -regLabels.length).map(skeleton);

  for (const brand of BRANDS) {
    for (const legit of brand.domains) {
      const brandLabel = skeleton(legit.split('.')[0] ?? '');
      if (brandLabel.length < 5) continue; // demasiado corto: muchos falsos positivos
      const maxDistance = brandLabel.length >= 8 ? 2 : 1;
      if (sk === brandLabel) {
        return { brand, legitDomain: legit, reason: `«${reg}» imita visualmente a «${legit}»` };
      }
      if (Math.abs(sk.length - brandLabel.length) <= maxDistance && levenshtein(sk, brandLabel) <= maxDistance) {
        return { brand, legitDomain: legit, reason: `«${reg}» se parece mucho a «${legit}» (posible errata intencionada)` };
      }
      if (tokens.includes(brandLabel) || (brandLabel.length >= 7 && sk.includes(brandLabel))) {
        return { brand, legitDomain: legit, reason: `«${reg}» incluye el nombre de ${brand.name} pero no es su dominio (${legit})` };
      }
      if (subLabels.some((s) => s === brandLabel || s.split('-').includes(brandLabel))) {
        return { brand, legitDomain: legit, reason: `«${unicode}» usa «${brandLabel}» como subdominio para parecer de ${brand.name}` };
      }
    }
  }
  return null;
}

/** Normaliza un texto para buscar palabras: sin acentos, minúsculas y solo [a-z0-9 ]. */
export function normalizeWords(text: string): string {
  const plain = skeleton(text.normalize('NFD').replace(/\p{M}/gu, ''));
  return ` ${plain.replace(/[^a-z0-9]+/g, ' ').trim()} `;
}

/** Marcas mencionadas en un texto libre (p. ej. el nombre visible del remitente). */
export function brandsMentioned(text: string): Brand[] {
  const norm = normalizeWords(text);
  // «PayPaI» con I mayúscula se lee como «PayPal»: se prueba también cambiando I por l
  const lAsI = /[a-z]I|I[a-z]/.test(text) ? normalizeWords(text.replace(/I/g, 'l')) : norm;
  return BRANDS.filter((b) => b.keywords.some((k) => norm.includes(normalizeWords(k)) || lAsI.includes(normalizeWords(k))));
}
