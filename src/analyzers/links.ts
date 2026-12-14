import { DANGEROUS_EXTENSIONS, DECOY_EXTENSIONS, FORM_SERVICES, FREE_HOSTING, OFF_CHANNEL_HOSTS, RISKY_TLDS, URL_SHORTENERS } from '../data/lists';
import { firstAddress } from '../parser/address';
import { getHeader } from '../parser/headers';
import type { RuleId } from '../scoring/rules';
import {
  brandOfDomain,
  findLookalike,
  hasValidTld,
  homographReason,
  isIdn,
  isIp,
  isIpv4,
  matchHostList,
  registrableDomain,
  toUnicodeHost,
  topLevelDomain,
} from '../utils/domains';
import { htmlToText, scanHtml } from '../utils/html';
import { inspectAttachmentContent } from '../utils/attachment-content';
import { extensionsOf, sniffType } from './attachments';
import { defineAnalyzer, type Finding } from './types';

export interface LinkIssue {
  rule: RuleId;
  message: string;
}

export interface LinkInfo {
  /** Destino real tal como viene en el correo. Nunca se abre. */
  href: string;
  /** Texto visible del enlace (vacío en los enlaces de texto plano). */
  text: string;
  source: 'html' | 'texto' | 'formulario' | 'imagen' | 'adjunto';
  /** Enlace oculto con estilos (el usuario no lo ve). */
  hidden?: boolean;
  scheme: string | null;
  host: string | null;
  /** Host en Unicode (para ver los homógrafos tal cual se muestran). */
  hostUnicode: string | null;
  /** Destino final si el enlace pasa por una redirección que lo deja ver. */
  finalUrl?: string;
  issues: LinkIssue[];
}

export interface LinksData {
  links: LinkInfo[];
  remoteImages: number;
  forms: number;
  /** true si había más enlaces de los que se analizan. */
  truncated: boolean;
}

export const MAX_LINKS = 500;
const DANGEROUS_SCHEMES = new Set(['javascript', 'data', 'vbscript', 'file']);
const NON_WEB_SCHEMES = new Set(['mailto', 'tel', 'sms', 'cid', 'callto']);
// ".com" también es una extensión ejecutable de MS-DOS, pero en un texto visible casi
// siempre es un dominio: si se trata como extensión, «paypal.com» nunca se compararía.
const NOT_A_TLD = new Set(
  [...DECOY_EXTENSIONS, ...DANGEROUS_EXTENSIONS, 'php', 'asp', 'aspx', 'jsp'].filter((e) => e !== 'com'),
);
const EMAIL_TEXT = /^\s*[^\s@]+\s*@\s*[^\s@]+\.[^\s@]+\s*$/;

const TEXT_URL = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+/gi;
const DOMAIN_IN_TEXT = /(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^\s@/]+@)?((?:[\p{L}\p{N}-]+\.)+([\p{L}]{2,}))\b/iu;

/** Saca las URL de un texto plano, sin la puntuación final. */
export function extractTextUrls(text: string): string[] {
  return [...text.matchAll(TEXT_URL)].map((m) => {
    let url = m[0].replace(/[.,;:!?'"»]+$/, '');
    // Paréntesis de cierre sobrantes: "(ver https://x.com/a)"
    while (url.endsWith(')') && (url.match(/\(/g)?.length ?? 0) < (url.match(/\)/g)?.length ?? 0)) {
      url = url.slice(0, -1);
    }
    return url;
  });
}

const BARE_DOMAIN = /(?<![\p{L}\p{N}@./:_%-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(\/[^\s<>"'`]*)?(?![\p{L}\p{N}@_-])/giu;
const MAX_BARE = 50;

/**
 * Dominios escritos sin http:// ni www. («Entra en banco-falso.com/login», «wa.me/34600…»).
 * Se devuelven con http:// delante para poder analizarlos. Solo cuentan los TLD reales.
 */
export function extractBareDomains(text: string): string[] {
  const rest = text.replace(TEXT_URL, ' ');
  const found = new Set<string>();
  for (const m of rest.matchAll(BARE_DOMAIN)) {
    const host = m[1]!.toLowerCase();
    const tld = host.slice(host.lastIndexOf('.') + 1);
    if (!hasValidTld(host) || NOT_A_TLD.has(tld)) continue;
    const path = (m[2] ?? '').replace(/[.,;:!?'")»]+$/, '');
    found.add(`http://${host}${path}`);
    if (found.size >= MAX_BARE) break;
  }
  return [...found];
}

/** Dominio que aparenta el texto visible de un enlace, o null. */
export function domainInText(text: string): string | null {
  const m = DOMAIN_IN_TEXT.exec(text.trim());
  if (!m) return null;
  if (NOT_A_TLD.has(m[2]!.toLowerCase())) return null; // "factura.pdf" no es un dominio
  return m[1]!.toLowerCase();
}

/**
 * Redirectores abiertos de webs conocidas que se usan para que el enlace
 * parezca de Google, YouTube, Facebook... y luego lleve a otra parte.
 */
const OPEN_REDIRECTS: [host: RegExp, path: RegExp, params: string[]][] = [
  [/^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/, /^\/url$/, ['q', 'url']],
  [/^(www\.|m\.)?youtube\.com$/, /^\/redirect$/, ['q']],
  [/^(l|lm)\.facebook\.com$/, /^\/l\.php$/, ['u']],
  [/^l\.instagram\.com$/, /^\/?$/, ['u']],
  [/^(www\.)?linkedin\.com$/, /^\/redir\/redirect/, ['url']],
  [/^(www\.)?bing\.com$/, /^\/ck\/a$/, ['u']],
  [/^(www\.)?baidu\.com$/, /^\/link$/, ['url']],
  [/^away\.vk\.com$/, /^\/away\.php$/, ['to']],
  [/^(www\.)?pinterest\.[a-z.]+$/, /^\/offsite/, ['url']],
  [/^click\.snapchat\.com$/, /./, ['u', 'url']],
];

const looksLikeUrl = (v: string) => /^(https?:\/\/|www\.)/i.test(v.trim());

/** Base64 (también la variante para URL) a texto, o null si no lo es. */
function fromBase64(value: string): string | null {
  try {
    return atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  } catch {
    return null;
  }
}

/**
 * Si la URL es una redirección que deja ver el destino, lo devuelve.
 * `abused` indica un redirector abierto de una web conocida (se penaliza);
 * los envoltorios de seguridad como Safe Links solo se desenvuelven.
 */
export function redirectTarget(href: string): { target: string; via: string; abused: boolean } | null {
  let url: URL;
  try {
    url = new URL(href);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const host = url.hostname.toLowerCase();
  const path = url.pathname.toLowerCase();
  const param = (names: string[]) => names.map((n) => url.searchParams.get(n)).find((v) => v && looksLikeUrl(v)) ?? null;

  if (/\.safelinks\.protection\.outlook\.com$/.test(host)) {
    const target = param(['url']);
    return target ? { target, via: host, abused: false } : null;
  }
  // Google AMP: https://www.google.com/amp/s/dominio/ruta
  const amp = /^(www\.)?google\.[a-z.]+$/.test(host) ? /^\/amp\/(s\/)?(.+)$/i.exec(url.pathname) : null;
  if (amp) return { target: `${amp[1] ? 'https' : 'http'}://${amp[2]}`, via: host, abused: true };

  for (const [hostRe, pathRe, names] of OPEN_REDIRECTS) {
    if (!hostRe.test(host) || !pathRe.test(path)) continue;
    let target = param(names);
    // Bing codifica el destino en base64 con el prefijo «a1»
    if (!target && host.endsWith('bing.com')) {
      const u = url.searchParams.get('u');
      const decoded = u?.startsWith('a1') ? fromBase64(u.slice(2)) : null;
      if (decoded && looksLikeUrl(decoded)) target = decoded;
    }
    if (target) return { target, via: host, abused: true };
  }
  // Cualquier otra web que lleve otra URL completa en un parámetro (rastreadores, redirecciones)
  for (const [, value] of url.searchParams) {
    if (!/^https?:\/\//i.test(value)) continue;
    try {
      const inner = new URL(value);
      if (registrableDomain(inner.hostname) !== registrableDomain(host)) return { target: value, via: host, abused: false };
    } catch {
      /* no es una URL */
    }
  }
  return null;
}

/** Analiza estáticamente una URL. No hace ninguna petición. */
export function analyzeUrl(rawHref: string, text = '', depth = 0): Omit<LinkInfo, 'source' | 'text'> {
  const issues: LinkIssue[] = [];
  let finalUrl: string | undefined;
  // Los navegadores ignoran tabuladores y saltos de línea dentro de las URL
  let href = rawHref.trim().replace(/[\u0000-\u001f\u007f]/g, '');
  const result = (scheme: string | null, host: string | null) => ({
    href: rawHref.trim(),
    scheme,
    host,
    hostUnicode: host ? toUnicodeHost(host) : null,
    ...(finalUrl ? { finalUrl } : {}),
    issues,
  });

  let scheme = /^([a-z][a-z0-9+.-]*):/i.exec(href)?.[1]?.toLowerCase() ?? null;
  if (!scheme && /^www\./i.test(href)) {
    href = `http://${href}`;
    scheme = 'http';
  }
  if (scheme && DANGEROUS_SCHEMES.has(scheme)) {
    issues.push({ rule: 'links.obfuscated', message: `Usa el esquema «${scheme}:», que puede ejecutar código o esconder contenido.` });
    return result(scheme, null);
  }
  if (!scheme || NON_WEB_SCHEMES.has(scheme)) return result(scheme, null);

  const authority = /^[a-z][a-z0-9+.-]*:[/\\]*([^/?#\\]*)/i.exec(href)?.[1] ?? '';
  const at = authority.lastIndexOf('@');
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
  let host = (hostPort.startsWith('[') ? hostPort.slice(0, hostPort.indexOf(']') + 1) : hostPort.replace(/:\d*$/, ''))
    .toLowerCase()
    .replace(/\.$/, '');

  if (at >= 0) {
    issues.push({
      rule: 'links.obfuscated',
      message: `Contiene «@»: el navegador ignora «${authority.slice(0, at)}» y en realidad va a ${host || '(vacío)'}.`,
    });
  }
  if (/%[0-9a-f]{2}/i.test(host)) {
    issues.push({ rule: 'links.obfuscated', message: 'El dominio está escrito con codificación %XX para ocultarlo.' });
    try {
      host = decodeURIComponent(host);
    } catch {
      /* se queda codificado */
    }
  }
  if (/%25[0-9a-f]{2}/i.test(href)) {
    issues.push({ rule: 'links.obfuscated', message: 'La URL tiene doble codificación (%25…), típica para evadir filtros.' });
  }

  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    issues.push({ rule: 'links.obfuscated', message: `«${host}» es una dirección IP escrita como un único número.` });
  } else if (/^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){1,3}$/i.test(host) && !isIpv4(host)) {
    issues.push({ rule: 'links.obfuscated', message: `«${host}» es una dirección IP escrita en octal o hexadecimal.` });
  } else if (isIp(host)) {
    issues.push({ rule: 'links.obfuscated', message: `Lleva a una dirección IP (${host}) en vez de a un dominio.` });
  } else if (host) {
    const homograph = homographReason(host);
    if (homograph) issues.push({ rule: 'domain.homograph', message: homograph });
    else if (isIdn(host)) issues.push({ rule: 'domain.idn', message: `El dominio ${host} se muestra como «${toUnicodeHost(host)}».` });

    const look = findLookalike(host);
    if (look) issues.push({ rule: 'domain.lookalike', message: look.reason });

    const reg = registrableDomain(toUnicodeHost(host));
    if (URL_SHORTENERS.has(host) || URL_SHORTENERS.has(reg)) {
      issues.push({ rule: 'links.shortener', message: `${host} es un acortador: no se ve a dónde lleva realmente.` });
    }
    if (!hasValidTld(host)) {
      issues.push({ rule: 'domain.invalid-tld', message: `«.${topLevelDomain(host)}» no es un dominio de primer nivel real.` });
    }
    const hosting = matchHostList(host, FREE_HOSTING);
    if (hosting) {
      issues.push({
        rule: 'links.free-hosting',
        message: `Alojamiento gratuito${hosting !== host ? ` (${hosting})` : ''}: cualquiera puede colgar ahí una página, aunque el dominio parezca de confianza.`,
      });
    }
    if (matchHostList(host, OFF_CHANNEL_HOSTS)) {
      issues.push({ rule: 'links.off-channel', message: `Abre un chat (${host}) para seguir la conversación fuera del correo, donde no hay filtros.` });
    }
    const path = /^[a-z][a-z0-9+.-]*:[/\\]*[^/?#\\]*([^?#]*)/i.exec(href)?.[1] ?? '';
    const formService = FORM_SERVICES.find(([h, p]) => (host === h || host.endsWith(`.${h}`)) && p.test(path));
    if (formService) {
      issues.push({
        rule: 'links.form-service',
        message: `Es un formulario de ${formService[0]}: cualquiera puede crear uno para pedir contraseñas o datos sin montar una web.`,
      });
    }
    // Otro dominio escrito en la ruta: https://web-cualquiera.net/www.mibanco.es/login
    for (const m of path.matchAll(/(?:^|[/=@.-])((?:www\.)?(?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/?#&]|$)/gi)) {
      const inPath = m[1]!.toLowerCase();
      const ext = inPath.slice(inPath.lastIndexOf('.') + 1);
      if (!hasValidTld(inPath) || NOT_A_TLD.has(ext) || registrableDomain(inPath) === registrableDomain(host)) continue;
      if (inPath.startsWith('www.') || brandOfDomain(inPath)) {
        issues.push({
          rule: 'links.domain-in-path',
          message: `Lleva «${inPath}» en la ruta para que parezca esa web, pero el dominio real es ${toUnicodeHost(host)}.`,
        });
        break;
      }
    }
    const tld = topLevelDomain(host);
    if (RISKY_TLDS.has(tld)) {
      issues.push({ rule: 'links.risky-tld', message: `El dominio usa el TLD «.${tld}», muy frecuente en campañas de phishing.` });
    }
  }

  // Redirecciones: se analiza también el destino final (sin abrirlo)
  const redirect = host && depth < 3 ? redirectTarget(href) : null;
  if (redirect) {
    const inner = analyzeUrl(redirect.target, text, depth + 1);
    finalUrl = inner.finalUrl ?? redirect.target;
    const innerHost = inner.hostUnicode ?? redirect.target;
    if (redirect.abused) {
      issues.push({
        rule: 'links.open-redirect',
        message: `Pasa por la redirección de ${redirect.via} para que parezca de esa web, pero acaba en ${innerHost}.`,
      });
    }
    for (const issue of inner.issues) {
      if (issue.rule === 'links.http') continue;
      issues.push({ rule: issue.rule, message: issue.message.startsWith('Destino final') ? issue.message : `Destino final (${innerHost}): ${issue.message}` });
    }
  }

  // El texto visible aparenta un dominio y el destino real es otro (o una IP)
  const shown = host && !redirect ? domainInText(text) : null;
  if (shown) {
    const reg = registrableDomain(toUnicodeHost(host));
    const shownReg = registrableDomain(toUnicodeHost(shown));
    const sameBrand = brandOfDomain(shown) !== null && brandOfDomain(shown) === brandOfDomain(host);
    if (shownReg !== reg && !sameBrand) {
      issues.push({
        rule: 'links.text-mismatch',
        message: EMAIL_TEXT.test(text)
          ? `El texto parece una dirección de correo («${text.trim()}»), pero al pulsarlo abre la web «${toUnicodeHost(host)}».`
          : `El texto muestra «${shown}», pero el enlace lleva a «${toUnicodeHost(host)}».`,
      });
    }
  }

  if (scheme === 'http') issues.push({ rule: 'links.http', message: 'El enlace no usa HTTPS.' });
  return result(scheme, host || null);
}

/** Rutas de páginas de acceso o verificación. */
const LOGIN_PATH = /log-?in|sign-?in|logon|auth|verif|webmail|owa|o365|office365|outlook|account|cuenta|valid|secure|session|password|passwd|contrase/i;

export const linksAnalyzer = defineAnalyzer({
  id: 'links',
  title: 'Enlaces',
  run(email) {
    const raw: { href: string; text: string; source: LinkInfo['source']; hidden?: boolean }[] = [];
    let remoteImages = 0;
    let forms = 0;
    const embeds: { url: string; kind: string }[] = [];

    for (const html of email.htmlBodies) {
      const scan = scanHtml(html);
      for (const a of scan.anchors) raw.push({ ...a, source: 'html' });
      for (const action of scan.forms) if (action) raw.push({ href: action, text: '', source: 'formulario' });
      // Las URL de las imágenes también se analizan: los píxeles de seguimiento
      // suelen ir a IPs camufladas o a los mismos alojamientos que el phishing.
      for (const src of scan.remoteImages) raw.push({ href: src.startsWith('//') ? `https:${src}` : src, text: '', source: 'imagen' });
      for (const e of scan.embeds) {
        raw.push({ href: e.url.startsWith('//') ? `https:${e.url}` : e.url, text: `[${e.kind}]`, source: 'html' });
        embeds.push(e);
      }
      forms += scan.forms.length;
      remoteImages += scan.remoteImages.length;
      // URL y dominios escritos en el texto visible, fuera de los enlaces
      const visible = htmlToText(html.replace(/<a\b[\s\S]*?<\/a\s*>/gi, ' '));
      for (const url of [...extractTextUrls(visible), ...extractBareDomains(visible)]) raw.push({ href: url, text: '', source: 'texto' });
    }
    for (const text of email.textBodies) {
      for (const url of [...extractTextUrls(text), ...extractBareDomains(text)]) raw.push({ href: url, text: '', source: 'texto' });
    }
    // Enlaces dentro de adjuntos PDF, HTML o SVG (el phishing con PDF lleva ahí el enlace)
    for (const a of email.attachments) {
      const inspection = inspectAttachmentContent(a.data, sniffType(a.data), extensionsOf(a.filename).pop() ?? '');
      for (const url of inspection?.urls ?? []) raw.push({ href: url, text: '', source: 'adjunto' });
    }

    const seen = new Set<string>();
    const unique = raw.filter((l) => {
      const key = `${l.source}|${l.href}|${l.text}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    const links: LinkInfo[] = unique.slice(0, MAX_LINKS).map((l) => ({
      ...analyzeUrl(l.href, l.text),
      text: l.text,
      source: l.source,
      ...(l.hidden ? { hidden: true } : {}),
    }));

    const findings: Finding[] = [];
    // Muchos correos repiten el mismo enlace: se agrupan los avisos idénticos
    const grouped = new Map<string, { rule: RuleId; message: string; count: number }>();
    for (const link of links) {
      const where = link.hostUnicode ?? link.href;
      const prefix = link.source === 'imagen' ? `Imagen de ${where}` : link.source === 'adjunto' ? `En un adjunto, ${where}` : where;
      for (const issue of link.issues) {
        if (issue.rule === 'links.http') continue; // se resume abajo
        const message = `${prefix}: ${issue.message}`;
        const entry = grouped.get(`${issue.rule}|${message}`);
        if (entry) entry.count++;
        else grouped.set(`${issue.rule}|${message}`, { rule: issue.rule, message, count: 1 });
      }
    }
    for (const { rule, message, count } of grouped.values()) {
      findings.push({ rule, message: count > 1 ? `${message} (${count} enlaces)` : message });
    }
    const hidden = links.filter((l) => l.hidden && l.scheme !== null && !NON_WEB_SCHEMES.has(l.scheme));
    if (hidden.length) {
      findings.push({
        rule: 'links.hidden',
        message: `${hidden.length} enlace(s) ocultos con estilos (display:none, tamaño 0...): no los ves, pero están ahí para engañar a los filtros o rastrearte.`,
      });
    }
    const recipient = firstAddress(getHeader(email.headers, 'to')?.raw)?.address?.toLowerCase();
    if (recipient) {
      const variants = [recipient, encodeURIComponent(recipient).toLowerCase()];
      const tracked = links.filter((l) => variants.some((v) => l.href.toLowerCase().includes(v)));
      if (tracked.length) {
        findings.push({
          rule: 'links.personalized',
          message: `${tracked.length} enlace(s) o imagen(es) llevan tu dirección (${recipient}) en la URL: al abrirlos confirmas que tu correo existe y lo lees.`,
        });
      }
    }
    if (embeds.length) {
      const e = embeds[0]!;
      findings.push({
        rule: 'links.embedded',
        message:
          e.kind === 'meta refresh'
            ? `El HTML redirige solo a ${e.url} (meta refresh) en cuanto se abre.`
            : `El HTML incrusta otra web (${e.kind}: ${e.url}). Los correos legítimos no lo hacen y los programas de correo serios lo bloquean.`,
      });
    }
    if (recipient) {
      const variants = [recipient, encodeURIComponent(recipient).toLowerCase()];
      const login = links.find(
        (l) =>
          l.source !== 'imagen' &&
          l.host &&
          !brandOfDomain(l.host) &&
          variants.some((v) => l.href.toLowerCase().includes(v)) &&
          LOGIN_PATH.test(l.href.replace(/^[a-z]+:\/\/[^/]*/i, '')) &&
          !/unsub|baja|opt-?out|preferenc|remove|darse|newsletter/i.test(l.href),
      );
      if (login) {
        findings.push({
          rule: 'links.prefilled-login',
          message: `El enlace a ${login.hostUnicode} lleva a una página de acceso con tu dirección ya escrita: así el formulario falso parece tu cuenta de verdad.`,
        });
      }
    }
    const httpCount = links.filter((l) => l.scheme === 'http' && l.source !== 'imagen').length;
    if (httpCount) findings.push({ rule: 'links.http', message: `${httpCount} enlace(s) sin HTTPS.` });
    if (forms) {
      findings.push({ rule: 'links.form', message: 'El HTML incluye un formulario: los correos legítimos casi nunca piden datos así.' });
    }
    if (remoteImages) {
      findings.push({
        rule: 'links.remote-images',
        message: `El HTML intenta cargar ${remoteImages} imagen(es) remota(s); PhishLens no las carga (pueden servir para rastrearte).`,
      });
    }

    const data: LinksData = { links, remoteImages, forms, truncated: unique.length > MAX_LINKS };
    return { findings, data };
  },
});
