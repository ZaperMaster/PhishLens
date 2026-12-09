import { DANGEROUS_EXTENSIONS, DECOY_EXTENSIONS, FREE_HOSTING, OFF_CHANNEL_HOSTS, RISKY_TLDS, URL_SHORTENERS } from '../data/lists';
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
import { scanHtml } from '../utils/html';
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
  source: 'html' | 'texto' | 'formulario' | 'imagen';
  /** Enlace oculto con estilos (el usuario no lo ve). */
  hidden?: boolean;
  scheme: string | null;
  host: string | null;
  /** Host en Unicode (para ver los homógrafos tal cual se muestran). */
  hostUnicode: string | null;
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

/** Dominio que aparenta el texto visible de un enlace, o null. */
export function domainInText(text: string): string | null {
  const m = DOMAIN_IN_TEXT.exec(text.trim());
  if (!m) return null;
  if (NOT_A_TLD.has(m[2]!.toLowerCase())) return null; // "factura.pdf" no es un dominio
  return m[1]!.toLowerCase();
}

/** Analiza estáticamente una URL. No hace ninguna petición. */
export function analyzeUrl(rawHref: string, text = ''): Omit<LinkInfo, 'source' | 'text'> {
  const issues: LinkIssue[] = [];
  // Los navegadores ignoran tabuladores y saltos de línea dentro de las URL
  let href = rawHref.trim().replace(/[\u0000-\u001f\u007f]/g, '');
  const result = (scheme: string | null, host: string | null) => ({
    href: rawHref.trim(),
    scheme,
    host,
    hostUnicode: host ? toUnicodeHost(host) : null,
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
    const tld = topLevelDomain(host);
    if (RISKY_TLDS.has(tld)) {
      issues.push({ rule: 'links.risky-tld', message: `El dominio usa el TLD «.${tld}», muy frecuente en campañas de phishing.` });
    }
  }

  // El texto visible aparenta un dominio y el destino real es otro (o una IP)
  const shown = host ? domainInText(text) : null;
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

export const linksAnalyzer = defineAnalyzer({
  id: 'links',
  title: 'Enlaces',
  run(email) {
    const raw: { href: string; text: string; source: LinkInfo['source']; hidden?: boolean }[] = [];
    let remoteImages = 0;
    let forms = 0;

    for (const html of email.htmlBodies) {
      const scan = scanHtml(html);
      for (const a of scan.anchors) raw.push({ ...a, source: 'html' });
      for (const action of scan.forms) if (action) raw.push({ href: action, text: '', source: 'formulario' });
      // Las URL de las imágenes también se analizan: los píxeles de seguimiento
      // suelen ir a IPs camufladas o a los mismos alojamientos que el phishing.
      for (const src of scan.remoteImages) raw.push({ href: src.startsWith('//') ? `https:${src}` : src, text: '', source: 'imagen' });
      forms += scan.forms.length;
      remoteImages += scan.remoteImages.length;
    }
    for (const text of email.textBodies) {
      for (const url of extractTextUrls(text)) raw.push({ href: url, text: '', source: 'texto' });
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
      const prefix = link.source === 'imagen' ? `Imagen de ${link.hostUnicode ?? link.href}` : (link.hostUnicode ?? link.href);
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
