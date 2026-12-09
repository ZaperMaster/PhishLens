/**
 * Indicadores de compromiso (IOC): las direcciones, dominios, IP, URL y hashes
 * del correo, listos para copiarlos a un SIEM, una lista de bloqueo o un servicio
 * de reputación. Se calculan a partir de los resultados de los demás analizadores.
 */
import { FREE_PROVIDERS } from '../data/lists';
import type { Address } from '../parser/address';
import { isIp, isIpv4 } from '../utils/domains';
import type { Sections } from './index';

export interface Iocs {
  emails: string[];
  domains: string[];
  ips: string[];
  urls: string[];
  sha256: string[];
}

/** Máximo de valores por tipo (los correos enormes tienen cientos de enlaces). */
export const MAX_IOCS = 200;

/** ¿Es una IP privada, local o reservada? (no sirve como indicador) */
export function isPrivateIp(ip: string): boolean {
  if (isIpv4(ip)) {
    const [a, b] = ip.split('.').map(Number) as [number, number];
    return (
      a === 10 || a === 127 || a === 0 || a >= 224 ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v6 = ip.replace(/^\[|\]$/g, '').toLowerCase();
  return v6 === '::1' || v6 === '::' || /^(fe[89ab]|fc|fd)/.test(v6);
}

const add = (set: Set<string>, value: string | null | undefined) => {
  const v = value?.trim();
  if (v && set.size < MAX_IOCS) set.add(v);
};

export function extractIocs(sections: Sections, recipient?: string): Iocs {
  const me = recipient?.toLowerCase();
  const emails = new Set<string>();
  const domains = new Set<string>();
  const ips = new Set<string>();
  const urls = new Set<string>();
  const sha256 = new Set<string>();

  const addAddress = (a: Address | null) => {
    if (!a?.address || a.address.toLowerCase() === me) return;
    add(emails, a.address.toLowerCase());
    // gmail.com, outlook.com…: la dirección es un indicador, el dominio no (no se puede bloquear)
    if (a.domain && !FREE_PROVIDERS.has(a.domain)) add(domains, a.domain);
  };
  const { from, replyTo, returnPath } = sections.sender.data;
  addAddress(from);
  replyTo.forEach(addAddress);
  addAddress(returnPath);

  const auth = sections.auth.data;
  for (const check of [auth.spf, auth.dkim, auth.dmarc]) {
    const d = check.domain?.toLowerCase().replace(/^.*@/, '');
    if (d && !isIp(d) && !FREE_PROVIDERS.has(d)) add(domains, d);
  }

  // IP de los servidores por los que pasó (solo las públicas)
  for (const hop of sections.route.data.hops) {
    const ip = hop.fromIp?.replace(/^\[|\]$/g, '').replace(/^ipv6:/i, '');
    if (ip && isIp(ip) && !isPrivateIp(ip)) add(ips, ip);
  }

  for (const link of sections.links.data.links) {
    if (link.scheme === 'mailto') {
      const address = link.href.replace(/^mailto:/i, '').split('?')[0]?.toLowerCase();
      if (address && address !== me && address.includes('@')) add(emails, decodeURIComponent(address));
      continue;
    }
    if (!link.host) continue;
    add(urls, link.href);
    if (link.finalUrl) add(urls, link.finalUrl);
    for (const host of [link.host, link.finalUrl ? safeHost(link.finalUrl) : null]) {
      if (!host) continue;
      if (isIp(host)) add(ips, host);
      else add(domains, host);
    }
  }

  for (const a of sections.attachments.data.attachments) add(sha256, a.sha256);

  return {
    emails: [...emails],
    domains: [...domains],
    ips: [...ips].filter((ip) => !isPrivateIp(ip)),
    urls: [...urls],
    sha256: [...sha256],
  };
}

function safeHost(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '') || null;
  } catch {
    return null;
  }
}

/** Texto plano con todos los indicadores, en el formato que suelen aceptar SIEM y listas de bloqueo. */
export function iocsToText(iocs: Iocs): string {
  const block = (title: string, values: string[]) => (values.length ? `# ${title}\n${values.join('\n')}\n` : '');
  return [
    block('Direcciones de correo', iocs.emails),
    block('Dominios', iocs.domains),
    block('IP', iocs.ips),
    block('URL (no las abras)', iocs.urls),
    block('SHA-256 de adjuntos', iocs.sha256),
  ]
    .filter(Boolean)
    .join('\n');
}
