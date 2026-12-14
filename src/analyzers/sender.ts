import { CORPORATE_WORDS, FREE_PROVIDERS } from '../data/lists';
import { firstAddress, parseAddressList, type Address } from '../parser/address';
import { getHeader } from '../parser/headers';
import {
  brandsMentioned,
  findLookalike,
  hasValidTld,
  homographReason,
  isIdn,
  normalizeWords,
  randomDomainReason,
  registrableDomain,
  toUnicodeHost,
} from '../utils/domains';
import { defineAnalyzer, type Finding } from './types';

export interface SenderData {
  from: Address | null;
  replyTo: Address[];
  returnPath: Address | null;
  /** Dominio del From en Unicode (para ver homógrafos tal cual). */
  fromDomainUnicode: string | null;
  isFreeProvider: boolean;
  /** Marcas que aparecen en el nombre visible. */
  brandsInName: string[];
}

const EMAIL_IN_TEXT = /[\w.+-]+@((?:[\w-]+\.)+[\w-]{2,})/;

export const senderAnalyzer = defineAnalyzer({
  id: 'sender',
  title: 'Remitente',
  run(email) {
    const from = firstAddress(getHeader(email.headers, 'from')?.raw);
    const replyTo = parseAddressList(getHeader(email.headers, 'reply-to')?.raw ?? '');
    const returnPath = firstAddress(getHeader(email.headers, 'return-path')?.raw);
    const findings: Finding[] = [];

    const fromDomain = from?.domain || '';
    const fromReg = fromDomain ? registrableDomain(toUnicodeHost(fromDomain)) : '';
    const brands = from ? brandsMentioned(from.name) : [];
    const isFree = FREE_PROVIDERS.has(fromReg);

    if (!from || !fromDomain) {
      findings.push({ rule: 'sender.missing-from', message: 'No hay una dirección de remitente válida en la cabecera From.' });
    }

    // 1. Nombre visible engañoso
    if (from && fromDomain) {
      for (const brand of brands) {
        if (!brand.domains.includes(fromReg)) {
          findings.push({
            rule: 'sender.display-spoof',
            message: `El nombre visible dice «${from.name}», pero el correo viene de ${fromDomain}, que no es un dominio de ${brand.name}.`,
          });
        }
      }
      const inName = EMAIL_IN_TEXT.exec(from.name);
      if (inName && registrableDomain(inName[1]!.toLowerCase()) !== fromReg) {
        findings.push({
          rule: 'sender.display-spoof',
          message: `El nombre visible incluye la dirección ${inName[0]}, pero el remitente real es ${from.address}.`,
        });
      }
    }

    // 2. Correo gratuito que se hace pasar por empresa
    if (from && isFree) {
      const norm = normalizeWords(from.name);
      const corporate = CORPORATE_WORDS.find((w) => norm.includes(normalizeWords(w)));
      const impersonated = brands.find((b) => !b.domains.includes(fromReg));
      if (impersonated || corporate) {
        findings.push({
          rule: 'sender.free-provider',
          message: `Se presenta como «${from.name}» pero usa una cuenta gratuita de ${fromReg}. Las empresas no escriben desde cuentas gratuitas.`,
        });
      }
    }

    // 2b. Envío masivo (con enlace de baja) desde una cuenta gratuita: las listas de correo
    // legítimas usan su propio dominio o un servicio de listas (que añade List-Id).
    const unsubscribe = getHeader(email.headers, 'list-unsubscribe')?.value ?? '';
    if (from && isFree && unsubscribe && !getHeader(email.headers, 'list-id')) {
      const target = /https?:\/\/([^/>\s]+)/i.exec(unsubscribe)?.[1] ?? /mailto:[^@>\s]+@([^>?\s]+)/i.exec(unsubscribe)?.[1] ?? '';
      findings.push({
        rule: 'sender.bulk-freemail',
        message: `Es un envío masivo (lleva enlace para darse de baja${target ? ` en ${target}` : ''}) hecho desde una cuenta gratuita de ${fromReg}: las empresas de verdad envían sus boletines desde su dominio.`,
      });
    }

    // 3. Homógrafos y dominios parecidos (From y Reply-To)
    const checked = new Set<string>();
    const domains: [string, string][] = [];
    if (fromDomain) domains.push(['From', fromDomain]);
    for (const r of replyTo) if (r.domain) domains.push(['Reply-To', r.domain]);
    for (const [where, domain] of domains) {
      if (checked.has(domain)) continue;
      checked.add(domain);
      const homograph = homographReason(domain);
      if (homograph) {
        findings.push({ rule: 'domain.homograph', message: `${where}: ${homograph}.` });
      } else if (isIdn(domain)) {
        findings.push({ rule: 'domain.idn', message: `${where}: el dominio ${domain} se muestra como «${toUnicodeHost(domain)}».` });
      }
      const look = findLookalike(domain);
      if (look) findings.push({ rule: 'domain.lookalike', message: `${where}: ${look.reason}.` });
    }

    // 4. Dominios inventados o con aspecto aleatorio
    for (const [where, domain] of domains) {
      if (!hasValidTld(domain)) {
        findings.push({
          rule: 'domain.invalid-tld',
          message: `${where}: ${domain} termina en «.${domain.split('.').pop()}», que no es un dominio de primer nivel real. Esa dirección es falsa.`,
        });
      }
    }
    if (from && fromDomain) {
      const random = randomDomainReason(toUnicodeHost(fromDomain));
      if (random) findings.push({ rule: 'sender.random', message: `El dominio ${fromDomain} ${random}: típico de dominios desechables.` });
      const local = from.address.split('@')[0] ?? '';
      if (/\d{6,}/.test(local)) {
        findings.push({ rule: 'sender.random', message: `La dirección «${local}» lleva una ristra de números: típico de cuentas creadas en masa.` });
      }
    }

    // 5. El remitente se hace llamar como tú (tu nombre de usuario o tu dirección)
    const to = firstAddress(getHeader(email.headers, 'to')?.raw);
    if (from && to?.address) {
      const name = normalizeWords(from.name).trim();
      const user = (to.address.split('@')[0] ?? '').toLowerCase();
      const userBase = user.replace(/\d+$/, '');
      const candidates = new Set([user, userBase].map((u) => normalizeWords(u).trim()).filter((u) => u.length >= 4));
      if (name && (candidates.has(name) || name === normalizeWords(to.address).trim()) && from.address.toLowerCase() !== to.address.toLowerCase()) {
        findings.push({
          rule: 'sender.uses-your-name',
          message: `El remitente se llama «${from.name.trim()}», igual que tu dirección (${to.address}), para que creas que te lo envías tú o que es algo tuyo.`,
        });
      }
    }

    // 6. Respuestas o rebotes hacia otro dominio
    if (fromReg) {
      for (const r of replyTo) {
        if (r.domain && registrableDomain(toUnicodeHost(r.domain)) !== fromReg) {
          findings.push({
            rule: 'sender.reply-mismatch',
            message: `Si respondes, el correo irá a ${r.address} (dominio distinto al del remitente, ${fromDomain}).`,
          });
        }
      }
      if (returnPath?.domain && registrableDomain(toUnicodeHost(returnPath.domain)) !== fromReg) {
        findings.push({
          rule: 'sender.reply-mismatch',
          message: `El Return-Path (${returnPath.address}) es de otro dominio. Puede ser un servicio de envíos masivos legítimo o un indicio de suplantación.`,
        });
      }
    }

    const data: SenderData = {
      from,
      replyTo,
      returnPath,
      fromDomainUnicode: fromDomain ? toUnicodeHost(fromDomain) : null,
      isFreeProvider: isFree,
      brandsInName: brands.map((b) => b.name),
    };
    return { findings, data };
  },
});
