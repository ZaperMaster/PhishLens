import { firstAddress } from '../parser/address';
import { getHeader, getHeaders } from '../parser/headers';
import { registrableDomain } from '../utils/domains';
import type { Header } from '../parser/types';
import { defineAnalyzer, type Finding } from './types';

export type Mechanism = 'spf' | 'dkim' | 'dmarc';

export interface AuthCheck {
  mechanism: Mechanism;
  /** pass, fail, softfail, neutral, none, temperror, permerror... o null si no aparece. */
  result: string | null;
  /** Dominio evaluado (smtp.mailfrom, header.d o header.from), si aparece. */
  domain: string | null;
  /** Cabecera de la que sale el resultado. */
  source: 'Authentication-Results' | 'Received-SPF' | null;
  /** Explicación en lenguaje sencillo. */
  explanation: string;
}

export interface AuthData {
  spf: AuthCheck;
  dkim: AuthCheck;
  dmarc: AuthCheck;
  /** Servidor que escribió Authentication-Results (authserv-id). */
  authServer: string | null;
}

/** Quita los comentarios (...) anidados: dentro suelen ir resultados ARC que confunden. */
export function stripComments(value: string): string {
  let prev = '';
  let out = value;
  while (out !== prev) {
    prev = out;
    out = out.replace(/\([^()]*\)/g, ' ');
  }
  return out;
}

interface RawResult {
  result: string;
  props: Record<string, string>;
}

/** Saca todos los resultados "mecanismo=resultado prop=valor ..." de una cabecera. */
export function parseAuthResults(value: string): { authServer: string | null; results: Map<Mechanism, RawResult[]> } {
  const clean = stripComments(value);
  const [first, ...rest] = clean.split(';');
  const results = new Map<Mechanism, RawResult[]>();
  for (const stmt of rest) {
    const m = /^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i.exec(stmt);
    if (!m) continue;
    const mech = m[1]!.toLowerCase() as Mechanism;
    const props: Record<string, string> = {};
    for (const p of stmt.matchAll(/([a-z]+\.[a-z-]+)\s*=\s*("[^"]*"|[^\s;]+)/gi)) {
      props[p[1]!.toLowerCase()] = p[2]!.replace(/^"|"$/g, '');
    }
    const list = results.get(mech) ?? [];
    list.push({ result: m[2]!.toLowerCase(), props });
    results.set(mech, list);
  }
  const authServer = (first ?? '').trim().split(/\s+/)[0] || null;
  return { authServer, results };
}

const domainOf = (value: string | undefined): string | null => {
  if (!value) return null;
  const at = value.lastIndexOf('@');
  return (at >= 0 ? value.slice(at + 1) : value).toLowerCase() || null;
};

function explain(mech: Mechanism, result: string | null, domain: string | null): string {
  const d = domain ? ` (${domain})` : '';
  if (result === null) {
    return {
      spf: 'No hay resultado de SPF en las cabeceras, así que no se sabe si el servidor de envío estaba autorizado.',
      dkim: 'No hay resultado de DKIM: no se puede saber si el correo llegó sin modificar.',
      dmarc: 'No hay resultado de DMARC: no se sabe si el dominio del remitente visible está respaldado.',
    }[mech];
  }
  const texts: Record<Mechanism, Record<string, string>> = {
    spf: {
      pass: `El servidor que envió el correo está autorizado por el dominio${d}.`,
      fail: `El dominio${d} indica expresamente que ese servidor NO puede enviar correo en su nombre.`,
      softfail: `El dominio${d} no reconoce al servidor de envío, aunque no pide rechazar el correo. Es sospechoso.`,
      neutral: `El dominio${d} no se pronuncia sobre este servidor: SPF no aporta información.`,
      none: `El dominio${d} no publica registro SPF, así que no se puede comprobar el servidor de envío.`,
    },
    dkim: {
      pass: `El correo lleva una firma digital válida${d}: no se ha modificado por el camino.`,
      fail: `La firma digital${d} no es válida: el correo se ha alterado o la firma es falsa.`,
      none: 'El correo no está firmado con DKIM.',
      neutral: 'La firma DKIM no se pudo evaluar.',
      policy: `La firma${d} es válida pero no cumple la política del receptor.`,
    },
    dmarc: {
      pass: `El dominio del remitente visible${d} está respaldado por SPF o DKIM.`,
      fail: `El dominio del remitente visible${d} no está respaldado ni por SPF ni por DKIM: alguien puede estar usándolo sin permiso.`,
      none: `El dominio${d} no publica política DMARC.`,
      bestguesspass: `No hay DMARC publicado, pero el receptor cree que el dominio${d} está bien alineado.`,
    },
  };
  if (result === 'temperror' || result === 'permerror') {
    return `Hubo un error al comprobar ${mech.toUpperCase()}${d}: DNS mal configurado o un fallo temporal.`;
  }
  return texts[mech][result] ?? `Resultado ${mech.toUpperCase()} = ${result}.`;
}

function pickResult(mech: Mechanism, headers: Header[]): { raw: RawResult | null; authServer: string | null } {
  // La cabecera de más arriba la escribió nuestro servidor: es la más fiable
  for (const h of getHeaders(headers, 'authentication-results')) {
    const parsed = parseAuthResults(h.value);
    const list = parsed.results.get(mech);
    if (!list?.length) continue;
    // DKIM puede tener varias firmas: basta con que una sea válida
    const raw = mech === 'dkim' ? (list.find((r) => r.result === 'pass') ?? list[0]!) : list[0]!;
    return { raw, authServer: parsed.authServer };
  }
  return { raw: null, authServer: null };
}

function buildCheck(mech: Mechanism, headers: Header[]): { check: AuthCheck; authServer: string | null } {
  const { raw, authServer } = pickResult(mech, headers);
  if (raw) {
    const domain =
      mech === 'spf'
        ? domainOf(raw.props['smtp.mailfrom'] ?? raw.props['smtp.helo'])
        : mech === 'dkim'
          ? domainOf(raw.props['header.d'] ?? raw.props['header.i'])
          : domainOf(raw.props['header.from']);
    return {
      check: { mechanism: mech, result: raw.result, domain, source: 'Authentication-Results', explanation: explain(mech, raw.result, domain) },
      authServer,
    };
  }
  if (mech === 'spf') {
    const rs = getHeaders(headers, 'received-spf')[0];
    const result = rs ? (/^\s*([a-z]+)/i.exec(rs.value)?.[1]?.toLowerCase() ?? null) : null;
    if (result) {
      const domain = domainOf(/envelope-from=["<]?([^\s;">]+)/i.exec(rs!.value)?.[1]);
      return {
        check: { mechanism: mech, result, domain, source: 'Received-SPF', explanation: explain(mech, result, domain) },
        authServer: null,
      };
    }
  }
  return { check: { mechanism: mech, result: null, domain: null, source: null, explanation: explain(mech, null, null) }, authServer: null };
}

export const authAnalyzer = defineAnalyzer({
  id: 'auth',
  title: 'Autenticación (SPF, DKIM y DMARC)',
  run(email) {
    const spf = buildCheck('spf', email.headers);
    const dkim = buildCheck('dkim', email.headers);
    const dmarc = buildCheck('dmarc', email.headers);
    const data: AuthData = {
      spf: spf.check,
      dkim: dkim.check,
      dmarc: dmarc.check,
      authServer: dmarc.authServer ?? spf.authServer ?? dkim.authServer,
    };

    const findings: Finding[] = [];
    const checks = [data.spf, data.dkim, data.dmarc];
    const fromDomain = firstAddress(getHeader(email.headers, 'from')?.raw)?.domain ?? null;
    const fromReg = fromDomain ? registrableDomain(fromDomain) : null;
    /** ¿El dominio autenticado es el mismo (dominio registrable) que el del From? */
    const aligned = (c: AuthCheck) => !fromReg || !c.domain || registrableDomain(c.domain) === fromReg;
    if (checks.every((c) => c.result === null)) {
      findings.push({
        rule: 'auth.missing',
        message: 'El correo no trae resultados de SPF, DKIM ni DMARC. Si son cabeceras completas, nadie verificó al remitente.',
      });
    }
    for (const c of checks) {
      const name = c.mechanism.toUpperCase();
      switch (c.result) {
        case null:
          break;
        case 'pass':
        case 'bestguesspass':
          findings.push({
            rule: 'auth.pass',
            message: aligned(c)
              ? `${name} correcto${c.domain ? ` para ${c.domain}` : ''}.`
              : `${name} correcto para ${c.domain}, pero ese no es el dominio del remitente (${fromDomain}).`,
          });
          break;
        case 'fail':
        case 'hardfail':
          findings.push({ rule: `auth.${c.mechanism}-fail`, message: c.explanation });
          break;
        case 'softfail':
          findings.push({ rule: c.mechanism === 'spf' ? 'auth.spf-softfail' : 'auth.neutral', message: c.explanation });
          break;
        default:
          findings.push({ rule: 'auth.neutral', message: `${name}: ${c.explanation}` });
      }
    }

    // Alineación (lo que exige DMARC): SPF o DKIM deben validar el MISMO dominio
    // que ve el usuario en el From. Si DMARC ya dio resultado, manda DMARC.
    const isPass = (c: AuthCheck) => c.result === 'pass' || c.result === 'bestguesspass';
    const dmarcDecided = data.dmarc.result === 'pass' || data.dmarc.result === 'fail';
    const hasResults = checks.some((c) => c.result !== null);
    if (fromReg && hasResults && !dmarcDecided && ![data.spf, data.dkim].some((c) => isPass(c) && aligned(c))) {
      const passed = [data.spf, data.dkim].filter((c) => isPass(c) && c.domain).map((c) => `${c.mechanism.toUpperCase()} para ${c.domain}`);
      findings.push({
        rule: 'auth.unaligned',
        message: passed.length
          ? `Solo se autenticó ${passed.join(' y ')}, que no es el dominio del remitente (${fromDomain}). Cualquiera puede poner ese From.`
          : `Nada autentica el dominio del remitente (${fromDomain}) y no hay resultado DMARC.`,
      });
    }
    return { findings, data };
  },
});
