import { decodeEncodedWords } from './encoding';
import { splitTopLevel, unquote } from './headers';

export interface Address {
  /** Nombre visible ("PayPal" en "PayPal" <x@y.com>), ya decodificado. */
  name: string;
  /** Dirección completa, p. ej. soporte@empresa.com. */
  address: string;
  local: string;
  /** Dominio en minúsculas y sin punto final. */
  domain: string;
}

/**
 * Parsea una lista de direcciones (From, To, Reply-To...).
 * Recibe el valor sin decodificar (Header.raw) para no confundir comas o
 * ángulos que vengan dentro de palabras codificadas.
 */
export function parseAddressList(raw: string): Address[] {
  // Grupos "nombre: a@b, c@d;" → nos quedamos con las direcciones
  const withoutGroups = raw.replace(/^[^"<@:]*:(?!\/)/, '').replace(/;\s*$/, '');
  return splitTopLevel(withoutGroups, ',')
    .map(parseMailbox)
    .filter((a): a is Address => a !== null);
}

/** Parsea un único buzón: `Nombre <a@b>`, `"Nombre" <a@b>`, `a@b (Nombre)` o `a@b`. */
export function parseMailbox(input: string): Address | null {
  const s = input.trim();
  if (!s) return null;

  let name = '';
  let address = '';
  // Último <...> al final: así un nombre como "Banco <seguro@banco.com>" no engaña
  const angle = /<([^<>]*)>\s*(\([^()]*\)\s*)*$/.exec(s);
  if (angle) {
    address = angle[1] ?? '';
    name = s.slice(0, angle.index).trim();
  } else {
    const comment = /\(([^()]*)\)/.exec(s);
    address = s.replace(/\([^()]*\)/g, '').trim();
    if (comment) name = comment[1] ?? '';
  }

  name = decodeEncodedWords(unquote(name)).replace(/\s+/g, ' ').trim();
  address = address.trim().replace(/^mailto:/i, '');
  if (!address && !name) return null;

  const at = address.lastIndexOf('@');
  const local = at >= 0 ? address.slice(0, at) : address;
  const domain = at >= 0 ? address.slice(at + 1).toLowerCase().replace(/\.$/, '') : '';
  return { name, address, local: unquote(local), domain };
}

/** Atajo: primera dirección de una cabecera, o null. */
export function firstAddress(raw: string | undefined): Address | null {
  if (!raw) return null;
  return parseAddressList(raw)[0] ?? null;
}
