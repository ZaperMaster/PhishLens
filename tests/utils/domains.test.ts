import { describe, expect, it } from 'vitest';
import {
  findLookalike,
  hasValidTld,
  randomDomainReason,
  homographReason,
  isIdn,
  levenshtein,
  punycodeDecode,
  registrableDomain,
  skeleton,
  toUnicodeHost,
} from '../../src/utils/domains';

describe('punycode', () => {
  it('decodifica etiquetas xn--', () => {
    expect(punycodeDecode('espaa-rta')).toBe('españa');
    expect(toUnicodeHost('xn--espaa-rta.es')).toBe('españa.es');
  });

  it('deja igual las etiquetas inválidas', () => {
    expect(toUnicodeHost('xn--$$$.test')).toBe('xn--$$$.test');
  });

  it('detecta dominios internacionalizados', () => {
    expect(isIdn('xn--pypal-4ve.com')).toBe(true);
    expect(isIdn('paypal.com')).toBe(false);
  });
});

describe('registrableDomain', () => {
  it('saca el dominio registrable', () => {
    expect(registrableDomain('mail.soporte.bancoaurora.example')).toBe('bancoaurora.example');
    expect(registrableDomain('www.tienda.co.uk')).toBe('tienda.co.uk');
    expect(registrableDomain('192.168.1.1')).toBe('192.168.1.1');
  });
});

describe('homógrafos', () => {
  it('marca dominios con letras cirílicas que imitan latinas', () => {
    // "pаypal" con "а" cirílica
    expect(homographReason('pаypal.com')).toMatch(/alfabetos|imitan/);
    expect(homographReason(`xn--pypal-4ve.com`)).not.toBeNull();
  });

  it('no marca un dominio internacionalizado normal', () => {
    expect(homographReason('españa.es')).toBeNull();
    expect(homographReason('bancoaurora.example')).toBeNull();
  });

  it('el esqueleto deshace los trucos habituales', () => {
    expect(skeleton('rnicrosoft')).toBe('microsoft');
    expect(skeleton('paypa1')).toBe('paypal');
    expect(levenshtein('nimboenvios', 'nimbo-envios')).toBe(1);
  });
});

describe('findLookalike', () => {
  it('detecta erratas intencionadas', () => {
    expect(findLookalike('bancoauroa.example')?.brand.name).toBe('Banco Aurora');
    expect(findLookalike('paypa1.com')?.brand.name).toBe('PayPal');
  });

  it('detecta la marca con añadidos o como subdominio', () => {
    expect(findLookalike('bancoaurora-seguridad.xyz')?.brand.name).toBe('Banco Aurora');
    expect(findLookalike('nimboenvios.entregas-pendientes.top')?.brand.name).toBe('Nimbo Envíos');
  });

  it('no marca el dominio legítimo ni dominios sin relación', () => {
    expect(findLookalike('bancoaurora.example')).toBeNull();
    expect(findLookalike('login.microsoftonline.com')).toBeNull();
    expect(findLookalike('ejemplo.org')).toBeNull();
    expect(findLookalike('10.0.0.1')).toBeNull();
  });
});

describe('TLD y dominios al azar', () => {
  it('reconoce TLD reales, reservados e inventados', () => {
    expect(hasValidTld('correo.com')).toBe(true);
    expect(hasValidTld('ejemplo.test')).toBe(true);
    expect(hasValidTld('qzvkt.bft')).toBe(false);
  });

  it('detecta dominios generados al azar sin marcar los normales', () => {
    expect(randomDomainReason('x7k.x7k.x7k.us')).toContain('repite');
    expect(randomDomainReason('kd47rw.us')).toContain('mezcla');
    expect(randomDomainReason('qzvkt.bft')).toContain('consonantes');
    expect(randomDomainReason('bancoaurora.example')).toBeNull();
    expect(randomDomainReason('web2print.com')).toBeNull();
  });
});
