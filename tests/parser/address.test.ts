import { describe, expect, it } from 'vitest';
import { firstAddress, parseAddressList, parseMailbox } from '../../src/parser/address';

describe('parseMailbox', () => {
  it('lee nombre entrecomillado y dirección', () => {
    expect(parseMailbox('"Banco Ficticio" <avisos@banco-ficticio.test>')).toEqual({
      name: 'Banco Ficticio',
      address: 'avisos@banco-ficticio.test',
      local: 'avisos',
      domain: 'banco-ficticio.test',
    });
  });

  it('lee el formato sin comillas y normaliza el dominio', () => {
    expect(parseMailbox('Ana Pérez <Ana@Ejemplo.TEST.>')).toMatchObject({ name: 'Ana Pérez', domain: 'ejemplo.test' });
  });

  it('lee una dirección suelta y el formato con comentario', () => {
    expect(parseMailbox('solo@ejemplo.test')).toMatchObject({ name: '', address: 'solo@ejemplo.test' });
    expect(parseMailbox('yo@ejemplo.test (Yo Mismo)')).toMatchObject({ name: 'Yo Mismo', address: 'yo@ejemplo.test' });
  });

  it('no se deja engañar por una dirección dentro del nombre visible', () => {
    const a = parseMailbox('"Soporte <soporte@banco-ficticio.test>" <ladron@malo.test>');
    expect(a?.address).toBe('ladron@malo.test');
    expect(a?.domain).toBe('malo.test');
    expect(a?.name).toBe('Soporte <soporte@banco-ficticio.test>');
  });

  it('decodifica nombres RFC 2047', () => {
    expect(parseMailbox('=?UTF-8?B?U2VndXJpZGFk?= <x@y.test>')?.name).toBe('Seguridad');
  });
});

describe('parseAddressList', () => {
  it('separa por comas fuera de comillas', () => {
    const list = parseAddressList('"Pérez, Ana" <ana@a.test>, luis@b.test');
    expect(list.map((a) => a.address)).toEqual(['ana@a.test', 'luis@b.test']);
    expect(list[0]?.name).toBe('Pérez, Ana');
  });

  it('acepta grupos', () => {
    expect(parseAddressList('Equipo: a@x.test, b@x.test;').map((a) => a.address)).toEqual(['a@x.test', 'b@x.test']);
    expect(parseAddressList('undisclosed-recipients:;')).toEqual([]);
  });

  it('firstAddress devuelve null si no hay nada', () => {
    expect(firstAddress(undefined)).toBeNull();
    expect(firstAddress('<>')).toBeNull();
  });
});
