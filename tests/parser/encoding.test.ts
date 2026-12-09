import { describe, expect, it } from 'vitest';
import {
  decodeBase64,
  decodeCharset,
  decodeEncodedWords,
  decodeQuotedPrintable,
  binaryToText,
} from '../../src/parser/encoding';

const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

describe('decodeBase64', () => {
  it('decodifica ignorando saltos de línea', () => {
    expect(text(decodeBase64('SG9s\r\nYSBt\ndW5kbw=='))).toBe('Hola mundo');
  });

  it('tolera el padding que falta', () => {
    expect(text(decodeBase64('SG9sYQ'))).toBe('Hola');
  });

  it('devuelve vacío con basura en vez de lanzar', () => {
    expect(decodeBase64('!!!!')).toHaveLength(0);
  });
});

describe('decodeQuotedPrintable', () => {
  it('decodifica =XX y saltos suaves', () => {
    const bytes = decodeQuotedPrintable('Caf=C3=A9 con le=\nche');
    expect(text(bytes)).toBe('Café con leche');
  });

  it('deja un "=" suelto como está', () => {
    expect(text(decodeQuotedPrintable('a=b'))).toBe('a=b');
  });

  it('en modo Q convierte "_" en espacio', () => {
    expect(text(decodeQuotedPrintable('Hola_mundo', true))).toBe('Hola mundo');
  });
});

describe('decodeCharset', () => {
  it('usa el charset indicado', () => {
    expect(decodeCharset(new Uint8Array([0x63, 0x61, 0x66, 0xe9]), 'iso-8859-1')).toBe('café');
  });

  it('cae a UTF-8 con un charset desconocido', () => {
    expect(decodeCharset(new TextEncoder().encode('ñ'), 'x-inventado')).toBe('ñ');
  });
});

describe('decodeEncodedWords (RFC 2047)', () => {
  it('decodifica palabras B y Q', () => {
    expect(decodeEncodedWords('=?UTF-8?B?Q2Fmw6k=?=')).toBe('Café');
    expect(decodeEncodedWords('=?iso-8859-1?Q?Caf=E9_bar?=')).toBe('Café bar');
  });

  it('une palabras contiguas sin el espacio intermedio', () => {
    expect(decodeEncodedWords('=?UTF-8?Q?Hola?= =?UTF-8?Q?_mundo?=')).toBe('Hola mundo');
  });

  it('no rompe un carácter multibyte repartido entre dos palabras', () => {
    // "ñ" = C3 B1, partido en dos palabras base64 distintas
    const a = btoa(String.fromCharCode(0x61, 0xc3));
    const b = btoa(String.fromCharCode(0xb1, 0x6f));
    expect(decodeEncodedWords(`=?utf-8?B?${a}?= =?utf-8?B?${b}?=`)).toBe('año');
  });

  it('respeta el texto normal que rodea a las palabras', () => {
    expect(decodeEncodedWords('Pedido =?UTF-8?Q?n=C2=BA?= 42')).toBe('Pedido nº 42');
  });
});

describe('binaryToText', () => {
  it('interpreta UTF-8 en bruto y cae a Windows-1252', () => {
    expect(binaryToText('\xc3\xb1')).toBe('ñ');
    expect(binaryToText('\xf1')).toBe('ñ');
  });
});
