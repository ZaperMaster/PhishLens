import { describe, expect, it } from 'vitest';
import { getHeader, getHeaders, parseHeaderBlock, parseStructured } from '../../src/parser/headers';

describe('parseHeaderBlock', () => {
  it('despliega cabeceras en varias líneas', () => {
    const headers = parseHeaderBlock('Subject: Primera\n parte\n\tsegunda\nFrom: a@b.com');
    expect(getHeader(headers, 'subject')?.value).toBe('Primera parte segunda');
    expect(getHeader(headers, 'FROM')?.value).toBe('a@b.com');
  });

  it('decodifica RFC 2047 en value pero conserva raw', () => {
    const [h] = parseHeaderBlock('Subject: =?UTF-8?B?wqFVcmdlbnRlIQ==?=');
    expect(h?.value).toBe('¡Urgente!');
    expect(h?.raw).toBe('=?UTF-8?B?wqFVcmdlbnRlIQ==?=');
  });

  it('mantiene las cabeceras repetidas en orden', () => {
    const headers = parseHeaderBlock('Received: uno\nX-A: 1\nReceived: dos');
    expect(getHeaders(headers, 'received').map((h) => h.value)).toEqual(['uno', 'dos']);
  });

  it('ignora líneas que no son cabeceras (p. ej. la línea "From " de mbox)', () => {
    const headers = parseHeaderBlock('From alguien@x.com Mon Jan  1 10:00:00 2024\nTo: b@c.com');
    expect(headers).toHaveLength(1);
    expect(headers[0]?.name).toBe('To');
  });
});

describe('parseStructured', () => {
  it('parsea Content-Type con parámetros entrecomillados', () => {
    const ct = parseStructured('Multipart/Mixed; boundary="==abc; def=="; charset=utf-8');
    expect(ct.value).toBe('multipart/mixed');
    expect(ct.params.boundary).toBe('==abc; def==');
    expect(ct.params.charset).toBe('utf-8');
  });

  it('soporta nombres de archivo RFC 2231', () => {
    const cd = parseStructured("attachment; filename*=utf-8''factura%20n%C2%BA%201.pdf");
    expect(cd.params.filename).toBe('factura nº 1.pdf');
  });

  it('une continuaciones RFC 2231', () => {
    const cd = parseStructured('attachment; filename*0="informe_"; filename*1="largo.pdf"');
    expect(cd.params.filename).toBe('informe_largo.pdf');
  });

  it('decodifica nombres con palabras RFC 2047 (no estándar pero habitual)', () => {
    const cd = parseStructured('attachment; filename="=?UTF-8?B?ZmFjdHVyYS5wZGYuZXhl?="');
    expect(cd.params.filename).toBe('factura.pdf.exe');
  });
});
