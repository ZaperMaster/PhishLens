import { describe, expect, it } from 'vitest';
import { analyzeAttachment, extensionsOf, listZipEntries, sha256Hex, sniffType } from '../../src/analyzers/attachments';
import { bytes, fakeZip } from '../helpers';

const rulesOf = async (name: string, type: string, data: Uint8Array) =>
  (await analyzeAttachment(name, type, data)).issues.map((i) => i.rule);

const PDF = bytes('%PDF-1.7\n...');
const EXE = bytes('MZ\x90\x00\x03');

describe('utilidades', () => {
  it('calcula el SHA-256', async () => {
    expect(await sha256Hex(bytes('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('reconoce el tipo real por la firma', () => {
    expect(sniffType(PDF)).toBe('pdf');
    expect(sniffType(EXE)).toBe('exe');
    expect(sniffType(bytes('  <!DOCTYPE html><html>'))).toBe('html');
    expect(sniffType(fakeZip(['a.txt']))).toBe('zip');
    expect(sniffType(bytes('hola'))).toBeNull();
  });

  it('lista un ZIP sin descomprimirlo', () => {
    expect(listZipEntries(fakeZip(['doc/a.txt', 'b.exe']))).toEqual({ names: ['doc/a.txt', 'b.exe'], encrypted: false });
    expect(listZipEntries(fakeZip(['x'], true)).encrypted).toBe(true);
    expect(listZipEntries(bytes('no es un zip'))).toEqual({ names: [], encrypted: false });
  });

  it('saca todas las extensiones', () => {
    expect(extensionsOf('Factura.PDF.exe ')).toEqual(['pdf', 'exe']);
    expect(extensionsOf('sin_extension')).toEqual([]);
  });
});

describe('analyzeAttachment', () => {
  it('un PDF normal no tiene problemas', async () => {
    const info = await analyzeAttachment('factura.pdf', 'application/pdf', PDF);
    expect(info.issues).toEqual([]);
    expect(info).toMatchObject({ size: PDF.length, detectedType: 'pdf' });
    expect(info.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('extensiones peligrosas y doble extensión', async () => {
    expect(await rulesOf('script.js', 'application/javascript', bytes('alert(1)'))).toEqual(['attachments.dangerous']);
    const info = await analyzeAttachment('factura.pdf.exe', 'application/octet-stream', EXE);
    expect(info.issues[0]?.message).toMatch(/Doble extensión/);
    expect(await rulesOf('imagen.iso', 'application/octet-stream', bytes('x'))).toEqual(['attachments.dangerous']);
  });

  it('ejecutable disfrazado y HTML disfrazado', async () => {
    expect(await rulesOf('factura.pdf', 'application/pdf', EXE)).toEqual(['attachments.dangerous']);
    expect(await rulesOf('doc.txt', 'text/plain', EXE)).toEqual(['attachments.dangerous']);
    expect(await rulesOf('aviso.pdf', 'application/pdf', bytes('<html><script>'))).toEqual(['attachments.dangerous']);
  });

  it('caracteres RTLO en el nombre', async () => {
    expect(await rulesOf('factura‮fdp.exe', 'application/octet-stream', EXE)).toContain('attachments.dangerous');
  });

  it('macros de Office', async () => {
    expect(await rulesOf('nominas.xlsm', 'application/vnd.ms-excel.sheet.macroEnabled.12', fakeZip(['xl/workbook.xml']))).toEqual([
      'attachments.macros',
    ]);
    const docx = fakeZip(['word/document.xml', 'word/vbaProject.bin']);
    expect(await rulesOf('contrato.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', docx)).toEqual([
      'attachments.macros',
    ]);
    const ole = Uint8Array.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, ...[...'_VBA_PROJECT'].flatMap((c) => [c.charCodeAt(0), 0])]);
    expect(await rulesOf('pedido.doc', 'application/msword', ole)).toEqual(['attachments.macros']);
  });

  it('ZIP con ejecutables dentro', async () => {
    const rules = await rulesOf('documentos.zip', 'application/zip', fakeZip(['leeme.txt', 'factura.pdf.scr']));
    expect(rules).toEqual(['attachments.dangerous', 'attachments.archive']);
  });

  it('el tipo MIME o el contenido no coinciden con la extensión', async () => {
    expect(await rulesOf('foto.jpg', 'application/pdf', bytes('\xff\xd8\xff\xe0'))).toEqual(['attachments.type-mismatch']);
    expect(await rulesOf('informe.pdf', 'application/octet-stream', bytes('\x89PNG'))).toEqual(['attachments.type-mismatch']);
  });
});
