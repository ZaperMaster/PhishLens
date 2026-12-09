import { describe, expect, it } from 'vitest';
import { MAX_FILE_BYTES, validateFile, validatePaste } from '../../src/ui/input';

describe('validateFile', () => {
  const file = (name: string, size = 100, type = '') => ({ name, size, type });

  it('acepta .eml con tipos habituales', () => {
    expect(validateFile(file('correo.eml'))).toBeNull();
    expect(validateFile(file('CORREO.EML', 100, 'message/rfc822'))).toBeNull();
  });

  it('rechaza otras extensiones o tipos', () => {
    expect(validateFile(file('foto.png', 100, 'image/png'))).toMatch(/\.eml/);
    expect(validateFile(file('falso.eml', 100, 'text/html'))).toMatch(/\.eml/);
    expect(validateFile(file('virus.exe'))).toMatch(/\.eml/);
  });

  it('rechaza vacíos y demasiado grandes', () => {
    expect(validateFile(file('a.eml', 0))).toMatch(/vacío/);
    expect(validateFile(file('a.eml', MAX_FILE_BYTES + 1))).toMatch(/25 MB/);
  });
});

describe('validatePaste', () => {
  it('pide texto y al menos una cabecera', () => {
    expect(validatePaste('   ')).toMatch(/Pega/);
    expect(validatePaste('hola, esto no es un correo')).toMatch(/cabecera/);
    expect(validatePaste('From: a@b.test\nSubject: hola')).toBeNull();
  });
});
