import { describe, expect, it } from 'vitest';
import { getHeader, parseEml } from '../../src/parser';
import { MAX_DEPTH, splitMultipart } from '../../src/parser/eml';

const crlf = (s: string): string => s.replace(/\n/g, '\r\n');

const MULTIPART = crlf(`From: "Soporte" <soporte@ejemplo.test>
To: cliente@ejemplo.test
Subject: =?UTF-8?Q?Factura_pendiente?=
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="EXT"

Preámbulo que se ignora
--EXT
Content-Type: multipart/alternative; boundary="ALT"

--ALT
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hola, revise la factura adjunta. Gracias y adi=C3=B3s.
--ALT
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

PHA+SG9sYSwgPGEgaHJlZj0iaHR0cDovL2V2aWwudGVzdCI+cmV2aXNlPC9hPjwvcD4=
--ALT--
--EXT
Content-Type: application/octet-stream; name="factura.pdf.exe"
Content-Disposition: attachment; filename="factura.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA
--EXT--
`);

describe('parseEml', () => {
  const email = parseEml(MULTIPART);

  it('lee las cabeceras de nivel superior', () => {
    expect(getHeader(email.headers, 'subject')?.value).toBe('Factura pendiente');
    expect(getHeader(email.headers, 'from')?.raw).toBe('"Soporte" <soporte@ejemplo.test>');
  });

  it('separa cuerpo de texto y HTML anidados', () => {
    expect(email.textBodies).toEqual(['Hola, revise la factura adjunta. Gracias y adiós.']);
    expect(email.htmlBodies[0]).toBe('<p>Hola, <a href="http://evil.test">revise</a></p>');
  });

  it('extrae el adjunto con sus bytes decodificados', () => {
    expect(email.attachments).toHaveLength(1);
    const [att] = email.attachments;
    expect(att?.filename).toBe('factura.pdf.exe');
    expect(att?.disposition).toBe('attachment');
    expect(att?.contentType).toBe('application/octet-stream');
    // Cabecera "MZ" de un ejecutable de Windows
    expect(Array.from(att!.data.slice(0, 2))).toEqual([0x4d, 0x5a]);
    expect(att?.size).toBe(12);
  });

  it('no genera avisos con un MIME correcto', () => {
    expect(email.warnings).toEqual([]);
  });

  it('acepta los bytes del archivo además del texto', () => {
    const fromBytes = parseEml(new TextEncoder().encode(MULTIPART));
    expect(fromBytes.textBodies).toEqual(email.textBodies);
  });
});

describe('parseEml con entradas raras', () => {
  it('acepta solo cabeceras pegadas, sin cuerpo', () => {
    const email = parseEml('\n\n  \nFrom: a@b.test\nSubject: Hola\nReceived: from x by y; Mon, 1 Jan 2024 10:00:00 +0000');
    expect(email.headers.map((h) => h.name)).toEqual(['From', 'Subject', 'Received']);
    expect(email.textBodies).toEqual(['']);
  });

  it('decodifica el cuerpo con el charset declarado', () => {
    const raw = 'Content-Type: text/plain; charset=iso-8859-1\n\nCaf\xe9';
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    expect(parseEml(bytes).textBodies).toEqual(['Café']);
  });

  it('trata como adjunto una parte no textual sin nombre', () => {
    const raw = 'Content-Type: multipart/related; boundary=b\n\n--b\nContent-Type: image/png\n\nxx\n--b--';
    const email = parseEml(raw);
    expect(email.attachments[0]).toMatchObject({ filename: '', contentType: 'image/png', disposition: 'inline' });
  });

  it('avisa si falta el boundary de cierre', () => {
    const raw = 'Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nhola';
    const email = parseEml(raw);
    expect(email.textBodies).toEqual(['hola']);
    expect(email.warnings.some((w) => w.includes('cierre'))).toBe(true);
  });

  it('corta el anidamiento excesivo sin colgarse', () => {
    let raw = 'texto';
    for (let i = 0; i < MAX_DEPTH + 5; i++) {
      raw = `Content-Type: multipart/mixed; boundary=b${i}\n\n--b${i}\n${raw}\n--b${i}--`;
    }
    const email = parseEml(raw);
    expect(email.warnings.some((w) => w.includes('anidamiento'))).toBe(true);
  });

  it('no tumba el parser con basura binaria', () => {
    const junk = new Uint8Array(4096).map((_, i) => (i * 7919) % 256);
    expect(() => parseEml(junk)).not.toThrow();
  });
});

describe('splitMultipart', () => {
  it('ignora preámbulo y epílogo', () => {
    const { parts, closed } = splitMultipart('pre\n--x\nA\n--x\nB\n--x--\nepílogo', 'x');
    expect(parts).toEqual(['A', 'B']);
    expect(closed).toBe(true);
  });
});
