import { describe, expect, it } from 'vitest';
import { analyzeUrl, domainInText, extractTextUrls, linksAnalyzer } from '../../src/analyzers/links';
import { scanHtml } from '../../src/utils/html';
import { email } from '../helpers';

const rulesOf = (href: string, text = '') => analyzeUrl(href, text).issues.map((i) => i.rule);

describe('analyzeUrl', () => {
  it('un enlace normal no tiene problemas', () => {
    expect(rulesOf('https://www.bancoaurora.example/cuenta', 'Accede a tu cuenta')).toEqual([]);
    expect(rulesOf('https://bancoaurora.example/', 'www.bancoaurora.example')).toEqual([]);
  });

  it('texto que muestra un dominio distinto al destino', () => {
    const r = analyzeUrl('https://bancoaurora-login.top/acceso', 'https://www.bancoaurora.example');
    expect(r.issues.map((i) => i.rule)).toEqual(['domain.lookalike', 'links.risky-tld', 'links.text-mismatch']);
  });

  it('el mismo dominio de una marca con otro dominio suyo no es engañoso', () => {
    expect(rulesOf('https://login.microsoftonline.com/', 'office.com')).toEqual([]);
  });

  it('IP, @ y codificaciones raras', () => {
    expect(rulesOf('http://192.168.10.5/login')).toEqual(['links.obfuscated', 'links.http']);
    expect(rulesOf('https://bancoaurora.example@203.0.113.9/')).toContain('links.obfuscated');
    expect(rulesOf('https://3232235777/')).toEqual(['links.obfuscated']);
    expect(rulesOf('https://0xC0.0xA8.0x01.0x01/')).toEqual(['links.obfuscated']);
    expect(rulesOf('https://%62%61%64.test/')).toContain('links.obfuscated');
    expect(rulesOf('https://a.test/%252e%252e/')).toEqual(['links.obfuscated']);
    expect(rulesOf('javascript:alert(1)')).toEqual(['links.obfuscated']);
    expect(rulesOf('data:text/html;base64,PHNjcmlwdD4=')).toEqual(['links.obfuscated']);
  });

  it('el @ revela el host real', () => {
    expect(analyzeUrl('https://usuario:clave@malo.test:8080/x').host).toBe('malo.test');
  });

  it('acortadores y TLD de riesgo', () => {
    expect(rulesOf('https://bit.ly/3abcd')).toEqual(['links.shortener']);
    expect(rulesOf('https://premio-seguro.xyz/')).toEqual(['links.risky-tld']);
  });

  it('homógrafos en el destino', () => {
    expect(rulesOf('https://xn--pypal-4ve.com/')).toContain('domain.homograph');
  });

  it('ignora mailto y tel', () => {
    expect(rulesOf('mailto:alguien@malo.test', 'soporte@bancoaurora.example')).toEqual([]);
    expect(rulesOf('tel:+34900000000')).toEqual([]);
  });
});

describe('extracción', () => {
  it('saca URL del texto sin la puntuación final', () => {
    expect(extractTextUrls('Entra en https://a.test/x, o en www.b.test. (ver https://c.test/d)')).toEqual([
      'https://a.test/x',
      'www.b.test',
      'https://c.test/d',
    ]);
  });

  it('no confunde un nombre de fichero con un dominio', () => {
    expect(domainInText('Descargar factura.pdf')).toBeNull();
    expect(domainInText('Visita WWW.Ejemplo.TEST ahora')).toBe('www.ejemplo.test');
  });

  it('lee el HTML como texto, sin comentarios ni scripts', () => {
    const scan = scanHtml(`
      <!-- <a href="https://oculto.test">x</a> -->
      <script>var a = '<a href="https://script.test">'</script>
      <a class=x HREF='https://destino.test/?a=1&amp;b=2'>Ir a <b>ejemplo.test</b></a>
      <a href="https://img.test"><img src="cid:logo"></a>
      <form action="https://roba.test/post"></form>
      <img src="https://rastreo.test/pixel.gif">`);
    expect(scan.anchors).toEqual([
      { href: 'https://destino.test/?a=1&b=2', text: 'Ir a ejemplo.test', hidden: false },
      { href: 'https://img.test', text: '[imagen]', hidden: false },
    ]);
    expect(scan.forms).toEqual(['https://roba.test/post']);
    expect(scan.remoteImages).toEqual(['https://rastreo.test/pixel.gif']);
  });
});

describe('linksAnalyzer', () => {
  it('analiza los cuerpos HTML y de texto', async () => {
    const html = '<p>Hola</p><a href="http://198.51.100.7/aurora">https://bancoaurora.example</a><form action="https://x.test"></form>';
    const out = await linksAnalyzer.run(email(['From: a@b.test'], html, 'text/html; charset=utf-8'));
    const rules = out.findings.map((f) => f.rule);
    expect(rules).toContain('links.obfuscated');
    expect(rules).toContain('links.text-mismatch');
    expect(rules).toContain('links.http');
    expect(rules).toContain('links.form');
    expect(out.data.links).toHaveLength(2);
    expect(out.data.forms).toBe(1);
  });
});

describe('enlaces: nuevas comprobaciones', () => {
  it('texto engañoso que muestra un dominio .com', () => {
    expect(rulesOf('https://pagos-falsos.test/', 'www.nubiacloud.com')).toContain('links.text-mismatch');
  });

  it('texto con forma de dirección de correo que abre una web', () => {
    const r = analyzeUrl('https://pagos-falsos.test/', 'ana.lopez@correo.test');
    expect(r.issues.find((i) => i.rule === 'links.text-mismatch')?.message).toContain('dirección de correo');
  });

  it('hosting gratuito, mensajería y TLD inexistente', () => {
    expect(rulesOf('https://storage.googleapis.com/bucket/index.html')).toContain('links.free-hosting');
    expect(rulesOf('https://wa.me/34600000000')).toContain('links.off-channel');
    expect(rulesOf('https://pagos.bft/login')).toContain('domain.invalid-tld');
  });

  it('analiza imágenes, enlaces ocultos y URLs con tu dirección', async () => {
    const html = [
      '<p>Hola</p>',
      '<img src="https://i.imgur.com/abc.png">',
      '<a href="https://rastreo.test/x" style="display:none">.</a>',
      '<img src="https://rastreo.test/p.gif?e=ana.lopez22%40correo.test">',
    ].join('');
    const out = await linksAnalyzer.run(email(['To: ana.lopez22@correo.test'], html, 'text/html; charset=utf-8'));
    const rules = out.findings.map((f) => f.rule);
    expect(rules).toEqual(expect.arrayContaining(['links.free-hosting', 'links.hidden', 'links.personalized']));
    expect(out.data.links.some((l) => l.source === 'imagen')).toBe(true);
  });

  it('agrupa avisos repetidos del mismo enlace', async () => {
    const html = [1, 2, 3].map((n) => `<a href="https://storage.googleapis.com/b/${n}.html">Ver</a>`).join('');
    const out = await linksAnalyzer.run(email([], html, 'text/html; charset=utf-8'));
    const hosting = out.findings.filter((f) => f.rule === 'links.free-hosting');
    expect(hosting).toHaveLength(1);
    expect(hosting[0]?.message).toContain('(3 enlaces)');
  });
});
