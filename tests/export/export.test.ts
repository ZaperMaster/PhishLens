import { describe, expect, it } from 'vitest';
import { analyzeEmail } from '../../src/analyzers';
import { reportFilename } from '../../src/export/filename';
import { EXPORT_CSP, escapeHtml, reportToHtml } from '../../src/export/html';
import { reportToJson } from '../../src/export/json';
import { parseEml } from '../../src/parser';
import { SAMPLES } from '../../src/samples';
import { email } from '../helpers';

const sample = (file: string) => SAMPLES.find((s) => s.file === file)!.content;

const hostile = email(
  [
    'From: "Soporte <img src=x onerror=alert(1)>" <soporte@tienda.test>',
    'Reply-To: x@otro.test',
    `Subject: <script>alert('xss')</script> & "comillas"`,
  ],
  '<a href="javascript:alert(1)">pulsa <b>aquí</b></a> <img src="http://198.51.100.1/x.gif">',
  'text/html',
);

describe('escapeHtml', () => {
  it('escapa los caracteres especiales', () => {
    expect(escapeHtml(`<a href="x" onclick='y'>&</a>`)).toBe('&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;&lt;/a&gt;');
    expect(escapeHtml(null)).toBe('');
  });
});

describe('reportToHtml', () => {
  it('no deja pasar etiquetas ni atributos del correo', async () => {
    const html = reportToHtml(await analyzeEmail(hostile));
    expect(html).not.toMatch(/<script/i);
    expect(html).not.toMatch(/<img/i);
    expect(html).not.toMatch(/<a[\s>]/i);
    // Ningún atributo on* dentro de una etiqueta real (como texto escapado sí puede aparecer)
    expect(html).not.toMatch(/<[^>]*\son\w+=/i);
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).toContain('&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;');
    expect(html).toContain('javascript:alert(1)'); // se muestra como texto
  });

  it('lleva una CSP que bloquea scripts y red', async () => {
    const html = reportToHtml(await analyzeEmail(hostile));
    expect(html).toContain(`content="${EXPORT_CSP}"`);
    expect(EXPORT_CSP).toContain("default-src 'none'");
    expect(EXPORT_CSP).not.toMatch(/script-src/);
  });

  it('incluye veredicto, motivos y adjuntos', async () => {
    const html = reportToHtml(await analyzeEmail(parseEml(sample('04-factura-adjunto-ejecutable.eml'))));
    expect(html).toContain('Probable phishing');
    expect(html).toContain('Factura_NC-2024-0423.pdf.exe');
    expect(html).toMatch(/[0-9a-f]{64}/);
  });
});

describe('reportToJson', () => {
  it('genera JSON válido con el informe y sin el contenido de los adjuntos', async () => {
    const report = await analyzeEmail(parseEml(sample('04-factura-adjunto-ejecutable.eml')));
    const json = JSON.parse(reportToJson(report));
    expect(json.generator).toBe('PhishLens');
    expect(json.version).toBe(1);
    expect(json.score.verdict).toBe('phishing');
    expect(json.sections.attachments.data.attachments[0].sha256).toHaveLength(64);
    expect(json.sections.attachments.data.attachments[0]).not.toHaveProperty('data');
  });
});

describe('reportFilename', () => {
  it('usa la fecha del informe', () => {
    const local = new Date(2024, 11, 4, 3, 41, 10).toISOString(); // 4/12/2024 03:41 hora local
    expect(reportFilename(local, 'json')).toBe('phishlens-informe-20241204-0341.json');
    expect(reportFilename('no es fecha', 'html')).toBe('phishlens-informe-sin-fecha.html');
  });
});
