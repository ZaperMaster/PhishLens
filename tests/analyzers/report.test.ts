import { describe, expect, it } from 'vitest';
import { analyzeEmail } from '../../src/analyzers';
import { parseEml } from '../../src/parser';

const legit = [
  'Received: from mx.bancoaurora.example (mx.bancoaurora.example [203.0.113.10]) by mx.correo.test; Mon, 2 Dec 2024 10:00:05 +0000',
  'Authentication-Results: mx.correo.test; spf=pass smtp.mailfrom=bancoaurora.example; dkim=pass header.d=bancoaurora.example; dmarc=pass header.from=bancoaurora.example',
  'From: Banco Aurora <avisos@bancoaurora.example>',
  'To: Cliente <cliente@correo.test>',
  'Subject: =?UTF-8?Q?Tu_extracto_de_diciembre?=',
  'Date: Mon, 2 Dec 2024 10:00:00 +0000',
  'Message-ID: <1@bancoaurora.example>',
  'Content-Type: text/plain; charset=utf-8',
  '',
  'Consulta tu extracto en https://www.bancoaurora.example/extractos',
].join('\r\n');

const phishing = [
  'Received: from [198.51.100.66] by mx.correo.test; Mon, 2 Dec 2024 10:00:05 +0000',
  'Authentication-Results: mx.correo.test; spf=fail smtp.mailfrom=bancoaurora-alertas.top; dkim=none; dmarc=fail header.from=bancoaurora-alertas.top',
  'From: "Banco Aurora" <seguridad@bancoaurora-alertas.top>',
  'Reply-To: recuperacion.cuentas@gmail.com',
  'Subject: Cuenta bloqueada',
  'MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="b1"',
  '',
  '--b1',
  'Content-Type: text/html; charset=utf-8',
  '',
  '<a href="http://198.51.100.66/aurora/login">https://www.bancoaurora.example/seguridad</a>',
  '--b1',
  'Content-Type: application/octet-stream; name="justificante.pdf.exe"',
  'Content-Disposition: attachment; filename="justificante.pdf.exe"',
  'Content-Transfer-Encoding: base64',
  '',
  'TVqQAAMAAAAEAAAA',
  '--b1--',
].join('\r\n');

describe('analyzeEmail', () => {
  it('un correo legítimo sale en verde', async () => {
    const report = await analyzeEmail(parseEml(legit));
    expect(report.score).toEqual({ score: 0, verdict: 'legit', reasons: [] });
    expect(report.summary).toMatchObject({
      subject: 'Tu extracto de diciembre',
      from: 'Banco Aurora <avisos@bancoaurora.example>',
      to: 'cliente@correo.test',
    });
    expect(Object.keys(report.sections)).toEqual(['auth', 'sender', 'content', 'route', 'links', 'attachments']);
    expect(report.sections.links.data.links).toHaveLength(1);
  });

  it('un phishing claro sale en rojo con sus motivos', async () => {
    const report = await analyzeEmail(parseEml(phishing));
    expect(report.score.verdict).toBe('phishing');
    expect(report.score.score).toBe(100);
    const rules = report.score.reasons.map((r) => r.rule);
    for (const rule of ['auth.dmarc-fail', 'sender.display-spoof', 'domain.lookalike', 'links.text-mismatch', 'attachments.dangerous']) {
      expect(rules).toContain(rule);
    }
    expect(report.sections.attachments.data.attachments[0]?.detectedType).toBe('exe');
    expect(report.findings.every((f) => typeof f.analyzer === 'string')).toBe(true);
  });

  it('el informe se puede serializar a JSON', async () => {
    const report = await analyzeEmail(parseEml(phishing));
    expect(() => JSON.stringify(report)).not.toThrow();
  });
});
