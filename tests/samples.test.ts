import { describe, expect, it } from 'vitest';
import { analyzeEmail } from '../src/analyzers';
import { parseEml } from '../src/parser';
import { SAMPLES } from '../src/samples';

const load = (file: string) => parseEml(SAMPLES.find((s) => s.file === file)!.content);

describe('correos de ejemplo', () => {
  for (const sample of SAMPLES) {
    it(`${sample.file} → ${sample.expected}`, async () => {
      const email = load(sample.file);
      expect(email.warnings).toEqual([]);
      const report = await analyzeEmail(email);
      expect(report.score.verdict).toBe(sample.expected);
    });
  }

  it('el legítimo no tiene ningún motivo de riesgo', async () => {
    const report = await analyzeEmail(load('01-legitimo-banco-aurora.eml'));
    expect(report.score.reasons).toEqual([]);
    expect(report.sections.attachments.data.attachments[0]?.detectedType).toBe('pdf');
  });

  it('el homógrafo se detecta en el remitente', async () => {
    const report = await analyzeEmail(load('03-paquete-homografo.eml'));
    const rules = report.score.reasons.map((r) => r.rule);
    expect(rules).toEqual(expect.arrayContaining(['domain.homograph', 'links.shortener', 'attachments.dangerous']));
    expect(report.sections.sender.data.fromDomainUnicode).toBe('nimbоenvios.example');
  });
});
