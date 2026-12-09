import { describe, expect, it } from 'vitest';
import { RULES } from '../../src/scoring/rules';
import { computeScore, verdictFor } from '../../src/scoring/score';

describe('verdictFor', () => {
  it('aplica los umbrales 30 y 60', () => {
    expect(verdictFor(0)).toBe('legit');
    expect(verdictFor(29)).toBe('legit');
    expect(verdictFor(30)).toBe('suspicious');
    expect(verdictFor(59)).toBe('suspicious');
    expect(verdictFor(60)).toBe('phishing');
    expect(verdictFor(100)).toBe('phishing');
  });
});

describe('computeScore', () => {
  it('sin hallazgos de riesgo es legítimo', () => {
    const r = computeScore([
      { rule: 'auth.pass', message: 'SPF correcto' },
      { rule: 'links.http', message: '1 enlace sin HTTPS' },
    ]);
    expect(r).toEqual({ score: 0, verdict: 'legit', reasons: [] });
  });

  it('cada regla suma una sola vez aunque se repita', () => {
    const r = computeScore([
      { rule: 'links.text-mismatch', message: 'a' },
      { rule: 'links.text-mismatch', message: 'b' },
      { rule: 'links.text-mismatch', message: 'a' },
    ]);
    expect(r.score).toBe(RULES['links.text-mismatch'].weight);
    expect(r.reasons[0]?.details).toEqual(['a', 'b']);
  });

  it('ordena los motivos por peso y limita a 100', () => {
    const r = computeScore([
      { rule: 'links.shortener', message: 'x' },
      { rule: 'auth.dmarc-fail', message: 'x' },
      { rule: 'attachments.dangerous', message: 'x' },
      { rule: 'domain.homograph', message: 'x' },
      { rule: 'sender.display-spoof', message: 'x' },
      { rule: 'auth.spf-fail', message: 'x' },
    ]);
    expect(r.score).toBe(100);
    expect(r.verdict).toBe('phishing');
    expect(r.reasons.map((x) => x.weight)).toEqual([30, 25, 25, 20, 15, 5]);
  });

  it('suma los pesos aprobados', () => {
    const r = computeScore([
      { rule: 'auth.spf-softfail', message: 'x' },
      { rule: 'sender.reply-mismatch', message: 'x' },
      { rule: 'links.risky-tld', message: 'x' },
      { rule: 'links.shortener', message: 'x' },
      { rule: 'attachments.type-mismatch', message: 'x' },
    ]);
    expect(r.score).toBe(8 + 10 + 5 + 5 + 10);
    expect(r.verdict).toBe('suspicious');
  });

  it('las reglas info y ok pesan 0', () => {
    for (const rule of Object.values(RULES)) {
      if (rule.kind !== 'risk') expect(rule.weight).toBe(0);
      else expect(rule.weight).toBeGreaterThan(0);
    }
  });
});
