import { describe, expect, it } from 'vitest';
import { formatDuration, routeAnalyzer } from '../../src/analyzers/route';
import { email } from '../helpers';

const run = async (headers: string[]) => {
  const out = await routeAnalyzer.run(email(headers));
  return { ...out, rules: out.findings.map((f) => f.rule) };
};

describe('routeAnalyzer', () => {
  it('ordena los saltos y calcula los retrasos', async () => {
    const out = await run([
      'Received: from mx2.destino.test (mx2.destino.test [10.0.0.2]) by buzon.destino.test; Mon, 2 Dec 2024 10:00:30 +0000',
      'Received: from envio.origen.test (envio.origen.test [203.0.113.5]) by mx2.destino.test with ESMTPS; Mon, 2 Dec 2024 10:00:10 +0000',
    ]);
    expect(out.rules).toEqual([]);
    expect(out.data.hops.map((h) => h.fromIp)).toEqual(['203.0.113.5', '10.0.0.2']);
    expect(out.data.hops[0]?.delaySeconds).toBeNull();
    expect(out.data.hops[1]?.delaySeconds).toBe(20);
    expect(out.data.totalSeconds).toBe(20);
  });

  it('avisa de retrasos largos y de fechas al revés', async () => {
    const out = await run([
      'Received: from c.test by d.test; Mon, 2 Dec 2024 08:00:00 +0000',
      'Received: from b.test by c.test; Mon, 2 Dec 2024 12:00:00 +0000',
      'Received: from a.test by b.test; Mon, 2 Dec 2024 10:00:00 +0000',
    ]);
    expect(out.rules).toEqual(['route.delay', 'route.clock']);
  });

  it('sin cabeceras Received', async () => {
    const out = await run(['From: a@b.test']);
    expect(out.rules).toEqual(['route.none']);
    expect(out.data.totalSeconds).toBeNull();
  });
});

describe('formatDuration', () => {
  it('formatea en s, min, h y d', () => {
    expect(formatDuration(42)).toBe('42 s');
    expect(formatDuration(125)).toBe('2 min 5 s');
    expect(formatDuration(-7260)).toBe('2 h 1 min');
    expect(formatDuration(90000)).toBe('1 d 1 h');
  });
});
