import { describe, expect, it } from 'vitest';
import { authAnalyzer, parseAuthResults } from '../../src/analyzers/auth';
import { email } from '../helpers';

const run = async (headers: string[]) => {
  const out = await authAnalyzer.run(email(headers));
  return { ...out, rules: out.findings.map((f) => f.rule) };
};

describe('parseAuthResults', () => {
  it('ignora los comentarios y saca propiedades', () => {
    const r = parseAuthResults(
      'mx.correo.test; spf=pass (dominio de prueba: dkim=fail) smtp.mailfrom=envios.ejemplo.test; dkim=pass header.d=ejemplo.test',
    );
    expect(r.authServer).toBe('mx.correo.test');
    expect(r.results.get('spf')?.[0]).toEqual({ result: 'pass', props: { 'smtp.mailfrom': 'envios.ejemplo.test' } });
    expect(r.results.get('dkim')).toHaveLength(1);
    expect(r.results.get('dkim')?.[0]?.result).toBe('pass');
  });
});

describe('authAnalyzer', () => {
  it('todo correcto', async () => {
    const out = await run([
      'Authentication-Results: mx.correo.test; spf=pass smtp.mailfrom=bancoaurora.example; dkim=pass header.d=bancoaurora.example; dmarc=pass header.from=bancoaurora.example',
    ]);
    expect(out.rules).toEqual(['auth.pass', 'auth.pass', 'auth.pass']);
    expect(out.data.spf.domain).toBe('bancoaurora.example');
    expect(out.data.authServer).toBe('mx.correo.test');
  });

  it('detecta fallos de SPF y DMARC', async () => {
    const out = await run([
      'Authentication-Results: mx.correo.test; spf=fail (IP no autorizada) smtp.mailfrom=malo.test; dkim=none; dmarc=fail (p=reject) header.from=bancoaurora.example',
    ]);
    expect(out.rules).toContain('auth.spf-fail');
    expect(out.rules).toContain('auth.dmarc-fail');
    expect(out.rules).toContain('auth.neutral');
    expect(out.data.dmarc.domain).toBe('bancoaurora.example');
    expect(out.data.dmarc.explanation).toMatch(/sin permiso/);
  });

  it('con varias firmas DKIM basta con que una sea válida', async () => {
    const out = await run(['Authentication-Results: mx.test; dkim=fail header.d=otro.test; dkim=pass header.d=ejemplo.test']);
    expect(out.data.dkim.result).toBe('pass');
    expect(out.data.dkim.domain).toBe('ejemplo.test');
  });

  it('usa Received-SPF si no hay Authentication-Results', async () => {
    const out = await run(['Received-SPF: softfail (servidor no listado) envelope-from="x@raro.test"']);
    expect(out.data.spf).toMatchObject({ result: 'softfail', domain: 'raro.test', source: 'Received-SPF' });
    expect(out.rules).toContain('auth.spf-softfail');
  });

  it('avisa si no hay ningún resultado', async () => {
    const out = await run(['From: a@b.test']);
    expect(out.rules).toEqual(['auth.missing']);
  });
});

describe('authAnalyzer: alineación con el remitente', () => {
  it('SPF correcto de otro dominio sin DMARC', async () => {
    const out = await run([
      'From: Soporte <support@x7k2m.x7k2m.x7k2m.us>',
      'Authentication-Results: mx.correo.test; spf=pass smtp.mailfrom=envios-masivos.test',
    ]);
    expect(out.rules).toContain('auth.unaligned');
  });

  it('SPF correcto de un subdominio del remitente está alineado', async () => {
    const out = await run([
      'From: Banco Aurora <avisos@bancoaurora.example>',
      'Authentication-Results: mx.correo.test; spf=pass smtp.mailfrom=envios.bancoaurora.example',
    ]);
    expect(out.rules).not.toContain('auth.unaligned');
  });
});
