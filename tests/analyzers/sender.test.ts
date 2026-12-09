import { describe, expect, it } from 'vitest';
import { senderAnalyzer } from '../../src/analyzers/sender';
import { email } from '../helpers';

const run = async (headers: string[]) => {
  const out = await senderAnalyzer.run(email(headers));
  return { ...out, rules: out.findings.map((f) => f.rule) };
};

describe('senderAnalyzer', () => {
  it('remitente legítimo sin hallazgos', async () => {
    const out = await run([
      'From: Banco Aurora <avisos@bancoaurora.example>',
      'Reply-To: soporte@bancoaurora.example',
      'Return-Path: <rebotes@envios.bancoaurora.example>',
    ]);
    expect(out.rules).toEqual([]);
    expect(out.data.brandsInName).toEqual(['Banco Aurora']);
  });

  it('nombre visible de una marca con otro dominio', async () => {
    const out = await run(['From: "Banco Aurora" <avisos@seguro-clientes.test>']);
    expect(out.rules).toContain('sender.display-spoof');
  });

  it('dirección falsa dentro del nombre visible', async () => {
    const out = await run(['From: "soporte@nubiacloud.example" <ladron@malo.test>']);
    expect(out.rules).toContain('sender.display-spoof');
    expect(out.findings.some((f) => f.message.includes('el remitente real es ladron@malo.test'))).toBe(true);
  });

  it('cuenta gratuita que se hace pasar por empresa', async () => {
    const out = await run(['From: "Departamento de Facturación" <facturas.pago2024@gmail.com>']);
    expect(out.rules).toContain('sender.free-provider');
    expect(out.data.isFreeProvider).toBe(true);
  });

  it('una persona con Gmail no es sospechosa', async () => {
    const out = await run(['From: Lucía Pérez <lucia.perez@gmail.com>']);
    expect(out.rules).toEqual([]);
  });

  it('dominio parecido y Reply-To a otro dominio', async () => {
    const out = await run([
      'From: Banco Aurora <alertas@bancoaurora-seguridad.xyz>',
      'Reply-To: <cobros@correo-rapido.test>',
    ]);
    expect(out.rules).toContain('domain.lookalike');
    expect(out.rules).toContain('sender.reply-mismatch');
    expect(out.rules).toContain('sender.display-spoof');
  });

  it('dominio homógrafo con cirílico', async () => {
    const out = await run(['From: PayPal <service@pаypal.com>']);
    expect(out.rules).toContain('domain.homograph');
  });

  it('sin From', async () => {
    const out = await run(['Subject: hola']);
    expect(out.rules).toEqual(['sender.missing-from']);
  });
});

describe('senderAnalyzer: remitentes desechables', () => {
  it('TLD que no existe', async () => {
    const out = await run(['From: Aviso <alerta@qzvkt.bft>']);
    expect(out.rules).toContain('domain.invalid-tld');
  });

  it('dominio con etiquetas repetidas y dirección con muchos números', async () => {
    const out = await run(['From: Soporte <support.5550123456@x7k2m.x7k2m.x7k2m.us>']);
    expect(out.rules.filter((r) => r === 'sender.random')).toHaveLength(2);
  });

  it('el remitente se hace llamar como tu dirección', async () => {
    const out = await run(['From: Ana.lopez <envios@clubventajas.test>', 'To: ana.lopez22@correo.test']);
    expect(out.rules).toContain('sender.uses-your-name');
  });

  it('enviarte un correo a ti mismo no es sospechoso', async () => {
    const out = await run(['From: ana.lopez22 <ana.lopez22@correo.test>', 'To: ana.lopez22@correo.test']);
    expect(out.rules).not.toContain('sender.uses-your-name');
  });
});
