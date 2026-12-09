import { describe, expect, it } from 'vitest';
import { contentAnalyzer, countDecorative, countInvisible, normalizeForSearch, usernameOf } from '../../src/analyzers/content';
import { email } from '../helpers';

const run = async (headers: string[], body = 'Hola.', contentType?: string) => {
  const out = await contentAnalyzer.run(email(headers, body, contentType));
  return { ...out, rules: out.findings.map((f) => f.rule) };
};

const BASE = [
  'From: Club Ventajas <info@clubventajas.test>',
  'To: ana.lopez22@correo.test',
  'Date: Mon, 7 Dec 2026 10:00:00 +0100',
  'Message-ID: <a1b2c3@clubventajas.test>',
];

describe('utilidades de texto', () => {
  it('cuenta caracteres invisibles y decorativos', () => {
    expect(countInvisible('ho​la‌‍!️')).toBe(4);
    expect(countDecorative('𝐏𝐫𝐞𝐦𝐢𝐨 normal')).toBe(6);
  });

  it('normaliza letras decorativas, acentos e invisibles', () => {
    expect(normalizeForSearch('𝐏𝐫𝐞𝐦𝐢𝐨 ÚLTIMO​ aviso')).toBe('premio ultimo aviso');
  });

  it('saca el nombre de usuario sin los números finales', () => {
    expect(usernameOf('ana.lopez22@correo.test')).toBe('ana.lopez');
  });
});

describe('contentAnalyzer', () => {
  it('un correo normal no da avisos', async () => {
    const out = await run([...BASE, 'Subject: Resumen de tu pedido'], 'Hola Ana, te enviamos el resumen de tu pedido. Un saludo.');
    expect(out.rules).toEqual([]);
  });

  it('asunto ofuscado con letras decorativas e invisibles', async () => {
    const out = await run([...BASE, 'Subject: =?UTF-8?Q?=F0=9D=90=8F=F0=9D=90=AB=F0=9D=90=9E=F0=9D=90=A6=F0=9D=90=A2=F0=9D=90=A8_=E2=80=8B=E2=80=8B=E2=80=8B?=']);
    expect(out.rules.filter((r) => r === 'content.obfuscated-text')).toHaveLength(2);
    expect(out.data.cleanSubject).toBe('Premio');
  });

  it('confianza falsa en el texto y en cabeceras X-', async () => {
    const out = await run(
      [...BASE, 'Subject: Aviso', 'X-Sender-Delegation: trusted email'],
      'This message was sent by a trusted sender.',
    );
    expect(out.rules.filter((r) => r === 'content.fake-trust')).toHaveLength(2);
  });

  it('petición de datos, urgencia y cebo económico', async () => {
    const out = await run(
      [...BASE, 'Subject: Enhorabuena'],
      'Has ganado un premio. Confirma tus datos e introduce tu contraseña en 24 horas.',
    );
    expect(out.rules).toEqual(expect.arrayContaining(['content.credentials', 'content.urgency', 'content.money-lure']));
  });

  it('no avisa de datos cuando dice que nunca los pedirá', async () => {
    const out = await run([...BASE, 'Subject: Consejos'], 'Recuerda: nunca te pediremos tu contraseña por correo.');
    expect(out.rules).not.toContain('content.credentials');
  });

  it('una sola palabra de dinero no basta', async () => {
    const out = await run([...BASE, 'Subject: Novedades'], 'Consulta el premio de este mes en la web.');
    expect(out.rules).not.toContain('content.money-lure');
  });

  it('dirección de criptomonedas solo con contexto', async () => {
    const addr = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
    expect((await run([...BASE, 'Subject: Pago'], `Envía el pago a la wallet ${addr}`)).rules).toContain('content.crypto');
    expect((await run([...BASE, 'Subject: Pedido'], `Referencia ${addr}`)).rules).not.toContain('content.crypto');
  });

  it('te saluda con el nombre de usuario de tu dirección', async () => {
    const out = await run([...BASE, 'Subject: Ana.lopez, tienes un mensaje']);
    expect(out.rules).toContain('content.username-greeting');
  });

  it('marca en el asunto enviada desde otro dominio', async () => {
    const out = await run([...BASE, 'Subject: PayPal: revisa tu cuenta']);
    expect(out.rules).toContain('content.brand-subject');
  });

  it('texto oculto con estilos', async () => {
    const relleno = 'texto de relleno para despistar a los filtros '.repeat(3);
    const out = await run([...BASE, 'Subject: Hola'], `<p>Hola</p><div style="display:none">${relleno}</div>`, 'text/html; charset=utf-8');
    expect(out.rules).toContain('content.hidden-text');
  });

  it('correo que solo es una imagen', async () => {
    const out = await run([...BASE, 'Subject: Hola'], '<a href="https://clubventajas.test/"><img src="https://clubventajas.test/a.png"></a>', 'text/html; charset=utf-8');
    expect(out.rules).toContain('content.image-only');
  });

  it('cabeceras: antispam, Message-ID roto, falso Re:, sin fecha y destinatarios ocultos', async () => {
    const out = await run([
      'From: Club Ventajas <info@clubventajas.test>',
      'To: undisclosed-recipients:;',
      'Subject: Re: tu premio',
      'Message-ID: <x1smtpin_added_broken@mx.correo.test>',
      'X-Spam-Flag: YES',
    ]);
    expect(out.rules).toEqual(
      expect.arrayContaining(['headers.spam-flag', 'headers.message-id', 'headers.fake-reply', 'headers.missing-date', 'headers.undisclosed']),
    );
  });

  it('un Re: con In-Reply-To es una respuesta de verdad', async () => {
    const out = await run([...BASE, 'Subject: Re: reunión', 'In-Reply-To: <previo@correo.test>']);
    expect(out.rules).not.toContain('headers.fake-reply');
  });
});
