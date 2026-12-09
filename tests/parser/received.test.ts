import { describe, expect, it } from 'vitest';
import { parseHeaderBlock } from '../../src/parser/headers';
import { parseReceived, parseReceivedChain } from '../../src/parser/received';

describe('parseReceived', () => {
  it('extrae from, IP, by, protocolo y fecha', () => {
    const hop = parseReceived(
      'from mail.remitente.test (mail.remitente.test [203.0.113.7]) by mx.destino.test with ESMTPS id abc123 for <yo@destino.test>; Tue, 2 Jan 2024 10:00:05 +0100 (CET)',
    );
    expect(hop).toMatchObject({
      from: 'mail.remitente.test',
      fromIp: '203.0.113.7',
      by: 'mx.destino.test',
      protocol: 'ESMTPS',
      timestamp: Date.UTC(2024, 0, 2, 9, 0, 5),
    });
  });

  it('reconoce IPv6 entre corchetes', () => {
    const hop = parseReceived('from relay.test ([IPv6:2001:db8::1]) by mx.test; Tue, 2 Jan 2024 10:00:00 +0000');
    expect(hop.fromIp).toBe('2001:db8::1');
  });

  it('no inventa una IP de la cláusula "by"', () => {
    const hop = parseReceived('by mx.test (10.0.0.1) with LMTP; Tue, 2 Jan 2024 10:00:00 +0000');
    expect(hop.from).toBeNull();
    expect(hop.fromIp).toBeNull();
    expect(hop.protocol).toBe('LMTP');
  });

  it('devuelve timestamp null con una fecha ilegible', () => {
    expect(parseReceived('from a by b; ayer por la tarde').timestamp).toBeNull();
  });
});

describe('parseReceivedChain', () => {
  it('ordena los saltos del más antiguo al más reciente', () => {
    const headers = parseHeaderBlock(
      [
        'Received: from b.test by c.test; Tue, 2 Jan 2024 10:00:10 +0000',
        'Received: from a.test by b.test; Tue, 2 Jan 2024 10:00:00 +0000',
      ].join('\n'),
    );
    expect(parseReceivedChain(headers).map((h) => h.by)).toEqual(['b.test', 'c.test']);
  });
});
