'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  TYPES, RCODES, DnsError,
  typeName, typeCode, normalizeName,
  encodeName, decodeName, parseIPv6, formatIPv6,
  encodeMessage, decodeMessage,
} = require('../src/codec');

test('normalizeName lowercases and appends trailing dot', () => {
  assert.equal(normalizeName('Example.COM'), 'example.com.');
  assert.equal(normalizeName('example.com.'), 'example.com.');
  assert.equal(normalizeName('.'), '.');
  assert.throws(() => normalizeName(''), DnsError);
});

test('encodeName/decodeName round-trip, root included', () => {
  for (const name of ['example.com.', 'www.example.com.', 'a.b.c.d.example.org.', '.']) {
    const buf = encodeName(name);
    const { name: back, nextOffset } = decodeName(buf, 0);
    assert.equal(back, name);
    assert.equal(nextOffset, buf.length);
  }
});

test('encodeName rejects over-long labels and names', () => {
  assert.throws(() => encodeName(`${'a'.repeat(64)}.com.`), DnsError);
  assert.throws(() => encodeName('héllo.com.'), DnsError);
});

test('decodeName follows compression pointers', () => {
  // Hand-built message fragment: "example.com." at offset 0, then a
  // pointer to offset 0 for the second name.
  const first = encodeName('example.com.');
  const pointer = Buffer.from([0xc0, 0x00]);
  const buf = Buffer.concat([first, pointer]);
  const { name, nextOffset } = decodeName(buf, first.length);
  assert.equal(name, 'example.com.');
  assert.equal(nextOffset, buf.length);
});

test('decodeName rejects pointer loops', () => {
  const buf = Buffer.from([0xc0, 0x00]); // pointer to itself
  assert.throws(() => decodeName(buf, 0), DnsError);
});

test('IPv6 parse/format round-trip including :: compression', () => {
  const cases = ['2001:db8::1', '::1', '::', '2001:db8:85a3::8a2e:370:7334', 'fe80::1ff:fe23:4567:890a'];
  for (const addr of cases) {
    assert.equal(formatIPv6(parseIPv6(addr)), addr);
  }
  assert.throws(() => parseIPv6('2001:::1'), DnsError);
  assert.throws(() => parseIPv6('not-an-ip'), DnsError);
});

function sampleQuery() {
  return {
    id: 0x1234, qr: false, opcode: 0, aa: false, tc: false, rd: true, ra: false, rcode: 0,
    questions: [{ name: 'www.example.com.', type: TYPES.A, class: 1 }],
    answers: [], authority: [], additional: [],
  };
}

test('encodeMessage/decodeMessage round-trip for a query', () => {
  const decoded = decodeMessage(encodeMessage(sampleQuery()));
  assert.equal(decoded.id, 0x1234);
  assert.equal(decoded.rd, true);
  assert.equal(decoded.qr, false);
  assert.deepEqual(decoded.questions, [{ name: 'www.example.com.', type: 1, class: 1 }]);
});

test('encodeMessage/decodeMessage round-trip for a full response', () => {
  const msg = {
    id: 0x42, qr: true, aa: true, rd: true, ra: false, rcode: RCODES.NOERROR,
    questions: [{ name: 'example.com.', type: TYPES.MX, class: 1 }],
    answers: [
      { name: 'example.com.', type: TYPES.MX, class: 1, ttl: 3600, rdata: { preference: 10, exchange: 'mail.example.com.' } },
      { name: 'example.com.', type: TYPES.TXT, class: 1, ttl: 300, rdata: ['v=spf1 -all'] },
    ],
    authority: [
      { name: 'example.com.', type: TYPES.NS, class: 1, ttl: 3600, rdata: 'ns1.example.com.' },
    ],
    additional: [
      { name: 'ns1.example.com.', type: TYPES.A, class: 1, ttl: 3600, rdata: '192.0.2.53' },
      { name: 'mail.example.com.', type: TYPES.AAAA, class: 1, ttl: 3600, rdata: '2001:db8::53' },
    ],
  };
  const decoded = decodeMessage(encodeMessage(msg));
  assert.equal(decoded.qr, true);
  assert.equal(decoded.aa, true);
  assert.deepEqual(decoded.answers[0].rdata, { preference: 10, exchange: 'mail.example.com.' });
  assert.deepEqual(decoded.answers[1].rdata, ['v=spf1 -all']);
  assert.equal(decoded.authority[0].rdata, 'ns1.example.com.');
  assert.equal(decoded.additional[0].rdata, '192.0.2.53');
  assert.equal(decoded.additional[1].rdata, '2001:db8::53');
});

test('SOA rdata round-trips', () => {
  const soa = {
    mname: 'ns1.example.com.', rname: 'hostmaster.example.com.',
    serial: 2026121001, refresh: 7200, retry: 3600, expire: 1209600, minimum: 3600,
  };
  const msg = {
    id: 1, qr: true, aa: true, rcode: 0,
    questions: [{ name: 'example.com.', type: TYPES.SOA, class: 1 }],
    answers: [{ name: 'example.com.', type: TYPES.SOA, class: 1, ttl: 3600, rdata: soa }],
    authority: [], additional: [],
  };
  assert.deepEqual(decodeMessage(encodeMessage(msg)).answers[0].rdata, soa);
});

test('decodeMessage rejects truncated and short packets', () => {
  assert.throws(() => decodeMessage(Buffer.alloc(5)), DnsError);
  const good = encodeMessage(sampleQuery());
  assert.throws(() => decodeMessage(good.subarray(0, good.length - 2)), DnsError);
});

test('typeName/typeCode are inverse', () => {
  for (const [name, code] of Object.entries(TYPES)) {
    assert.equal(typeName(code), name);
    assert.equal(typeCode(name), code);
  }
  assert.equal(typeName(999), 'TYPE999');
  assert.throws(() => typeCode('BOGUS'), DnsError);
});
