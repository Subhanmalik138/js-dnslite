'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { TYPES, RCODES, encodeMessage, decodeMessage } = require('../src/codec');
const { parseZone } = require('../src/zone');
const { createServer, handleQueryPacket, handleTcpQueryPacket } = require('../src/server');

const EXAMPLE_ZONE = fs.readFileSync(path.join(__dirname, '..', 'examples', 'example.com.zone'), 'utf8');
const zone = parseZone(EXAMPLE_ZONE);
const zones = [zone];

function queryPacket(id, name, type) {
  return encodeMessage({
    id, qr: false, opcode: 0, rd: true,
    questions: [{ name, type, class: 1 }],
    answers: [], authority: [], additional: [],
  });
}

test('handleQueryPacket answers a query with AA set', () => {
  const wire = handleQueryPacket(zones, queryPacket(0x100, 'www.example.com.', TYPES.A));
  const res = decodeMessage(wire);
  assert.equal(res.id, 0x100);
  assert.equal(res.qr, true);
  assert.equal(res.aa, true);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.equal(res.answers[0].rdata, '192.0.2.10');
});

test('handleQueryPacket returns FORMERR for garbage with a readable id', () => {
  const garbage = Buffer.from([0x12, 0x34, 0x00]); // id 0x1234, too short
  const res = decodeMessage(handleQueryPacket(zones, garbage));
  assert.equal(res.id, 0x1234);
  assert.equal(res.rcode, RCODES.FORMERR);
});

test('handleQueryPacket drops packets too short to hold an id', () => {
  assert.equal(handleQueryPacket(zones, Buffer.from([0x00])), null);
});

test('oversized UDP answers are truncated with TC set', () => {
  // A zone with 30 long TXT records: an ANY answer exceeds 512 bytes.
  const lines = ['$ORIGIN big.example.', '@ IN SOA ns.big.example. h.big.example. 1 2 3 4 5'];
  for (let i = 0; i < 30; i += 1) lines.push(`@ IN TXT "${'x'.repeat(60)}-${i}"`);
  const big = parseZone(lines.join('\n'));
  const wire = handleQueryPacket([big], queryPacket(0x200, 'big.example.', TYPES.ANY));
  const res = decodeMessage(wire);
  assert.equal(res.tc, true);
  assert.equal(res.answers.length, 0);
  assert.equal(res.questions.length, 1);
});

test('handleTcpQueryPacket returns the full oversized answer (no TC)', () => {
  const lines = ['$ORIGIN big.example.', '@ IN SOA ns.big.example. h.big.example. 1 2 3 4 5'];
  for (let i = 0; i < 30; i += 1) lines.push(`@ IN TXT "${'x'.repeat(60)}-${i}"`);
  const big = parseZone(lines.join('\n'));
  const wire = handleTcpQueryPacket([big], queryPacket(0x201, 'big.example.', TYPES.ANY));
  const res = decodeMessage(wire);
  assert.equal(res.tc, false);
  assert.ok(res.answers.length >= 30);
  assert.ok(wire.length > 512);
});

// Live-socket tests: the sandbox blocks outbound UDP (EPERM), so these
// run only with DNS_LIVE=1 on a machine with real loopback sockets.
const live = { skip: !process.env.DNS_LIVE };

test('live UDP round trip', live, async () => {
  const server = createServer(zones);
  await server.start('127.0.0.1', 0);
  const port = server.port;
  try {
    const client = dgram.createSocket('udp4');
    const reply = await new Promise((resolve, reject) => {
      client.once('message', (msg) => resolve(msg));
      client.once('error', reject);
      client.send(queryPacket(0x300, 'www.example.com.', TYPES.A), port, '127.0.0.1');
      setTimeout(() => reject(new Error('UDP reply timeout')), 3000);
    });
    const res = decodeMessage(reply);
    assert.equal(res.answers[0].rdata, '192.0.2.10');
    client.close();
  } finally {
    await server.stop();
  }
});

test('live TCP round trip with length-prefixed framing', live, async () => {
  const server = createServer(zones);
  await server.start('127.0.0.1', 0);
  try {
    const socket = net.connect({ host: '127.0.0.1', port: server.port });
    const packet = queryPacket(0x301, 'mail.example.com.', TYPES.A);
    const framed = Buffer.alloc(2 + packet.length);
    framed.writeUInt16BE(packet.length, 0);
    packet.copy(framed, 2);
    const reply = await new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      socket.once('error', reject);
      socket.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
          resolve(buf.subarray(2, 2 + buf.readUInt16BE(0)));
        }
      });
      socket.write(framed);
      setTimeout(() => reject(new Error('TCP reply timeout')), 3000);
    });
    assert.equal(decodeMessage(reply).answers[0].rdata, '192.0.2.25');
    socket.end();
  } finally {
    await server.stop();
  }
});
