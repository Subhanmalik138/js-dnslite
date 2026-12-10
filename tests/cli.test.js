'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { run, formatRecord } = require('../src/cli');
const { TYPES } = require('../src/codec');

const EXAMPLE_ZONE = path.join(__dirname, '..', 'examples', 'example.com.zone');

function collector() {
  const out = [];
  const err = [];
  return {
    io: { stdout: (s) => out.push(s), stderr: (s) => err.push(s) },
    stdout: () => out.join(''),
    stderr: () => err.join(''),
  };
}

test('check accepts the example zone and reports its summary', async () => {
  const c = collector();
  const code = await run(['check', EXAMPLE_ZONE], c.io);
  assert.equal(code, 0);
  assert.match(c.stdout(), /OK example\.com\.zone: origin example\.com\./);
  assert.match(c.stdout(), /17 records/);
  assert.match(c.stdout(), /SOA serial 2026121001/);
});

test('check rejects a broken zone with exit 1 and lists errors', async () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const bad = path.join(os.tmpdir(), 'dnslite-bad.zone');
  fs.writeFileSync(bad, '@ IN A 999.1.1.1\n');
  const c = collector();
  const code = await run(['check', bad], c.io);
  assert.equal(code, 1);
  assert.match(c.stderr(), /error\(s\):/);
  fs.unlinkSync(bad);
});

test('check on a missing file exits 1', async () => {
  const c = collector();
  const code = await run(['check', '/nonexistent/zone.file'], c.io);
  assert.equal(code, 1);
  assert.match(c.stderr(), /cannot read/);
});

test('--help exits 0 and prints usage; unknown command exits 2', async () => {
  const c1 = collector();
  assert.equal(await run(['--help'], c1.io), 0);
  assert.match(c1.stdout(), /dnslite dig/);

  const c2 = collector();
  assert.equal(await run(['frobnicate'], c2.io), 2);
  assert.match(c2.stderr(), /unknown command/);

  const c3 = collector();
  assert.equal(await run([], c3.io), 2);
});

test('serve without --zone exits 2 with a usage error', async () => {
  const c = collector();
  assert.equal(await run(['serve'], c.io), 2);
  assert.match(c.stderr(), /at least one --zone/);
});

test('dig without a name exits 2', async () => {
  const c = collector();
  assert.equal(await run(['dig'], c.io), 2);
  assert.match(c.stderr(), /needs a name/);
});

test('dig with an unknown type exits 2', async () => {
  const c = collector();
  assert.equal(await run(['dig', 'www.example.com.', 'BOGUS'], c.io), 2);
  assert.match(c.stderr(), /unknown record type/);
});

test('formatRecord renders each rdata shape', () => {
  assert.equal(
    formatRecord({ name: 'www.example.com.', ttl: 300, type: TYPES.A, rdata: '192.0.2.10' }),
    'www.example.com. 300 IN A 192.0.2.10',
  );
  assert.equal(
    formatRecord({ name: 'example.com.', ttl: 3600, type: TYPES.MX, rdata: { preference: 10, exchange: 'mail.example.com.' } }),
    'example.com. 3600 IN MX 10 mail.example.com.',
  );
  assert.equal(
    formatRecord({ name: 'example.com.', ttl: 300, type: TYPES.TXT, rdata: ['v=spf1 -all'] }),
    'example.com. 300 IN TXT "v=spf1 -all"',
  );
});

// Live dig test: needs real loopback UDP, so it runs only with DNS_LIVE=1.
const live = { skip: !process.env.DNS_LIVE };
test('live dig against a real server process', live, async () => {
  const { createServer } = require('../src/server');
  const { parseZone } = require('../src/zone');
  const fs = require('node:fs');
  const server = createServer([parseZone(fs.readFileSync(EXAMPLE_ZONE, 'utf8'))]);
  await server.start('127.0.0.1', 0);
  const c = collector();
  try {
    const code = await run(['dig', '@127.0.0.1', 'www.example.com.', 'A', '--port', String(server.port)], c.io);
    assert.equal(code, 0);
    assert.match(c.stdout(), /192\.0\.2\.10/);
  } finally {
    await server.stop();
  }
});
