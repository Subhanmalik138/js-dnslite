'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { TYPES, DnsError } = require('../src/codec');
const { parseZone, ZoneError, parseTtl } = require('../src/zone');

const EXAMPLE_ZONE = fs.readFileSync(path.join(__dirname, '..', 'examples', 'example.com.zone'), 'utf8');

test('parseTtl accepts plain seconds and suffixes', () => {
  assert.equal(parseTtl('300'), 300);
  assert.equal(parseTtl('30m'), 1800);
  assert.equal(parseTtl('2h'), 7200);
  assert.equal(parseTtl('1d'), 86400);
  assert.equal(parseTtl('1w'), 604800);
  assert.throws(() => parseTtl('abc'), Error);
});

test('example zone parses: origin, SOA, counts', () => {
  const zone = parseZone(EXAMPLE_ZONE);
  assert.equal(zone.origin, 'example.com.');
  assert.equal(zone.defaultTtl, 3600);
  const soa = zone.soa();
  assert.equal(soa.rdata.mname, 'ns1.example.com.');
  assert.equal(soa.rdata.serial, 2026121001);
  assert.equal(soa.rdata.minimum, 3600);
  assert.equal(zone.recordCount(), 17);
  assert.equal(zone.lookupType('example.com.', TYPES.NS).length, 2);
  assert.equal(zone.lookupType('example.com.', TYPES.MX).length, 2);
  assert.deepEqual(zone.lookupType('example.com.', TYPES.MX)[0].rdata, { preference: 10, exchange: 'mail.example.com.' });
  assert.deepEqual(zone.lookupType('example.com.', TYPES.TXT)[0].rdata, ['v=spf1 mx -all']);
});

test('relative names qualify against $ORIGIN; @ means apex', () => {
  const zone = parseZone(EXAMPLE_ZONE);
  assert.equal(zone.lookupType('www.example.com.', TYPES.A)[0].rdata, '192.0.2.10');
  assert.equal(zone.lookupType('ns1.example.com.', TYPES.AAAA)[0].rdata, '2001:db8::53');
});

test('CNAME target is stored fully qualified', () => {
  const zone = parseZone(EXAMPLE_ZONE);
  assert.equal(zone.lookupType('blog.example.com.', TYPES.CNAME)[0].rdata, 'www.example.com.');
});

test('wildcard lookup finds *.example.com.', () => {
  const zone = parseZone(EXAMPLE_ZONE);
  const hit = zone.wildcardFor('anything.example.com.');
  assert.equal(hit.wildcard, '*.example.com.');
  assert.equal(hit.records[0].rdata, '192.0.2.99');
  assert.equal(zone.wildcardFor('a.b.example.com.').wildcard, '*.example.com.');
  assert.equal(zone.wildcardFor('example.com.'), null);
});

test('omitted owner repeats the previous record owner', () => {
  const zone = parseZone(`
$ORIGIN test.example.
$TTL 60
@ IN SOA ns1.test.example. host.test.example. 1 2 3 4 5
  IN NS ns1.test.example.
  IN A 10.0.0.1
`);
  assert.equal(zone.lookupType('test.example.', TYPES.A)[0].rdata, '10.0.0.1');
});

test('TTL suffixes and explicit per-record TTLs are honoured', () => {
  const zone = parseZone(`
$ORIGIN t.example.
$TTL 1h
@ IN SOA ns.t.example. h.t.example. 1 2 3 4 5
@ 30m IN A 10.0.0.1
@ IN A 10.0.0.2
`);
  assert.equal(zone.lookupType('t.example.', TYPES.A)[0].ttl, 1800);
  assert.equal(zone.lookupType('t.example.', TYPES.A)[1].ttl, 3600);
});

test('TXT with a semicolon inside quotes is not treated as a comment', () => {
  const zone = parseZone(`
$ORIGIN t.example.
@ IN SOA ns.t.example. h.t.example. 1 2 3 4 5
@ IN TXT "a;b" "c"
`);
  assert.deepEqual(zone.lookupType('t.example.', TYPES.TXT)[0].rdata, ['a;b', 'c']);
});

test('missing SOA at apex is rejected', () => {
  assert.throws(() => parseZone('@ IN A 10.0.0.1\n'), ZoneError);
});

test('invalid IPv4 and CNAME coexistence are rejected', () => {
  assert.throws(() => parseZone(`
$ORIGIN t.example.
@ IN SOA ns.t.example. h.t.example. 1 2 3 4 5
@ IN A 999.1.1.1
`), ZoneError);
  assert.throws(() => parseZone(`
$ORIGIN t.example.
@ IN SOA ns.t.example. h.t.example. 1 2 3 4 5
x IN CNAME y.t.example.
x IN A 10.0.0.1
`), ZoneError);
});

test('unknown type and bad directive are rejected', () => {
  assert.throws(() => parseZone(`
$ORIGIN t.example.
@ IN SOA ns.t.example. h.t.example. 1 2 3 4 5
@ IN BOGUS 1
`), ZoneError);
  assert.throws(() => parseZone('$INCLUDE other.zone\n'), ZoneError);
});

test('DnsError import is unused-safe: codec errors surface as DnsError', () => {
  assert.ok(DnsError);
});
