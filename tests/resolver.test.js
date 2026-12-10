'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { TYPES, RCODES } = require('../src/codec');
const { parseZone } = require('../src/zone');
const { resolve, buildResponse } = require('../src/resolver');

const EXAMPLE_ZONE = fs.readFileSync(path.join(__dirname, '..', 'examples', 'example.com.zone'), 'utf8');
const zone = parseZone(EXAMPLE_ZONE);
const zones = [zone];

test('A query returns the exact record', () => {
  const res = resolve(zones, 'www.example.com.', TYPES.A);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.equal(res.answers.length, 1);
  assert.equal(res.answers[0].rdata, '192.0.2.10');
});

test('AAAA query at the apex works', () => {
  const res = resolve(zones, 'example.com.', TYPES.AAAA);
  assert.equal(res.answers[0].rdata, '2001:db8::10');
});

test('MX query returns records plus A glue for both exchanges', () => {
  const res = resolve(zones, 'example.com.', TYPES.MX);
  assert.equal(res.answers.length, 2);
  assert.equal(res.answers[0].rdata.preference, 10);
  const glue = res.additional.map((r) => `${r.name}=${r.rdata}`).sort();
  assert.deepEqual(glue, ['mail.example.com.=192.0.2.25', 'mail2.example.com.=192.0.2.26']);
});

test('NS query at the apex returns servers plus glue', () => {
  const res = resolve(zones, 'example.com.', TYPES.NS);
  assert.equal(res.answers.length, 2);
  assert.ok(res.additional.some((r) => r.name === 'ns1.example.com.' && r.rdata === '192.0.2.53'));
  assert.ok(res.additional.some((r) => r.name === 'ns1.example.com.' && r.rdata === '2001:db8::53'));
});

test('CNAME is chased and both hops are in the answers', () => {
  const res = resolve(zones, 'blog.example.com.', TYPES.A);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.equal(res.answers.length, 2);
  assert.equal(res.answers[0].type, TYPES.CNAME);
  assert.equal(res.answers[0].rdata, 'www.example.com.');
  assert.equal(res.answers[1].rdata, '192.0.2.10');
});

test('wildcard answers unknown hosts with the queried name as owner', () => {
  const res = resolve(zones, 'anything.example.com.', TYPES.A);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.equal(res.answers.length, 1);
  assert.equal(res.answers[0].name, 'anything.example.com.');
  assert.equal(res.answers[0].rdata, '192.0.2.99');
});

test('wildcard covers unknown hosts; outside-zone names are REFUSED', () => {
  const res = resolve(zones, 'nope.example.com.', TYPES.A);
  assert.equal(res.rcode, RCODES.NOERROR); // wildcard covers it
  const res2 = resolve(zones, 'nope.other.com.', TYPES.A);
  assert.equal(res2.rcode, RCODES.REFUSED); // outside every zone
});

test('NXDOMAIN for a name the wildcard cannot cover', () => {
  // A wildcard only covers one label level below its parent; a name
  // directly under a covered label still matches, so test with a zone
  // that has no wildcard at all.
  const plain = parseZone(`
$ORIGIN plain.example.
@ IN SOA ns.plain.example. h.plain.example. 1 2 3 4 5
@ IN NS ns.plain.example.
ns IN A 10.0.0.1
`);
  const res = resolve([plain], 'ghost.plain.example.', TYPES.A);
  assert.equal(res.rcode, RCODES.NXDOMAIN);
  assert.equal(res.authority.length, 1);
  assert.equal(res.authority[0].type, TYPES.SOA);
  assert.equal(res.authority[0].ttl, 5); // SOA minimum = negative-cache TTL
});

test('NODATA: name exists, type does not', () => {
  const res = resolve(zones, 'www.example.com.', TYPES.TXT);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.equal(res.answers.length, 0);
  assert.equal(res.authority[0].type, TYPES.SOA);
});

test('ANY returns every record at the name', () => {
  const res = resolve(zones, 'ns1.example.com.', TYPES.ANY);
  assert.equal(res.answers.length, 2); // A + AAAA
});

test('query outside all zones is REFUSED', () => {
  const res = resolve(zones, 'example.org.', TYPES.A);
  assert.equal(res.rcode, RCODES.REFUSED);
  assert.equal(res.answers.length, 0);
});

test('non-IN class is NOTIMP', () => {
  const res = resolve(zones, 'www.example.com.', TYPES.A, 3);
  assert.equal(res.rcode, RCODES.NOTIMP);
});

test('name lookups are case-insensitive', () => {
  const res = resolve(zones, 'WWW.EXAMPLE.COM.', TYPES.A);
  assert.equal(res.answers[0].rdata, '192.0.2.10');
});

test('CNAME loop terminates instead of hanging', () => {
  const loopy = parseZone(`
$ORIGIN loop.example.
@ IN SOA ns.loop.example. h.loop.example. 1 2 3 4 5
a IN CNAME b.loop.example.
b IN CNAME a.loop.example.
`);
  const res = resolve([loopy], 'a.loop.example.', TYPES.A);
  assert.equal(res.rcode, RCODES.NOERROR);
  assert.ok(res.answers.length <= 9);
});

test('buildResponse: FORMERR with no questions, NOTIMP for non-zero opcode', () => {
  const noQ = buildResponse({ id: 7, opcode: 0, questions: [] }, zones);
  assert.equal(noQ.rcode, RCODES.FORMERR);
  const badOp = buildResponse({ id: 7, opcode: 1, questions: [{ name: 'www.example.com.', type: TYPES.A, class: 1 }] }, zones);
  assert.equal(badOp.rcode, RCODES.NOTIMP);
});

test('buildResponse echoes id and question, sets AA', () => {
  const res = buildResponse({
    id: 99, opcode: 0, rd: true,
    questions: [{ name: 'www.example.com.', type: TYPES.A, class: 1 }],
  }, zones);
  assert.equal(res.id, 99);
  assert.equal(res.qr, true);
  assert.equal(res.aa, true);
  assert.equal(res.answers[0].rdata, '192.0.2.10');
});
