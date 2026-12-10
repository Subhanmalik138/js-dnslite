'use strict';

/**
 * DNS wire codec (RFC 1035).
 *
 * Messages are plain objects:
 *   { id, qr, opcode, aa, tc, rd, ra, rcode,
 *     questions: [{ name, type, class }],
 *     answers:   [{ name, type, class, ttl, rdata }], ... }
 *
 * rdata is decoded per type:
 *   A     -> "1.2.3.4"            AAAA  -> "2001:db8::1"
 *   NS/CNAME -> "ns1.example.com." MX -> { preference, exchange }
 *   SOA   -> { mname, rname, serial, refresh, retry, expire, minimum }
 *   TXT   -> ["chunk", ...]       unknown -> Buffer (raw)
 *
 * Names are stored with a trailing dot ("example.com.").
 * Encoding never emits compression pointers (always valid, slightly
 * larger); decoding fully supports them, with a jump cap so a hostile
 * pointer loop cannot hang the server.
 */

const net = require('node:net');

const TYPES = Object.freeze({
  A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, ANY: 255,
});
const TYPE_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k])),
);
const CLASS_IN = 1;

const RCODES = Object.freeze({
  NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5,
});
const RCODE_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(RCODES).map(([k, v]) => [v, k])),
);

const MAX_NAME_LENGTH = 255;
const MAX_LABEL_LENGTH = 63;
const MAX_POINTER_JUMPS = 10;

class DnsError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DnsError';
  }
}

function typeName(code) {
  return TYPE_NAMES[code] || `TYPE${code}`;
}

function typeCode(name) {
  const code = TYPES[String(name).toUpperCase()];
  if (code === undefined) throw new DnsError(`unknown record type: ${name}`);
  return code;
}

/** Normalise a domain name: lowercase, ensure trailing dot. */
function normalizeName(name) {
  if (typeof name !== 'string' || name.length === 0) {
    throw new DnsError('domain name must be a non-empty string');
  }
  const lower = name.toLowerCase();
  return lower.endsWith('.') ? lower : `${lower}.`;
}

function encodeName(name) {
  const fqdn = normalizeName(name);
  if (fqdn === '.') return Buffer.from([0]);
  const labels = fqdn.slice(0, -1).split('.');
  const parts = [];
  let total = 1; // terminating zero byte
  for (const label of labels) {
    if (label.length === 0) throw new DnsError(`empty label in name: ${name}`);
    if (label.length > MAX_LABEL_LENGTH) {
      throw new DnsError(`label too long in name: ${name}`);
    }
    if (/[^\x00-\x7F]/.test(label)) {
      throw new DnsError(`non-ASCII label in name: ${name}`);
    }
    const bytes = Buffer.from(label, 'ascii');
    parts.push(Buffer.from([bytes.length]), bytes);
    total += 1 + bytes.length;
  }
  if (total > MAX_NAME_LENGTH) throw new DnsError(`name too long: ${name}`);
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

/**
 * Decode a domain name at `offset`. Returns { name, nextOffset } where
 * nextOffset is the position just past the name in the original stream
 * (i.e. past the pointer bytes when compression was used).
 */
function decodeName(buf, offset) {
  const labels = [];
  let pos = offset;
  let nextOffset = null;
  let jumps = 0;

  for (;;) {
    if (pos >= buf.length) throw new DnsError('truncated domain name');
    const len = buf[pos];
    if (len === 0) {
      pos += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      // Compression pointer: 14-bit offset into the message.
      if (pos + 1 >= buf.length) throw new DnsError('truncated pointer');
      if (nextOffset === null) nextOffset = pos + 2;
      pos = ((len & 0x3f) << 8) | buf[pos + 1];
      if (++jumps > MAX_POINTER_JUMPS) {
        throw new DnsError('too many compression pointer jumps');
      }
      continue;
    }
    if ((len & 0xc0) !== 0) throw new DnsError('invalid label length byte');
    if (len > MAX_LABEL_LENGTH) throw new DnsError('label too long');
    if (pos + 1 + len > buf.length) throw new DnsError('truncated label');
    labels.push(buf.toString('ascii', pos + 1, pos + 1 + len));
    pos += 1 + len;
  }

  return { name: labels.length ? `${labels.join('.')}.` : '.', nextOffset: nextOffset ?? pos };
}

/** Parse an IPv6 address string into a 16-byte Buffer. */
function parseIPv6(str) {
  if (!net.isIPv6(str)) throw new DnsError(`invalid IPv6 address: ${str}`);
  const [head, tail] = str.split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail !== undefined && tail !== '' ? tail.split(':') : [];
  // An embedded IPv4 address counts as two groups.
  const expand = (parts) => {
    const out = [];
    for (const p of parts) {
      if (p.includes('.')) {
        if (!net.isIPv4(p)) throw new DnsError(`invalid IPv6 address: ${str}`);
        const octets = p.split('.').map(Number);
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const headGroups = expand(headParts);
  const tailGroups = expand(tailParts);
  const missing = 8 - headGroups.length - tailGroups.length;
  if (str.includes('::')) {
    if (missing < 0) throw new DnsError(`invalid IPv6 address: ${str}`);
    const groups = [...headGroups, ...Array(missing).fill(0), ...tailGroups];
    const buf = Buffer.alloc(16);
    groups.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
    return buf;
  }
  if (headGroups.length !== 8) throw new DnsError(`invalid IPv6 address: ${str}`);
  const buf = Buffer.alloc(16);
  headGroups.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
  return buf;
}

/** Format a 16-byte Buffer as a compressed IPv6 string (RFC 5952 style). */
function formatIPv6(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(buf.readUInt16BE(i));
  // Longest run of zero groups (length >= 2) becomes "::".
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (groups[i] !== 0) { i += 1; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j += 1;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  if (bestLen < 2) return groups.map((g) => g.toString(16)).join(':');
  const head = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const tail = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${head}::${tail}`;
}

function encodeRdata(type, rdata) {
  switch (type) {
    case TYPES.A: {
      if (!net.isIPv4(rdata)) throw new DnsError(`invalid IPv4 address: ${rdata}`);
      return Buffer.from(rdata.split('.').map(Number));
    }
    case TYPES.AAAA:
      return parseIPv6(rdata);
    case TYPES.NS:
    case TYPES.CNAME:
      return encodeName(rdata);
    case TYPES.MX: {
      const pref = Buffer.alloc(2);
      pref.writeUInt16BE(rdata.preference);
      return Buffer.concat([pref, encodeName(rdata.exchange)]);
    }
    case TYPES.SOA: {
      const nums = Buffer.alloc(20);
      nums.writeUInt32BE(rdata.serial, 0);
      nums.writeUInt32BE(rdata.refresh, 4);
      nums.writeUInt32BE(rdata.retry, 8);
      nums.writeUInt32BE(rdata.expire, 12);
      nums.writeUInt32BE(rdata.minimum, 16);
      return Buffer.concat([encodeName(rdata.mname), encodeName(rdata.rname), nums]);
    }
    case TYPES.TXT: {
      const chunks = Array.isArray(rdata) ? rdata : [rdata];
      const parts = chunks.map((s) => {
        const bytes = Buffer.from(String(s), 'utf8');
        if (bytes.length > 255) throw new DnsError('TXT string too long');
        return Buffer.concat([Buffer.from([bytes.length]), bytes]);
      });
      return Buffer.concat(parts);
    }
    default:
      if (Buffer.isBuffer(rdata)) return rdata;
      throw new DnsError(`cannot encode rdata for type ${typeName(type)}`);
  }
}

function decodeRdata(type, buf, offset, rdlength) {
  const end = offset + rdlength;
  if (end > buf.length) throw new DnsError('truncated rdata');
  switch (type) {
    case TYPES.A: {
      if (rdlength !== 4) throw new DnsError('bad A rdata length');
      return [...buf.subarray(offset, end)].join('.');
    }
    case TYPES.AAAA: {
      if (rdlength !== 16) throw new DnsError('bad AAAA rdata length');
      return formatIPv6(buf.subarray(offset, end));
    }
    case TYPES.NS:
    case TYPES.CNAME:
      return decodeName(buf, offset).name;
    case TYPES.MX: {
      if (rdlength < 3) throw new DnsError('bad MX rdata length');
      return {
        preference: buf.readUInt16BE(offset),
        exchange: decodeName(buf, offset + 2).name,
      };
    }
    case TYPES.SOA: {
      const mname = decodeName(buf, offset);
      const rname = decodeName(buf, mname.nextOffset);
      const n = rname.nextOffset;
      if (n + 20 > end) throw new DnsError('bad SOA rdata length');
      return {
        mname: mname.name,
        rname: rname.name,
        serial: buf.readUInt32BE(n),
        refresh: buf.readUInt32BE(n + 4),
        retry: buf.readUInt32BE(n + 8),
        expire: buf.readUInt32BE(n + 12),
        minimum: buf.readUInt32BE(n + 16),
      };
    }
    case TYPES.TXT: {
      const chunks = [];
      let pos = offset;
      while (pos < end) {
        const len = buf[pos];
        if (pos + 1 + len > end) throw new DnsError('bad TXT rdata');
        chunks.push(buf.toString('utf8', pos + 1, pos + 1 + len));
        pos += 1 + len;
      }
      return chunks;
    }
    default:
      return Buffer.from(buf.subarray(offset, end));
  }
}

function encodeMessage(msg) {
  const sections = [msg.questions || [], msg.answers || [], msg.authority || [], msg.additional || []];
  const parts = [Buffer.alloc(12)];
  parts[0].writeUInt16BE(msg.id & 0xffff, 0);
  let flags = 0;
  flags |= (msg.qr ? 1 : 0) << 15;
  flags |= (msg.opcode || 0) << 11;
  flags |= (msg.aa ? 1 : 0) << 10;
  flags |= (msg.tc ? 1 : 0) << 9;
  flags |= (msg.rd ? 1 : 0) << 8;
  flags |= (msg.ra ? 1 : 0) << 7;
  flags |= msg.rcode || 0;
  parts[0].writeUInt16BE(flags, 2);
  sections.forEach((sec, i) => parts[0].writeUInt16BE(sec.length, 4 + i * 2));

  for (const q of msg.questions || []) {
    parts.push(encodeName(q.name));
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(q.type, 0);
    tail.writeUInt16BE(q.class ?? CLASS_IN, 2);
    parts.push(tail);
  }
  for (const sec of sections.slice(1)) {
    for (const rr of sec) {
      const rdata = encodeRdata(rr.type, rr.rdata);
      parts.push(encodeName(rr.name));
      const tail = Buffer.alloc(10);
      tail.writeUInt16BE(rr.type, 0);
      tail.writeUInt16BE(rr.class ?? CLASS_IN, 2);
      tail.writeUInt32BE(rr.ttl ?? 0, 4);
      tail.writeUInt16BE(rdata.length, 8);
      parts.push(tail, rdata);
    }
  }
  return Buffer.concat(parts);
}

function decodeMessage(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 12) throw new DnsError('message too short for DNS header');
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const counts = [buf.readUInt16BE(4), buf.readUInt16BE(6), buf.readUInt16BE(8), buf.readUInt16BE(10)];
  const msg = {
    id,
    qr: Boolean((flags >> 15) & 1),
    opcode: (flags >> 11) & 0xf,
    aa: Boolean((flags >> 10) & 1),
    tc: Boolean((flags >> 9) & 1),
    rd: Boolean((flags >> 8) & 1),
    ra: Boolean((flags >> 7) & 1),
    rcode: flags & 0xf,
    questions: [],
    answers: [],
    authority: [],
    additional: [],
  };
  let pos = 12;
  for (let i = 0; i < counts[0]; i += 1) {
    const name = decodeName(buf, pos);
    pos = name.nextOffset;
    if (pos + 4 > buf.length) throw new DnsError('truncated question');
    msg.questions.push({
      name: name.name,
      type: buf.readUInt16BE(pos),
      class: buf.readUInt16BE(pos + 2),
    });
    pos += 4;
  }
  const sectionKeys = ['answers', 'authority', 'additional'];
  for (let s = 0; s < 3; s += 1) {
    for (let i = 0; i < counts[s + 1]; i += 1) {
      const name = decodeName(buf, pos);
      pos = name.nextOffset;
      if (pos + 10 > buf.length) throw new DnsError('truncated resource record');
      const type = buf.readUInt16BE(pos);
      const rrClass = buf.readUInt16BE(pos + 2);
      const ttl = buf.readUInt32BE(pos + 4);
      const rdlength = buf.readUInt16BE(pos + 8);
      pos += 10;
      const rdata = decodeRdata(type, buf, pos, rdlength);
      pos += rdlength;
      msg[sectionKeys[s]].push({ name: name.name, type, class: rrClass, ttl, rdata });
    }
  }
  return msg;
}

module.exports = {
  TYPES,
  TYPE_NAMES,
  CLASS_IN,
  RCODES,
  RCODE_NAMES,
  DnsError,
  typeName,
  typeCode,
  normalizeName,
  encodeName,
  decodeName,
  parseIPv6,
  formatIPv6,
  encodeRdata,
  decodeRdata,
  encodeMessage,
  decodeMessage,
};
