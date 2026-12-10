'use strict';

/**
 * Zone file parser (RFC 1035 §5.1 master file format, IN class subset)
 * and the in-memory zone store the resolver and server read from.
 *
 * Supported: $ORIGIN, $TTL, multi-line (...) records, comments, quoted
 * TXT strings, relative names, "@", omitted owner (repeat previous),
 * TTL suffixes (s/m/h/d/w), and record types A, AAAA, NS, CNAME, MX,
 * TXT, SOA.
 */

const net = require('node:net');
const { TYPES, CLASS_IN, DnsError, normalizeName, typeCode, typeName, parseIPv6 } = require('./codec');

const DEFAULT_TTL = 3600;

class ZoneError extends Error {
  constructor(errors) {
    super(errors.map((e) => `line ${e.line}: ${e.message}`).join('\n'));
    this.name = 'ZoneError';
    this.errors = errors;
  }
}

/** Parse a TTL: plain seconds or suffixed like 1h, 30m, 2d, 1w. */
function parseTtl(token) {
  const match = /^(\d+)([smhdwSMHDW])?$/.exec(token);
  if (!match) throw new Error(`bad TTL: ${token}`);
  const multipliers = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  const value = Number(match[1]) * (multipliers[(match[2] || 's').toLowerCase()] ?? 1);
  if (!Number.isSafeInteger(value) || value > 0xffffffff) throw new Error(`TTL out of range: ${token}`);
  return value;
}

function isTtlToken(token) {
  return /^\d+[smhdwSMHDW]?$/.test(token);
}

/** Strip comments, honouring quoted strings; returns logical lines. */
function logicalLines(text) {
  const lines = [];
  let current = '';
  let parenDepth = 0;
  let inQuote = false;

  for (const rawLine of text.split(/\r?\n/)) {
    let out = '';
    for (let i = 0; i < rawLine.length; i += 1) {
      const ch = rawLine[i];
      if (ch === '"' && (i === 0 || rawLine[i - 1] !== '\\')) inQuote = !inQuote;
      if (ch === ';' && !inQuote) break;
      if (!inQuote && ch === '(') parenDepth += 1;
      if (!inQuote && ch === ')') parenDepth -= 1;
      out += ch;
    }
    current += `${out} `;
    if (parenDepth <= 0) {
      lines.push(current);
      current = '';
    }
  }
  if (current.trim()) lines.push(current);
  return lines;
}

/** Split a logical line into tokens, keeping quoted strings whole. */
function tokenize(line) {
  const tokens = [];
  let i = 0;
  while (i < line.length) {
    while (i < line.length && /\s/.test(line[i])) i += 1;
    if (i >= line.length) break;
    if (line[i] === '"') {
      let j = i + 1;
      let value = '';
      while (j < line.length && line[j] !== '"') {
        value += line[j] === '\\' && j + 1 < line.length ? line[++j] : line[j];
        j += 1;
      }
      tokens.push({ text: value, quoted: true });
      i = j + 1;
    } else if (line[i] === '(' || line[i] === ')') {
      i += 1; // grouping only
    } else {
      let j = i;
      while (j < line.length && !/\s/.test(line[j]) && line[j] !== '(' && line[j] !== ')') j += 1;
      tokens.push({ text: line.slice(i, j), quoted: false });
      i = j;
    }
  }
  return tokens;
}

/** Resolve an owner/target name against the current origin. */
function qualify(name, origin) {
  if (name === '@') return origin;
  if (name.endsWith('.')) return normalizeName(name);
  return normalizeName(`${name}.${origin}`);
}

class Zone {
  constructor(origin) {
    this.origin = normalizeName(origin);
    this.defaultTtl = DEFAULT_TTL;
    /** Map<fqdn, Array<{name,type,class,ttl,rdata}>> */
    this.records = new Map();
  }

  addRecord(rr) {
    const name = normalizeName(rr.name);
    const list = this.records.get(name) || [];
    list.push({ name, type: rr.type, class: rr.class ?? CLASS_IN, ttl: rr.ttl, rdata: rr.rdata });
    this.records.set(name, list);
  }

  /** All records at a name (any type), or [] when the name is absent. */
  lookup(name) {
    return this.records.get(normalizeName(name)) || [];
  }

  /** Records at a name of one type, or [] when absent. */
  lookupType(name, type) {
    return this.lookup(name).filter((rr) => rr.type === type);
  }

  hasName(name) {
    return this.records.has(normalizeName(name));
  }

  soa() {
    return this.lookupType(this.origin, TYPES.SOA)[0] || null;
  }

  /** Wildcard record set for `name`, e.g. *.example.com. for a.b.example.com. */
  wildcardFor(name) {
    const fqdn = normalizeName(name);
    const labels = fqdn.slice(0, -1).split('.');
    for (let i = 1; i < labels.length; i += 1) {
      const candidate = `*.${labels.slice(i).join('.')}.`;
      if (this.records.has(candidate)) return { wildcard: candidate, records: this.records.get(candidate) };
    }
    return null;
  }

  recordCount() {
    let n = 0;
    for (const list of this.records.values()) n += list.length;
    return n;
  }

  nameCount() {
    return this.records.size;
  }
}

function parseRdata(type, tokens, origin, lineNo, errors) {
  const need = (n, what) => {
    if (tokens.length < n) {
      errors.push({ line: lineNo, message: `not enough fields for ${what}` });
      return false;
    }
    return true;
  };
  switch (type) {
    case TYPES.A: {
      if (!need(1, 'A')) return null;
      if (!net.isIPv4(tokens[0].text)) {
        errors.push({ line: lineNo, message: `invalid IPv4 address: ${tokens[0].text}` });
        return null;
      }
      return tokens[0].text;
    }
    case TYPES.AAAA: {
      if (!need(1, 'AAAA')) return null;
      try {
        parseIPv6(tokens[0].text);
      } catch {
        errors.push({ line: lineNo, message: `invalid IPv6 address: ${tokens[0].text}` });
        return null;
      }
      return tokens[0].text.toLowerCase();
    }
    case TYPES.NS:
    case TYPES.CNAME: {
      if (!need(1, typeName(type))) return null;
      return qualify(tokens[0].text, origin);
    }
    case TYPES.MX: {
      if (!need(2, 'MX')) return null;
      const preference = Number(tokens[0].text);
      if (!Number.isInteger(preference) || preference < 0 || preference > 65535) {
        errors.push({ line: lineNo, message: `bad MX preference: ${tokens[0].text}` });
        return null;
      }
      return { preference, exchange: qualify(tokens[1].text, origin) };
    }
    case TYPES.TXT: {
      if (tokens.length === 0) {
        errors.push({ line: lineNo, message: 'TXT record needs at least one string' });
        return null;
      }
      return tokens.map((t) => t.text);
    }
    case TYPES.SOA: {
      if (!need(7, 'SOA')) return null;
      const nums = tokens.slice(2, 7).map((t) => Number(t.text));
      if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffffffff)) {
        errors.push({ line: lineNo, message: 'SOA numeric fields must be unsigned 32-bit integers' });
        return null;
      }
      return {
        mname: qualify(tokens[0].text, origin),
        rname: qualify(tokens[1].text, origin),
        serial: nums[0], refresh: nums[1], retry: nums[2], expire: nums[3], minimum: nums[4],
      };
    }
    default:
      errors.push({ line: lineNo, message: `unsupported record type: ${typeName(type)}` });
      return null;
  }
}

/**
 * Parse zone file text into a Zone. Throws ZoneError (with .errors) when
 * any line is invalid. `origin` defaults to the $ORIGIN directive, or
 * "example.com." when the file sets none.
 */
function parseZone(text, fallbackOrigin = 'example.com.') {
  const errors = [];
  const zone = new Zone(fallbackOrigin);
  let origin = zone.origin;
  let previousOwner = null;

  const lines = logicalLines(text);
  lines.forEach((rawLine, index) => {
    const lineNo = index + 1;
    const startsWithSpace = /^\s/.test(rawLine);
    const tokens = tokenize(rawLine);
    if (tokens.length === 0) return;

    const first = tokens[0].text;
    if (first.startsWith('$')) {
      if (first === '$ORIGIN' && tokens.length >= 2) {
        origin = normalizeName(tokens[1].text);
        zone.origin = origin;
      } else if (first === '$TTL' && tokens.length >= 2) {
        try {
          zone.defaultTtl = parseTtl(tokens[1].text);
        } catch {
          errors.push({ line: lineNo, message: `bad $TTL value: ${tokens[1].text}` });
        }
      } else {
        errors.push({ line: lineNo, message: `unsupported directive: ${first}` });
      }
      return;
    }

    let pos = 0;
    let owner;
    if (startsWithSpace) {
      if (!previousOwner) {
        errors.push({ line: lineNo, message: 'omitted owner with no previous record' });
        return;
      }
      owner = previousOwner;
    } else {
      owner = qualify(first, origin);
      pos = 1;
    }

    // Optional [ttl] [class] in either order, then the type.
    let ttl = zone.defaultTtl;
    let rrClass = CLASS_IN;
    while (pos < tokens.length) {
      const tok = tokens[pos].text.toUpperCase();
      if (isTtlToken(tokens[pos].text)) {
        try { ttl = parseTtl(tokens[pos].text); } catch { errors.push({ line: lineNo, message: `bad TTL: ${tokens[pos].text}` }); }
        pos += 1;
      } else if (tok === 'IN') {
        rrClass = CLASS_IN;
        pos += 1;
      } else if (tok === 'CH' || tok === 'HS') {
        errors.push({ line: lineNo, message: `unsupported class: ${tok}` });
        return;
      } else break;
    }
    if (pos >= tokens.length) {
      errors.push({ line: lineNo, message: 'missing record type' });
      return;
    }

    let type;
    try {
      type = typeCode(tokens[pos].text);
    } catch {
      errors.push({ line: lineNo, message: `unknown record type: ${tokens[pos].text}` });
      return;
    }
    const rdata = parseRdata(type, tokens.slice(pos + 1), origin, lineNo, errors);
    if (rdata === null) return;
    zone.addRecord({ name: owner, type, class: rrClass, ttl, rdata });
    previousOwner = owner;
  });

  // Structural validation.
  if (!zone.soa()) {
    errors.push({ line: 0, message: `missing SOA record at apex ${zone.origin}` });
  }
  for (const [name, list] of zone.records) {
    if (list.some((rr) => rr.type === TYPES.CNAME) && list.length > 1) {
      errors.push({ line: 0, message: `CNAME at ${name} coexists with other records` });
    }
  }
  if (errors.length) throw new ZoneError(errors);
  return zone;
}

module.exports = { Zone, ZoneError, parseZone, parseTtl };
