'use strict';

/**
 * DnsLite command-line interface.
 *
 *   dnslite serve --zone <file> [--zone ...] [--host 127.0.0.1] [--port 5353] [--log queries.jsonl]
 *   dnslite dig [@server] <name> [type] [--port 53] [--timeout 2000]
 *   dnslite check <zone-file>
 *   dnslite --help | --version
 *
 * Exit codes: 0 ok, 1 zone/server error, 2 usage error.
 * `run(argv, io)` is the testable core; it returns an exit code and never
 * calls process.exit itself. The `serve` command resolves only when the
 * server is stopped (SIGINT/SIGTERM).
 */

const fs = require('node:fs');
const path = require('node:path');
const dgram = require('node:dgram');
const {
  TYPES, RCODES, RCODE_NAMES, typeCode, typeName, normalizeName,
  encodeMessage, decodeMessage,
} = require('./codec');
const { parseZone, ZoneError } = require('./zone');
const { createServer } = require('./server');

const VERSION = require('../package.json').version;

const USAGE = `DnsLite ${VERSION} — zero-dependency authoritative DNS server

Usage:
  dnslite serve --zone <file> [--zone <file> ...] [--host 127.0.0.1] [--port 5353] [--log <file>]
      Serve the given zone files as an authoritative nameserver.
  dnslite dig [@server] <name> [type] [--port 53] [--timeout 2000]
      Send one DNS query and print the answer section (default server 127.0.0.1).
  dnslite check <zone-file>
      Parse and validate a zone file, printing a summary or every error.
  dnslite --help | --version

Record types: A NS CNAME SOA MX TXT AAAA ANY
`;

class UsageError extends Error {}

function parseFlags(argv, spec) {
  // spec: { name: { repeat?: boolean } } — flags take "--name value".
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (!Object.hasOwn(spec, name)) throw new UsageError(`unknown flag: ${arg}`);
      if (i + 1 >= argv.length) throw new UsageError(`flag ${arg} needs a value`);
      const value = argv[++i];
      if (spec[name].repeat) (flags[name] ||= []).push(value);
      else flags[name] = value;
    } else {
      positionals.push(arg);
    }
  }
  return { flags, positionals };
}

function loadZones(files) {
  const zones = [];
  for (const file of files) {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (err) {
      throw new UsageError(`cannot read zone file ${file}: ${err.message}`);
    }
    try {
      zones.push(parseZone(text));
    } catch (err) {
      if (err instanceof ZoneError) {
        throw new UsageError(`invalid zone file ${file}:\n${err.message}`);
      }
      throw err;
    }
  }
  return zones;
}

function formatRdata(type, rdata) {
  switch (type) {
    case TYPES.MX:
      return `${rdata.preference} ${rdata.exchange}`;
    case TYPES.SOA:
      return `${rdata.mname} ${rdata.rname} ${rdata.serial} ${rdata.refresh} ${rdata.retry} ${rdata.expire} ${rdata.minimum}`;
    case TYPES.TXT:
      return rdata.map((s) => `"${s}"`).join(' ');
    default:
      return String(rdata);
  }
}

function formatRecord(rr) {
  return `${rr.name} ${rr.ttl} IN ${typeName(rr.type)} ${formatRdata(rr.type, rr.rdata)}`;
}

async function cmdServe(argv, io) {
  const { flags } = parseFlags(argv, { zone: { repeat: true }, host: {}, port: {}, log: {} });
  const zoneFiles = flags.zone || [];
  if (zoneFiles.length === 0) throw new UsageError('serve needs at least one --zone <file>');
  const zones = loadZones(zoneFiles);
  const host = flags.host || '127.0.0.1';
  const port = Number(flags.port || 5353);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new UsageError(`bad port: ${flags.port}`);
  }
  let logStream = null;
  if (flags.log) logStream = fs.createWriteStream(flags.log, { flags: 'a' });
  const server = createServer(zones, {
    onQuery: (entry) => {
      if (logStream) logStream.write(`${JSON.stringify(entry)}\n`);
    },
    onError: (err) => io.stderr(`server error: ${err.message}\n`),
  });
  await server.start(host, port);
  io.stdout(`DnsLite serving ${zones.length} zone(s) (${zones.map((z) => z.origin).join(', ')}) on ${host}:${port}\n`);
  io.stdout('Press Ctrl+C to stop.\n');
  await new Promise((resolve) => {
    const shutdown = async () => {
      await server.stop();
      if (logStream) logStream.end();
      resolve();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

async function cmdDig(argv, io) {
  const { flags, positionals } = parseFlags(argv, { port: {}, timeout: {} });
  let server = '127.0.0.1';
  let name;
  let type = 'A';
  for (const arg of positionals) {
    if (arg.startsWith('@')) server = arg.slice(1);
    else if (!name) name = arg;
    else if (!type || type === 'A') type = arg;
    else throw new UsageError(`unexpected argument: ${arg}`);
  }
  if (!name) throw new UsageError('dig needs a name: dnslite dig [@server] <name> [type]');
  let typeCodeValue;
  try {
    typeCodeValue = typeCode(type);
  } catch {
    throw new UsageError(`unknown record type: ${type}`);
  }
  const port = Number(flags.port || 53);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new UsageError(`bad port: ${flags.port}`);
  }
  const timeoutMs = Number(flags.timeout || 2000);
  const id = Math.floor(Math.random() * 0xffff);
  const packet = encodeMessage({
    id, qr: false, opcode: 0, rd: true,
    questions: [{ name: normalizeName(name), type: typeCodeValue, class: 1 }],
    answers: [], authority: [], additional: [],
  });
  const startedAt = Date.now();
  const client = dgram.createSocket('udp4');
  let reply;
  try {
    reply = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out')), timeoutMs);
      client.once('message', (msg) => { clearTimeout(timer); resolve(msg); });
      client.once('error', (err) => { clearTimeout(timer); reject(err); });
      client.send(packet, port, server, (err) => { if (err) { clearTimeout(timer); reject(err); } });
    });
  } finally {
    client.close();
  }
  const response = decodeMessage(reply);
  const q = response.questions[0];
  io.stdout('\n;; QUESTION SECTION:\n');
  io.stdout(`;${q.name} IN ${typeName(q.type)}\n`);
  if (response.answers.length) {
    io.stdout('\n;; ANSWER SECTION:\n');
    for (const rr of response.answers) io.stdout(`${formatRecord(rr)}\n`);
  }
  if (response.authority.length) {
    io.stdout('\n;; AUTHORITY SECTION:\n');
    for (const rr of response.authority) io.stdout(`${formatRecord(rr)}\n`);
  }
  io.stdout(`\n;; Query time: ${Date.now() - startedAt} ms\n`);
  io.stdout(`;; SERVER: ${server}#${port}\n`);
  io.stdout(`;; MSG SIZE rcvd: ${reply.length}\n`);
  if (response.rcode !== RCODES.NOERROR) {
    io.stdout(`;; status: ${RCODE_NAMES[response.rcode] || response.rcode}\n`);
    return 1;
  }
  return 0;
}

function cmdCheck(argv, io) {
  const { positionals } = parseFlags(argv, {});
  if (positionals.length !== 1) throw new UsageError('check needs exactly one zone file: dnslite check <zone-file>');
  const file = positionals[0];
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    io.stderr(`cannot read ${file}: ${err.message}\n`);
    return 1;
  }
  try {
    const zone = parseZone(text);
    const soa = zone.soa();
    io.stdout(`OK ${path.basename(file)}: origin ${zone.origin}, ${zone.recordCount()} records, ${zone.nameCount()} names, SOA serial ${soa.rdata.serial}\n`);
    return 0;
  } catch (err) {
    if (err instanceof ZoneError) {
      io.stderr(`${path.basename(file)}: ${err.errors.length} error(s):\n`);
      for (const e of err.errors) io.stderr(`  line ${e.line}: ${e.message}\n`);
      return 1;
    }
    throw err;
  }
}

async function run(argv, io = { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s) }) {
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case 'serve':
        return await cmdServe(rest, io);
      case 'dig':
        return await cmdDig(rest, io);
      case 'check':
        return cmdCheck(rest, io);
      case '--help':
      case '-h':
      case 'help':
        io.stdout(USAGE);
        return 0;
      case '--version':
      case '-v':
        io.stdout(`dnslite ${VERSION}\n`);
        return 0;
      case undefined:
        io.stdout(USAGE);
        return 2;
      default:
        throw new UsageError(`unknown command: ${command}`);
    }
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr(`error: ${err.message}\n\n${USAGE}`);
      return 2;
    }
    throw err;
  }
}

function main(argv) {
  run(argv).then((code) => { process.exitCode = code; }).catch((err) => {
    process.stderr.write(`fatal: ${err.stack || err.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { run, main, USAGE, formatRecord, formatRdata };
