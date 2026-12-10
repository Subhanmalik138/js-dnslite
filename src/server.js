'use strict';

/**
 * Authoritative DNS server: UDP (RFC 1035) + TCP (RFC 1035 §4.2.2).
 *
 * UDP answers larger than 512 bytes are truncated with the TC flag set,
 * so the client retries over TCP. Malformed packets get a FORMERR reply
 * when the query id can still be read; undecodable garbage is dropped.
 * Every answered query is reported through `options.onQuery` and counted
 * in `server.stats` — the CLI wires that hook up to JSONL logging.
 */

const dgram = require('node:dgram');
const net = require('node:net');
const { RCODES, DnsError, encodeMessage, decodeMessage } = require('./codec');
const { buildResponse } = require('./resolver');

const UDP_MAX_SIZE = 512;

/** Decode one request packet and build the wire-format response. */
function handleQueryPacket(zones, packet) {
  let request;
  try {
    request = decodeMessage(packet);
  } catch (err) {
    if (!(err instanceof DnsError)) throw err;
    // FORMERR if we can still read the 16-bit id, otherwise drop silently.
    if (packet.length >= 2) {
      return encodeMessage({
        id: packet.readUInt16BE(0), qr: true, opcode: 0, aa: false, tc: false,
        rd: false, ra: false, rcode: RCODES.FORMERR,
        questions: [], answers: [], authority: [], additional: [],
      });
    }
    return null;
  }
  const response = buildResponse(request, zones);
  let wire = encodeMessage(response);
  if (wire.length > UDP_MAX_SIZE) {
    // Truncate: header + question only, TC set. The client retries on TCP.
    response.tc = true;
    response.answers = [];
    response.authority = [];
    response.additional = [];
    wire = encodeMessage(response);
  }
  return wire;
}

/** Same, but without the UDP size cap (TCP has no 512-byte limit). */
function handleTcpQueryPacket(zones, packet) {
  let request;
  try {
    request = decodeMessage(packet);
  } catch (err) {
    if (!(err instanceof DnsError)) throw err;
    if (packet.length >= 2) {
      return encodeMessage({
        id: packet.readUInt16BE(0), qr: true, opcode: 0, aa: false, tc: false,
        rd: false, ra: false, rcode: RCODES.FORMERR,
        questions: [], answers: [], authority: [], additional: [],
      });
    }
    return null;
  }
  return encodeMessage(buildResponse(request, zones));
}

function createServer(zones, options = {}) {
  const onQuery = options.onQuery || (() => {});
  const stats = { startedAt: null, udpQueries: 0, tcpQueries: 0, errors: 0 };
  let udp = null;
  let tcp = null;

  function report(transport, remote, request, response, startedAt) {
    const q = request.questions && request.questions[0];
    onQuery({
      at: new Date().toISOString(),
      transport,
      remote,
      id: request.id,
      question: q ? `${q.name} ${q.type}` : null,
      rcode: response.rcode,
      answers: response.answers.length,
      durationMs: Date.now() - startedAt,
    });
  }

  function answerUdp(msg, rinfo) {
    const startedAt = Date.now();
    stats.udpQueries += 1;
    let request;
    let response;
    try {
      request = decodeMessage(msg);
    } catch {
      stats.errors += 1;
      const wire = handleQueryPacket(zones, msg);
      if (wire) udp.send(wire, rinfo.port, rinfo.address);
      return;
    }
    try {
      response = buildResponse(request, zones);
    } catch {
      stats.errors += 1;
      response = { ...request, qr: true, aa: false, rcode: RCODES.SERVFAIL, answers: [], authority: [], additional: [] };
    }
    let wire = encodeMessage(response);
    if (wire.length > UDP_MAX_SIZE) {
      response.tc = true;
      response.answers = [];
      response.authority = [];
      response.additional = [];
      wire = encodeMessage(response);
    }
    udp.send(wire, rinfo.port, rinfo.address);
    report('udp', `${rinfo.address}:${rinfo.port}`, request, response, startedAt);
  }

  function answerTcp(socket, packet) {
    const startedAt = Date.now();
    stats.tcpQueries += 1;
    const wire = handleTcpQueryPacket(zones, packet);
    if (!wire) return;
    const framed = Buffer.alloc(2 + wire.length);
    framed.writeUInt16BE(wire.length, 0);
    wire.copy(framed, 2);
    socket.write(framed);
    try {
      const request = decodeMessage(packet);
      const response = buildResponse(request, zones);
      report('tcp', `${socket.remoteAddress}:${socket.remotePort}`, request, response, startedAt);
    } catch {
      stats.errors += 1;
    }
  }

  const server = {
    stats,
    get listening() {
      return Boolean(udp) || Boolean(tcp);
    },
    /** Port the server bound to (same for UDP and TCP). */
    get port() {
      if (udp) return udp.address().port;
      if (tcp) return tcp.address().port;
      return null;
    },

    start(host = '127.0.0.1', port = 5353) {
      return new Promise((resolve, reject) => {
        stats.startedAt = new Date().toISOString();
        udp = dgram.createSocket('udp4');
        udp.on('message', answerUdp);
        udp.on('error', (err) => { stats.errors += 1; if (options.onError) options.onError(err); });
        tcp = net.createServer((socket) => {
          let buffer = Buffer.alloc(0);
          socket.on('data', (chunk) => {
            buffer = Buffer.concat([buffer, chunk]);
            for (;;) {
              if (buffer.length < 2) break;
              const length = buffer.readUInt16BE(0);
              if (buffer.length < 2 + length) break;
              const packet = buffer.subarray(2, 2 + length);
              buffer = buffer.subarray(2 + length);
              answerTcp(socket, packet);
            }
          });
          socket.on('error', () => { /* client went away; nothing to do */ });
        });
        tcp.on('error', (err) => { stats.errors += 1; if (options.onError) options.onError(err); });
        let pending = 2;
        let failed = null;
        const done = (err) => {
          if (err && !failed) failed = err;
          if (--pending === 0) (failed ? reject(failed) : resolve(server));
        };
        udp.bind(port, host, done);
        tcp.listen(port, host, done);
      });
    },

    stop() {
      return new Promise((resolve) => {
        let pending = 0;
        const done = () => { if (--pending === 0) resolve(); };
        if (udp) { pending += 1; udp.close(done); udp = null; }
        if (tcp) { pending += 1; tcp.close(done); tcp = null; }
        if (pending === 0) resolve();
      });
    },
  };
  return server;
}

module.exports = { createServer, handleQueryPacket, handleTcpQueryPacket, UDP_MAX_SIZE };
