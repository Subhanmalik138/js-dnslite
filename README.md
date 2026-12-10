# DnsLite — Authoritative DNS Server in Node.js

A zero-dependency authoritative DNS server: it reads zone files, answers
queries over UDP and TCP, and ships a small `dig` client so you can query it
without installing anything else. Built to show how DNS actually works on
the wire — every byte of the protocol is hand-rolled, no DNS library in
sight.

## Quick start

```bash
# Serve the bundled example zone on 127.0.0.1:5353
node cli/dnslite serve --zone examples/example.com.zone --port 5353

# In another terminal, ask it questions
node cli/dnslite dig @127.0.0.1 www.example.com. A --port 5353
node cli/dnslite dig @127.0.0.1 example.com. MX --port 5353
node cli/dnslite dig @127.0.0.1 blog.example.com. A --port 5353

# Validate a zone file before serving it
node cli/dnslite check examples/example.com.zone
# OK example.com.zone: origin example.com., 17 records, 8 names, SOA serial 2026121001
```

Port 53 is the DNS default, but binding it needs privileges on most
systems, so the examples use 5353. Run as root (or with `setcap`) to serve
on 53.

## What it does

- **RFC 1035 wire codec** (`src/codec.js`) — message encode/decode,
  compression-pointer decoding with a jump cap so a hostile packet cannot
  loop the server, A / AAAA / NS / CNAME / SOA / MX / TXT records.
- **Zone files** (`src/zone.js`) — `$ORIGIN`, `$TTL`, multi-line `(...)`
  records, comments, quoted TXT strings, relative names, `@`, omitted
  owners, TTL suffixes (`30m`, `2h`), plus structural validation (SOA at
  the apex, no CNAME sharing a name with other records).
- **Authoritative resolver** (`src/resolver.js`) — exact matches, CNAME
  chains (loop-safe, 8-hop cap), wildcards, `ANY`, NODATA vs NXDOMAIN
  with the SOA in the authority section, and A/AAAA glue for NS/MX/SOA
  targets. Names outside every loaded zone get REFUSED.
- **UDP + TCP server** (`src/server.js`) — UDP answers over 512 bytes are
  truncated with the TC flag set so clients retry over TCP; malformed
  packets get FORMERR when the query id is still readable; every query is
  counted and can be logged as JSONL (`--log queries.jsonl`).
- **CLI** (`src/cli.js`, `cli/dnslite`) — `serve`, `dig`, `check`,
  `--help`, `--version`.

## Zone file format

```zone
$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. ( 2026121001 7200 3600 1209600 3600 )
@   IN NS ns1.example.com.
@   IN A 192.0.2.10
@   IN MX 10 mail.example.com.
www IN A 192.0.2.10
blog IN CNAME www.example.com.
*   IN A 192.0.2.99
```

See `examples/example.com.zone` for a complete, commented zone. Multiple
`--zone` flags load multiple zones; the longest matching origin wins.

## Design decisions

1. **Zero dependencies, Node built-ins only.** DNS is a small, well-specified
   protocol — `dgram`, `net`, and `Buffer` are all it takes, and there is
   nothing to install, audit, or break.
2. **Encode without compression, decode with it.** The server never emits
   compression pointers (simpler, always correct), but it fully decodes
   them, because real clients send them. A 10-jump cap bounds hostile
   packets.
3. **Correct negative answers matter as much as positive ones.** NXDOMAIN
   vs NODATA, the SOA in the authority section, and the SOA minimum as the
   negative-cache TTL are all implemented, not stubbed — that is where
   most toy servers are wrong.
4. **Truncate, don't fragment.** UDP answers over 512 bytes set TC and drop
   the sections; TCP serves the full answer. That is the RFC 1035
   behaviour and it keeps the UDP path simple and safe.
5. **Tests that can run anywhere.** Codec, zone, and resolver tests are
   pure and fast. The two live-socket tests are gated behind `DNS_LIVE=1`
   because sandboxed CI often blocks loopback UDP — the in-process
   packet handlers cover the same paths ungated.

## Tests

```bash
npm test            # 52 tests (codec, zone, resolver, server, CLI)
DNS_LIVE=1 npm test # also runs the two live UDP/TCP round-trip tests
```

## Project structure

```
cli/dnslite            CLI entry point
src/
  codec.js             RFC 1035 wire codec (encode/decode, IPv6, RDATA)
  zone.js              Zone file parser + in-memory zone store
  resolver.js          Authoritative resolution (CNAME, wildcard, glue)
  server.js            UDP + TCP server, truncation, query logging
  cli.js               serve / dig / check commands
  index.js             Public API (require('dnslite'))
examples/
  example.com.zone     Complete example zone (SOA, NS, MX, CNAME, wildcard)
tests/                 node:test suites, one per module
```

## Limitations

- Authoritative only: no recursion, no forwarding, no cache. It answers
  from its own zones and refuses everything else.
- IN class only, and no DNSSEC — signatures and validation are out of
  scope for this implementation.
- One process, one event loop: fine for learning and local tooling, not a
  replacement for BIND or NSD in production.

## Requirements

Node.js 18 or newer. No dependencies to install.
