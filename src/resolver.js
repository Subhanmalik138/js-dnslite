'use strict';

/**
 * Authoritative query resolution over one or more loaded zones.
 *
 * Behaviour, in the order a real authoritative server applies it:
 *   1. No zone covers the name          -> REFUSED
 *   2. Exact type match                 -> answers
 *   3. CNAME at the name                -> chase the chain (max 8 hops),
 *                                          answers carry every hop
 *   4. Wildcard match (*.zone)          -> answers, owner rewritten to
 *                                          the queried name
 *   5. Name exists, type does not       -> NODATA (NOERROR + SOA)
 *   6. Name does not exist              -> NXDOMAIN + SOA
 * Negative answers carry the zone SOA in the authority section.
 * MX/NS/SOA answers get in-zone A/AAAA glue in the additional section.
 */

const { TYPES, CLASS_IN, RCODES, normalizeName } = require('./codec');

const MAX_CNAME_HOPS = 8;

/** Longest-suffix zone match: the zone whose origin the name sits under. */
function findZone(zones, qname) {
  const name = normalizeName(qname);
  let best = null;
  for (const zone of zones) {
    if (name === zone.origin || name.endsWith(`.${zone.origin}`)) {
      if (!best || zone.origin.length > best.origin.length) best = zone;
    }
  }
  return best;
}

/** A/AAAA glue records for a target name that lives inside `zone`. */
function glueFor(zone, targetName) {
  const out = [];
  for (const type of [TYPES.A, TYPES.AAAA]) {
    out.push(...zone.lookupType(targetName, type));
  }
  return out;
}

function rr(name, type, ttl, rdata) {
  return { name, type, class: CLASS_IN, ttl, rdata };
}

/**
 * Resolve one (name, type) against a single zone.
 * Returns { rcode, answers, authority } — additional glue is added by
 * the caller, which knows the full answer set.
 */
function resolveInZone(zone, qname, qtype) {
  const name = normalizeName(qname);
  const soa = zone.soa();
  const negative = (rcode) => ({
    rcode,
    answers: [],
    authority: soa ? [rr(zone.origin, TYPES.SOA, soa.rdata.minimum, soa.rdata)] : [],
  });

  // CNAME chasing loop: follow the chain, collecting every hop.
  const answers = [];
  let current = name;
  const seen = new Set();
  for (let hop = 0; hop <= MAX_CNAME_HOPS; hop += 1) {
    if (seen.has(current)) break; // loop: return what we have
    seen.add(current);

    const atName = zone.lookup(current);
    if (atName.length === 0) {
      // No exact records: try a wildcard at this level.
      if (hop === 0) {
        const wild = zone.wildcardFor(current);
        if (wild) {
          for (const wrr of wild.records) {
            if (qtype === TYPES.ANY || wrr.type === qtype) {
              answers.push(rr(current, wrr.type, wrr.ttl, wrr.rdata));
            }
          }
          if (answers.length) return { rcode: RCODES.NOERROR, answers, authority: [] };
          return negative(RCODES.NOERROR); // wildcard exists, type does not
        }
      }
      return negative(RCODES.NXDOMAIN);
    }

    if (qtype === TYPES.ANY) {
      return { rcode: RCODES.NOERROR, answers: [...atName], authority: [] };
    }
    const direct = atName.filter((r) => r.type === qtype);
    if (direct.length) {
      answers.push(...direct);
      return { rcode: RCODES.NOERROR, answers, authority: [] };
    }
    const cname = atName.find((r) => r.type === TYPES.CNAME);
    if (cname) {
      answers.push(cname);
      current = cname.rdata;
      continue;
    }
    // Name exists, type does not.
    return { rcode: RCODES.NOERROR, answers, authority: soa ? [rr(zone.origin, TYPES.SOA, soa.rdata.minimum, soa.rdata)] : [] };
  }
  // CNAME chain exhausted (loop or > 8 hops): partial answers, no error.
  return { rcode: RCODES.NOERROR, answers, authority: [] };
}

/** Add in-zone A/AAAA glue for NS/MX/SOA targets in the answers. */
function addGlue(zone, answers) {
  const additional = [];
  const seen = new Set();
  for (const answer of answers) {
    let target = null;
    if (answer.type === TYPES.NS) target = answer.rdata;
    else if (answer.type === TYPES.MX) target = answer.rdata.exchange;
    else if (answer.type === TYPES.SOA) target = answer.rdata.mname;
    if (!target) continue;
    for (const glue of glueFor(zone, target)) {
      const key = `${glue.name}|${glue.type}|${JSON.stringify(glue.rdata)}`;
      if (!seen.has(key)) {
        seen.add(key);
        additional.push(glue);
      }
    }
  }
  return additional;
}

/** Resolve one question against the loaded zones. */
function resolve(zones, qname, qtype, qclass = CLASS_IN) {
  if (qclass !== CLASS_IN) return { rcode: RCODES.NOTIMP, answers: [], authority: [], additional: [] };
  const zone = findZone(zones, qname);
  if (!zone) return { rcode: RCODES.REFUSED, answers: [], authority: [], additional: [] };
  const result = resolveInZone(zone, qname, qtype);
  return { ...result, additional: addGlue(zone, result.answers) };
}

/**
 * Answer a decoded DNS request message, returning a response message.
 * Only the first question is answered, per authoritative-server practice.
 */
function buildResponse(request, zones) {
  const base = {
    id: request.id, qr: true, opcode: request.opcode || 0,
    aa: true, tc: false, rd: Boolean(request.rd), ra: false,
    rcode: RCODES.NOERROR,
    questions: request.questions || [], answers: [], authority: [], additional: [],
  };
  if (!request.questions || request.questions.length === 0) {
    base.rcode = RCODES.FORMERR;
    base.aa = false;
    return base;
  }
  if ((request.opcode || 0) !== 0) {
    base.rcode = RCODES.NOTIMP;
    base.aa = false;
    return base;
  }
  const q = request.questions[0];
  const result = resolve(zones, q.name, q.type, q.class);
  base.rcode = result.rcode;
  base.answers = result.answers;
  base.authority = result.authority;
  base.additional = result.additional;
  return base;
}

module.exports = { findZone, resolveInZone, resolve, buildResponse, MAX_CNAME_HOPS };
