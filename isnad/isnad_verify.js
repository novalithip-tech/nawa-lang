#!/usr/bin/env node
// ISNAD verifier v0.7, independent JavaScript implementation (Node >= 18).
// Written from SPEC_AR.md sections 3 to 5 (rules isnad-rules/0.7, format
// isnad-handoff/0.4). No dependencies. Never calls a language model.
//
//   node isnad_verify.js HANDOFF.md [--anchor TRUST_ANCHOR.md] [--json]
//   node isnad_verify.js --bundle bundle.json --as-of 2026-11-13T00:00:00Z
'use strict';
const crypto = require('crypto');
const fs = require('fs');

const FORMAT = 'isnad-handoff/0.4';
const RULES_VERSION = 'isnad-rules/0.7';
const ROLE_GRADE = { user: 'A1', user_file: 'A2', tool: 'B', assistant: 'C', assistant_file: 'C' };
const GRADE_RANK = { A1: 0, A2: 1, B: 2, C: 3 };
const EVENT_TYPES = new Set(['EVIDENCE', 'POLICY', 'CLAIM', 'SUPERSEDE', 'RETRACT', 'PROMOTE', 'CONSTRAINT', 'EXTRACTION']);
const FACT_KINDS = new Set(['fact', 'decision', 'requirement']);
const WILL_KINDS = new Set(['decision', 'requirement']);
const SOFT_KINDS = new Set(['inference', 'hypothesis', 'proposal']);
const KINDS = new Set([...FACT_KINDS, ...SOFT_KINDS, 'reported']);
const USABLE = new Set(['ACTIVE', 'DOWNGRADED']);
const ZERO = '0'.repeat(64);
const KEY_MAX = 200;
const VALUE_MAX = 4000;
const TIME_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const STOPWORDS = new Set(`
a an and are as at be been but by can could did do does for from had has have he her
his i if in into is it its may me might must my no not of on or our she should so than
that the their them then they this to up us was we were will with would yes you your
في من على إلى الى عن مع هذا هذه ذلك تلك هو هي هم هن انا أنا انت أنت نحن ما لا لم لن
قد كان كانت يكون ثم او أو ان أن إن كل بعض التي الذي الذين هل نعم بل لكن حتى عند
`.split(/\s+/).filter(Boolean));
const WS = /[ \t\n\r\f\v\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
// Word characters pinned to Unicode 15.1.0 (categories L, N, M); see isnad_verify.py.
const UNICODE_PIN = '15.1.0';
const WORD_TABLE = '1c.9,7.p,6.p,1b.0,7.1,1.0,3.1,1.2,1.m,1.u,1.cp,4.b,e.4,7.0,1.0,h.38,1.1,2.3,1.0,6.0,1.2,1.0,1.j,1.2a,1.3u,1.4s,1.11,2.0,6.14,8.18,1.0,1.1,1.1,1.0,8.q,4.3,t.a,5.21,4.2t,1.7,2.9,1.i,2.0,g.1m,2.2s,e.1h,4.0,2.0,2.19,i.r,4.a,5.n,1.5,9.21,1.3k,2.9,1.i,1.7,2.1,2.l,1.6,1.0,3.3,2.8,2.1,2.3,8.0,4.1,1.4,2.b,2.5,2.0,1.0,2.2,1.5,4.1,2.l,1.6,1.1,1.1,1.1,2.0,1.4,4.1,2.2,3.0,7.3,1.0,7.f,b.2,1.8,1.2,1.l,1.6,1.1,1.4,2.9,1.2,1.2,2.0,f.3,2.9,9.6,1.2,1.7,2.1,2.l,1.6,1.1,1.4,2.8,2.1,2.2,7.2,4.1,1.4,2.9,1.6,a.1,1.5,3.2,1.3,3.1,1.0,1.1,3.1,3.2,3.b,4.4,3.2,1.3,2.0,6.0,e.c,d.c,1.2,1.m,1.f,2.8,1.2,1.3,7.1,1.2,2.0,2.3,2.9,8.6,1.3,1.7,1.2,1.m,1.9,1.4,2.8,1.2,1.3,7.1,6.1,1.3,2.9,1.2,c.c,1.2,1.1e,1.2,1.4,5.f,2.i,1.5,1.2,1.h,3.n,1.8,1.0,2.6,3.0,4.5,1.0,1.7,6.9,2.1,d.1l,5.e,1.9,13.1,1.0,1.4,1.n,1.0,1.m,2.4,1.0,1.6,1.9,2.3,w.0,n.1,6.j,1.0,1.0,1.0,4.9,1.z,4.j,1.h,1.z,9.0,1l.21,6.25,2.11,1.0,5.0,2.16,1.98,1.3,2.6,1.0,1.3,2.14,1.3,2.w,1.3,2.6,1.0,1.3,2.e,1.1k,1.3,2.1u,2.2,9.j,3.f,g.2d,2.5,3.h7,2.g,1.p,5.22,3.a,7.l,9.l,b.j,c.c,1.2,1.1,c.2b,3.0,4.1,2.9,6.9,h.2,1.a,6.2g,7.16,5.1x,a.u,1.b,4.b,a.13,2.4,b.17,4.p,6.a,11.r,4.1q,1.s,2.a,6.9,d.0,8.u,1d.24,3.9,h.8,c.37,c.1j,8.9,3.1c,2.8,7.16,2.2,g.2,1.12,5.et,2.5,2.11,2.5,2.7,1.0,1.0,1.0,1.u,2.1g,1.6,1.0,3.2,1.6,3.3,2.5,4.c,5.2,1.6,37.1,2.5,5.a,6.c,1f.w,h.0,4.0,2.9,1.0,3.4,6.0,1.0,1.0,1.3,1.a,2.3,5.4,4.0,1.1l,k6.1n,26.l,hi.t,vg.6c,6.8,9.0,2.11,1.0,5.0,2.1j,7.0,f.n,9.6,1.6,1.6,1.6,1.6,1.6,1.6,1.6,1.v,1b.0,d1.2,p.e,1.4,2.4,4.2d,2.1,2.2,1.2h,1.3,5.16,1.2l,3.3,a.v,1c.f,w.9,u.7,1.e,w.9,13.e,8w.533,1s.h3g,1v.19,2.7g,3.r,k.1e,1.9,1.36,11.8,2.2u,2.1r,5.1,1.0,1.4,o.1h,4.0,3.5,a.1f,c.1x,a.9,6.n,3.0,1.1c,2.z,c.s,3.1s,e.a,6.u,1.1i,9.d,2.9,6.m,3.20,o.2,2.f,2.4,a.5,2.5,2.5,9.6,1.6,1.16,1.d,6.3e,1.1,2.9,6.8mb,c.m,4.1c,6is.a5,2.2x,12.6,c.4,5.b,1.c,1.4,1.0,1.1,1.1,1.2z,x.a2,i.1r,2.1h,14.b,4.f,g.f,1s.4,1.3q,j.9,7.p,6.p,b.2g,3.5,2.5,2.5,2.2,z.b,1.p,1.i,1.1,1.e,2.d,y.3e,c.18,c.1k,h.1,35.0,3m.s,3.1c,f.r,4.z,9.t,5.16,5.t,2.z,4.7,1.4,16.4d,2.9,6.z,4.z,4.13,8.1f,c.a,1.e,1.6,1.1,1.a,1.e,1.6,1.1,1v.8m,9.l,a.7,o.5,1.15,1.8,1x.5,2.0,1.17,1.1,3.0,2.m,2.u,2.11,8.8,1c.i,1.1,5.w,4.p,1y.1j,4.j,2.1d,1.1,5.7,1.2,1.s,2.2,4.9,n.u,1.v,w.7,1.t,4.4,g.1h,a.l,2.q,5.p,n.6,28.20,1j.1e,d.1e,7.19,8.9,86.u,1.15,1.1,3.1,23.16,8.10,r.l,16.r,k.m,9.1y,b.z,9.1n,7.0,d.o,7.9,6.1g,1.9,4.3,8.z,2.0,9.1w,4.3,1.c,1.0,4.j,b.h,1.10,6.3,1q.6,1.0,1.3,1.e,1.9,7.1m,5.9,6.3,1.7,2.1,2.l,1.6,1.1,1.4,1.9,2.1,2.2,2.0,6.0,5.6,2.6,3.4,3v.22,5.9,4.3,u.1x,1.0,8.9,4m.1h,2.8,n.5,y.1s,3.0,b.9,12.1k,7.9,1i.q,2.e,4.b,4.6,55.1m,2t.2a,c.7,2.0,2.7,1.1,1.t,1.1,2.8,c.9,1y.7,2.19,2.7,1.1,r.1q,8.0,8.21,3.0,i.20,7b.8,1.18,1.8,f.s,5.t,2.l,1.d,21.6,1.1,1.17,3.0,1.1,1.8,8.9,6.5,1.1,1.10,1.1,1.5,7.9,8m.m,9.g,1.14,3.4,d.9,2e.0,f.k,17.pl,2u.32,h.5f,218.2o,f.tr,g.l,33e.g6,6nt.fs,7.u,1.9,6.26,1.9,6.t,2.4,b.1i,9.3,c.9,1.6,1.k,5.i,j4.2e,2x.22,4.1k,7.g,1s.1,1.1,b.1,e.4qf,8.yd,16.8,6w7.3,1.6,1.1,1.82,f.0,t.2,2.0,e.3,8.az,1s4.2y,5.c,3.8,7.9,3.1,3mp.19,2.m,f2.4,3.5,8.7,2.6,u.3,44.2,3f.j,c.j,30.o,3r.2c,1.1y,1.1,2.0,2.1,2.3,1.b,1.0,1.6,1.1s,1.3,2.7,1.6,1.r,1.3,1.4,1.0,3.6,1.9f,2.o,1.o,1.u,1.o,1.u,1.o,1.u,1.o,1.u,1.o,1.7,2.1d,e8.1i,4.1d,8.0,e.0,m.4,1.e,uo.u,6.5,5x.6,1.g,2.6,1.1,1.4,5.1p,x.0,34.18,3.d,2.9,4.0,8x.u,h.1l,d2.15,km.6,1.3,1.1,1.e,1.5g,2.f,15.23,4.9,lz.1m,1.2,1.3,24.18,1.e,5e.3,1.q,1.1,1.0,2.0,1.9,1.3,1.0,1.0,6.0,4.0,1.0,1.0,1.2,1.1,1.0,2.0,1.0,1.0,1.0,1.0,1.1,1.0,2.3,1.6,1.3,1.3,1.0,1.9,1.g,5.2,1.4,1.g,g4.c,25f.9,sm.wyn,w.37d,6.65,2.4g1,e.5rk,f.h9,1wi.f1,15u.3t6,5.38f,f9e8.6n';
const WORD_RANGES = (() => {
  const out = []; let pos = 0;
  for (const part of WORD_TABLE.split(',')) {
    const [gap, len] = part.split('.');
    const start = pos + parseInt(gap, 36), end = start + parseInt(len, 36);
    out.push([start, end]); pos = end + 1;
  }
  return out;
})();
function isWordCodePoint(cp) {
  let lo = 0, hi = WORD_RANGES.length - 1, idx = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (WORD_RANGES[mid][0] <= cp) { idx = mid; lo = mid + 1; } else hi = mid - 1; }
  return idx >= 0 && cp <= WORD_RANGES[idx][1];
}
const WORD_CH = { test: ch => isWordCodePoint(ch.codePointAt(0)) };
const PROCLITICS = new Set(['و', 'ف', 'ب', 'ل', 'ك']);

// ------------------------------------------------------------ primitives
function cmpCodepoints(a, b) {
  const A = Array.from(a), B = Array.from(b);
  const n = Math.min(A.length, B.length);
  for (let i = 0; i < n; i++) {
    const x = A[i].codePointAt(0), y = B[i].codePointAt(0);
    if (x !== y) return x < y ? -1 : 1;
  }
  return A.length - B.length;
}
const cpLen = s => Array.from(s).length;

function canon(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new Error('non-integer numbers are not canonical');
    return String(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  const keys = Object.keys(v).sort(cmpCodepoints);
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
}

const sha = s => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
const hashObj = o => sha(canon(o));
const normRaw = t => (t || '').normalize('NFC').replace(WS, ' ').replace(/^ +| +$/g, '');
// Pure, so repeated evidence texts are cached (K3). Bounded: cleared at 8192 entries.
const NORM_CACHE = new Map();
const norm = t => {
  if (typeof t !== 'string') return normRaw(t);
  let r = NORM_CACHE.get(t);
  if (r === undefined) { if (NORM_CACHE.size >= 8192) NORM_CACHE.clear(); r = normRaw(t); NORM_CACHE.set(t, r); }
  return r;
};
const without = (o, key) => { const r = {}; for (const k of Object.keys(o)) if (k !== key) r[k] = o[k]; return r; };
const eventId = e => hashObj(without(e, 'id'));
const hexSort = a => [...a].sort();
const isObj = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function merkleRoot(leaves) {
  if (leaves.length === 0) return sha('');
  const H = buf => crypto.createHash('sha256').update(buf).digest();
  const mth = items => {
    if (items.length === 1) return H(Buffer.concat([Buffer.from([0]), Buffer.from(items[0], 'hex')]));
    let k = 1;
    while (k * 2 < items.length) k *= 2;
    return H(Buffer.concat([Buffer.from([1]), mth(items.slice(0, k)), mth(items.slice(k))]));
  };
  return mth(leaves).toString('hex');
}

const isWordCp = cp => cp !== undefined && WORD_CH.test(String.fromCodePoint(cp));
function words(text) {
  const out = []; let cur = '';
  for (const ch of text) {
    if (WORD_CH.test(ch)) cur += ch;
    else if (cur) { out.push(cur); cur = ''; }
  }
  if (cur) out.push(cur);
  return out;
}
function isStopword(w) {
  const l = w.toLowerCase(), a = Array.from(l);
  return STOPWORDS.has(l) || (a.length > 2 && PROCLITICS.has(a[0]) && STOPWORDS.has(a.slice(1).join('')));
}
function cpBefore(t, i) {           // code point that ends at code-unit index i
  if (i <= 0) return undefined;
  const c = t.charCodeAt(i - 1);
  if (c >= 0xdc00 && c <= 0xdfff && i >= 2) return t.codePointAt(i - 2);
  return t.codePointAt(i - 1);
}
function quoteSpan(quote, text) {
  const q = norm(quote), t = norm(text);
  if (!q || !words(q).some(w => cpLen(w) >= 2 && !isStopword(w))) return null;
  const qa = Array.from(q);
  const qFirst = qa[0].codePointAt(0), qLast = qa[qa.length - 1].codePointAt(0);
  let start = t.indexOf(q);
  while (start >= 0) {
    const end = start + q.length;
    const left = start === 0 || !isWordCp(cpBefore(t, start)) || !isWordCp(qFirst);
    const right = end === t.length || !isWordCp(t.codePointAt(end)) || !isWordCp(qLast);
    if (left && right) return [start, end];
    start = t.indexOf(q, start + 1);
  }
  return null;
}

// ------------------------------------------------------------ schema (R0)
function safeNumbers(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return true;
  if (typeof v === 'number') return Number.isSafeInteger(v);
  if (Array.isArray(v)) return v.every(safeNumbers);
  if (isObj(v)) return Object.values(v).every(safeNumbers);
  return false;
}
const valueOk = safeNumbers;
function keyOk(k) {
  return typeof k === 'string' && k.length > 0 && cpLen(k) <= KEY_MAX && k.normalize('NFC') === k
    && !k.includes(' = ') && Array.from(k).every(ch => (ch >= ' ' && ch <= '~') || WORD_CH.test(ch));
}
const hex = x => typeof x === 'string' && HEX64_RE.test(x);
const refOk = r => isObj(r) && hex(r.occ) && typeof r.quote === 'string' && cpLen(r.quote) <= VALUE_MAX;
const refsOk = rs => Array.isArray(rs) && rs.every(refOk);
const timeOk = t => typeof t === 'string' && TIME_RE.test(t);

function schemaProblem(e) {
  const t = e.type, p = e.payload;
  if (!EVENT_TYPES.has(t) || !isObj(p) || typeof e.actor !== 'string') return 'unknown type, actor or payload';
  if (t === 'EVIDENCE') {
    if (!(hex(p.eid) && has(ROLE_GRADE, p.role) && typeof p.label === 'string')) return 'bad EVIDENCE payload';
  } else if (t === 'POLICY') {
    for (const field of ['cardinality', 'cardinality_suffix']) {
      const card = has(p, field) ? p[field] : {};
      if (!(isObj(card) && Object.entries(card).every(([k, v]) => keyOk(k) && (v === 'single' || v === 'multi')))) return 'bad POLICY payload';
    }
  } else if (t === 'CLAIM') {
    if (!keyOk(p.key)) return 'bad key';
    if (!valueOk(p.value) || p.value === undefined || cpLen(canon(p.value)) > VALUE_MAX) return 'bad value';
    if (typeof p.kind !== 'string' || !has(ROLE_GRADE, p.asserted_by)) return 'bad kind or asserted_by';
    if (!refsOk(p.evidence) || !hex(p.cid)) return 'bad evidence or cid';
    const deps = has(p, 'depends_on') ? p.depends_on : [];
    if (!(Array.isArray(deps) && deps.every(d => refOk(d) && hex(d.cid)))) return 'bad depends_on';
    if (has(p, 'valid_until') && p.valid_until !== null && !(refOk(p.valid_until) && timeOk(p.valid_until.at))) return 'bad valid_until';
    if (has(p, 'extractor') && typeof p.extractor !== 'string') return 'bad extractor';
  } else if (t === 'SUPERSEDE') {
    if (!(hex(p.old) && hex(p.new) && refsOk(p.evidence))) return 'bad SUPERSEDE payload';
  } else if (t === 'RETRACT' || t === 'PROMOTE') {
    if (!(hex(p.cid) && refsOk(p.evidence))) return 'bad ' + t + ' payload';
  } else if (t === 'CONSTRAINT') {
    if (!(typeof p.ctype === 'string' && refsOk(p.evidence))) return 'bad CONSTRAINT payload';
  }
  return null;
}

// ------------------------------------------------------------ integrity
function checkChain(events) {
  let prev = ZERO;
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    let bad = null;
    if (!isObj(e)) bad = 'event is not an object';
    else if (e.seq !== i) bad = 'sequence number out of order';
    else if (e.prev !== prev) bad = 'prev pointer does not match previous event';
    else if (!safeNumbers(e)) bad = 'non-canonical number (id not reproducible across implementations)';
    else if (eventId(e) !== e.id) bad = 'event content does not match its id';
    if (bad) return [events.slice(0, i), [{ code: 'E2_CHAIN_BREAK', at_seq: i, detail: bad }]];
    prev = e.id;
  }
  return [events.slice(), []];
}

// ------------------------------------------------------------ the fold
const better = (g1, g2) => GRADE_RANK[g1] <= GRADE_RANK[g2];
// n occurs in h with no word character on either side; both already normalized.
function occursBounded(n, h) {
  if (!n) return false;
  const na = Array.from(n), nf = na[0].codePointAt(0), nl = na[na.length - 1].codePointAt(0);
  let i = h.indexOf(n);
  while (i >= 0) {
    const j = i + n.length;
    if ((i === 0 || !isWordCp(cpBefore(h, i)) || !isWordCp(nf)) && (j === h.length || !isWordCp(h.codePointAt(j)) || !isWordCp(nl))) return true;
    i = h.indexOf(n, i + 1);
  }
  return false;
}
// rules 0.5: a string value is matched on word boundaries ("8 GB" is not in "128 GB")
function valueLiteral(value, quote) {
  if (typeof value === 'number') return words(norm(quote)).includes(String(value));
  if (typeof value === 'string') return occursBounded(norm(value), norm(quote));
  return false;
}
function valueInQuote(value, quote) {
  if (typeof value === 'boolean' || value === null) return true;
  if (typeof value === 'number' || typeof value === 'string') return valueLiteral(value, quote);
  return true;
}
// rules 0.5: an event that grants authority needs a message whose whole normalized text
// is one closed template, quoted whole (exit review E1 to E5).
const GRANT_TEMPLATES = {
  promote: ['approve {key} = {value}', 'اعتمد {key} = {value}'],
  retract: ['retract {key} = {value}', 'اسحب {key} = {value}'],
  authority: ['delegate {key} to {value}', 'فوض {key} إلى {value}'],
  cardinality: ['set cardinality {key} = {value}', 'اضبط التعدد {key} = {value}'],
  // rules 0.6 (review of 0.5, H1 and H2): replacing a decision or requirement, and a dependency
  supersede: ['replace {key} = {value} with {new}', 'استبدل {key} = {value} بـ {new}'],
  depends: ['{key} depends on {value}', '{key} يعتمد على {value}'],
  // rules 0.7 (review of 0.6, T1 to T3): an A1 claim changes or is suspended only by a template
  requires: ['{key} requires {value}', '{key} يتطلب {value}'],
  cannot_link: ['{key} cannot coexist with {value}', '{key} لا يجتمع مع {value}'],
  valid_until: ['{key} = {value} valid until {new}', '{key} = {value} صالح حتى {new}'],
};
const PLACEHOLDER = /\{key\}|\{value\}|\{new\}/;
const countOcc = (s, piece) => s.split(piece).length - 1;
const sideText = spec => (has(spec, 'value') ? spec.key + ' = ' + templateValue(spec.value) : spec.key);
const templateValue = v => (typeof v === 'string' ? v : canon(v));
const fillTemplate = (tp, key, value, nw) => tp.split(/(\{key\}|\{value\}|\{new\})/).map(p => (p === '{key}' ? key : p === '{value}' ? value : p === '{new}' ? nw : p)).join('');
function grantOk(kind, text, quote, key, value, nw) {
  const t = norm(text);
  if (norm(quote) !== t) return false;
  const vt = templateValue(value);
  const nt = nw === undefined ? '' : templateValue(nw);
  // rules 0.7 (G5): each fixed piece of the template occurs exactly once, so one reading only
  return GRANT_TEMPLATES[kind].some(tp => t === norm(fillTemplate(tp, key, vt, nt))
    && tp.split(PLACEHOLDER).filter(Boolean).every(piece => countOcc(t, piece) === 1));
}
const bestGrade = gs => (gs.length ? gs.reduce((a, b) => (GRADE_RANK[b] < GRADE_RANK[a] ? b : a)) : null);
const gradeSort = gs => [...new Set(gs)].sort((a, b) => GRADE_RANK[a] - GRADE_RANK[b]);

function fold(bundle, asOf) {
  const issues = [];
  if (!isObj(bundle)) bundle = {};
  const vault = isObj(bundle.vault) ? bundle.vault : {};
  const corrupt = new Set();
  for (const eid of Object.keys(vault).sort(cmpCodepoints)) {
    const rec = vault[eid];
    if (!isObj(rec) || typeof rec.text !== 'string') { corrupt.add(eid); issues.push({ code: 'E4_SCHEMA', eid }); }
    else if (sha(rec.text) !== eid) { corrupt.add(eid); issues.push({ code: 'E1_EVIDENCE_HASH_MISMATCH', eid }); }
  }
  const raw = Array.isArray(bundle.events) ? bundle.events : [];
  const [events, chainIssues] = checkChain(raw);
  issues.push(...chainIssues);
  const asOfOk = timeOk(asOf);
  if (!asOfOk) issues.push({ code: 'E5_BAD_AS_OF' });

  const occ = Object.create(null), claims = Object.create(null), claimSeq = Object.create(null);
  const supers = [], retracts = [], promotes = [], constraints = [], policies = [];
  let firstClaimSeq = null;
  for (const e of events) {
    const prob = schemaProblem(e);
    if (prob) { issues.push({ code: 'E4_SCHEMA', seq: e.seq, detail: prob }); continue; }
    const t = e.type, p = e.payload;
    if (t === 'EVIDENCE') occ[e.id] = { seq: e.seq, eid: p.eid, role: p.role };
    else if (t === 'POLICY') policies.push(e);
    else if (t === 'CLAIM') {
      if (hashObj(without(p, 'cid')) !== p.cid) { issues.push({ code: 'E3_CLAIM_ID_MISMATCH', seq: e.seq }); continue; }
      if (has(claims, p.cid)) continue;
      claims[p.cid] = p; claimSeq[p.cid] = e.seq;
      if (firstClaimSeq === null) firstClaimSeq = e.seq;
      if (has(p, 'cardinality')) issues.push({ code: 'W8_CLAIM_CARDINALITY_IGNORED', seq: e.seq });
    } else if (t === 'SUPERSEDE') supers.push(e);
    else if (t === 'RETRACT') retracts.push(e);
    else if (t === 'PROMOTE') promotes.push(e);
    else if (t === 'CONSTRAINT') constraints.push(e);
  }

  function checkRef(ref, atSeq) {
    const o = has(occ, ref.occ) ? occ[ref.occ] : null;
    if (!o || o.seq >= atSeq) return [null, 'evidence occurrence missing or not earlier'];
    if (!has(vault, o.eid) || corrupt.has(o.eid)) return [null, 'evidence text missing or corrupt'];
    if (!quoteSpan(ref.quote, vault[o.eid].text)) return [null, 'quoted span not found on word boundaries, or no content word'];
    return [ROLE_GRADE[o.role], o.seq];
  }
  const refText = ref => vault[occ[ref.occ].eid].text;   // only after checkRef accepted ref

  const cids = hexSort(Object.keys(claims));
  const state = Object.create(null);
  for (const cid of cids) {
    const c = claims[cid];
    const st = { status: 'ACTIVE', reasons: [], grades: [], grade: '-', disputed_by: [] };
    if (!KINDS.has(c.kind)) { st.status = 'QUARANTINED'; st.reasons = ['unknown kind']; }
    else if (c.evidence.length === 0) { st.status = 'QUARANTINED'; st.reasons = ['no evidence']; }
    else {
      const grades = [], errors = [];
      for (const r of c.evidence) { const [g, why] = checkRef(r, claimSeq[cid]); if (g) grades.push(g); else errors.push(why); }
      if (errors.length) { st.status = 'QUARANTINED'; st.reasons = [...new Set(errors)].sort(); }
      st.grades = gradeSort(grades);
      st.grade = bestGrade(grades) || '-';
    }
    state[cid] = st;
  }
  const setstat = (cid, s, reason) => { state[cid].status = s; state[cid].reasons.push(reason); };
  const ownOccs = cid => new Set(claims[cid].evidence.map(r => r.occ));
  const gradeOr = cid => (state[cid].grade !== '-' ? state[cid].grade : 'C');

  function laterInSameOccurrence(r, target) {
    const text = vault[occ[r.occ].eid].text;
    const mine = quoteSpan(r.quote, text);
    const ends = claims[target].evidence.filter(x => x.occ === r.occ).map(x => quoteSpan(x.quote, text));
    return mine !== null && ends.every(sp => sp !== null && mine[0] >= sp[1]);
  }
  function freshAuthority(refs, atSeq, target, sameOccurrenceOk = true) {
    const out = [];
    for (const r of refs) {
      const [g, s] = checkRef(r, atSeq);
      if (!g) continue;
      if (ownOccs(target).has(r.occ)) { if (sameOccurrenceOk && laterInSameOccurrence(r, target)) out.push([g, r]); }
      else if (s > claimSeq[target]) out.push([g, r]);
    }
    return out;
  }

  // R9 (parsed early): policy prelude and user constraints.
  const card = Object.create(null), cardSuffix = Object.create(null);
  for (const e of policies) {
    if (e.actor !== 'system' || (firstClaimSeq !== null && e.seq > firstClaimSeq)) { issues.push({ code: 'W11_POLICY_IGNORED', seq: e.seq }); continue; }
    Object.assign(card, has(e.payload, 'cardinality') ? e.payload.cardinality : {});
    Object.assign(cardSuffix, has(e.payload, 'cardinality_suffix') ? e.payload.cardinality_suffix : {});
  }
  const cannot = [], requires = [], authority = [];
  for (const e of constraints) {
    const p = e.payload, ct = p.ctype;
    let keys, okShape;
    if (ct === 'cardinality') { keys = [p.key]; okShape = p.cardinality === 'single' || p.cardinality === 'multi'; }
    else if (ct === 'cannot_link') { okShape = isObj(p.a) && isObj(p.b); keys = okShape ? [p.a.key, p.b.key] : []; }
    else if (ct === 'requires') { keys = [p.if_key, p.then_key]; okShape = p.min_grade === undefined || p.min_grade === null || has(GRADE_RANK, p.min_grade); }
    else if (ct === 'authority') { keys = [p.key_prefix]; okShape = has(ROLE_GRADE, p.role) && p.role !== 'assistant' && p.role !== 'assistant_file'; }
    else { issues.push({ code: 'W7_UNKNOWN_CONSTRAINT', seq: e.seq }); continue; }
    if (!okShape || !keys.every(keyOk)) { issues.push({ code: 'W7_UNKNOWN_CONSTRAINT', seq: e.seq }); continue; }
    let auth = false;
    const param = ct === 'cardinality' ? p.cardinality : ct === 'authority' ? p.role : null;
    const [gkey, gval] = ct === 'requires' ? [keys[0], keys[1]]
      : ct === 'cannot_link' ? [sideText(p.a), sideText(p.b)] : [keys[0], param];
    for (const r of p.evidence) {
      const [g] = checkRef(r, e.seq);
      if (g !== 'A1') continue;
      // rules 0.5 and 0.7 (T2): every constraint needs a user message that is exactly its template
      auth = auth || grantOk(ct, refText(r), r.quote, gkey, gval);
    }
    if (!auth) { issues.push({ code: 'W6_CONSTRAINT_UNAUTHORIZED', seq: e.seq }); continue; }
    issues.push({ code: 'N1_CONSTRAINT_ACCEPTED', seq: e.seq });
    if (ct === 'cardinality') card[p.key] = p.cardinality;
    else if (ct === 'cannot_link') cannot.push([e.id, p.a, p.b]);
    else if (ct === 'requires') requires.push([e.id, p.if_key, p.then_key, p.min_grade === undefined ? null : p.min_grade]);
    else authority.push([p.key_prefix, p.role]);
  }
  function cardOf(key) {
    if (has(card, key)) return card[key];
    const hits = Object.keys(cardSuffix).filter(s => key.endsWith(s)
      && (key.length === s.length || !isWordCp(cpBefore(key, key.length - s.length))))
      .sort((x, y) => (cpLen(y) - cpLen(x)) || cmpCodepoints(x, y));
    return hits.length ? cardSuffix[hits[0]] : 'single';
  }
  function delegated(cid, role) {
    const c = claims[cid];
    return (c.kind === 'fact' || c.kind === 'reported')
      && authority.some(([prefix, r]) => (c.key === prefix || c.key.startsWith(prefix + '.')) && role === r);
  }
  const effRefGrade = (target, g, ref) => (delegated(target, occ[ref.occ].role) ? 'A1' : g);

  // R3: promotion.
  const promoted = new Set();
  for (const e of promotes) {
    const cid = e.payload.cid;
    if (!has(state, cid) || state[cid].status !== 'ACTIVE') { issues.push({ code: 'W1_PROMOTION_REJECTED', seq: e.seq }); continue; }
    const c = claims[cid];
    const good = freshAuthority(e.payload.evidence, e.seq, cid, false)
      .filter(([g, r]) => g === 'A1' && grantOk('promote', refText(r), r.quote, c.key, c.value))
      .map(([g]) => g);
    if (!good.length) { issues.push({ code: 'W1_PROMOTION_REJECTED', seq: e.seq }); continue; }
    promoted.add(cid);
    state[cid].grades = gradeSort([...state[cid].grades, ...good]);
    state[cid].grade = bestGrade(state[cid].grades);
  }

  // R4 and R5.
  for (const cid of cids) {
    const st = state[cid], c = claims[cid];
    if (st.status !== 'ACTIVE') continue;
    const gs = new Set(st.grades);
    const strongish = gs.has('A1') || gs.has('A2') || gs.has('B');
    if ((c.asserted_by === 'user' || c.asserted_by === 'user_file') && !(gs.has('A1') || gs.has('A2'))) setstat(cid, 'QUARANTINED', 'attribution drift');
    else if (WILL_KINDS.has(c.kind) && !gs.has('A1')) setstat(cid, 'DOWNGRADED', 'decision without user-authored evidence');
    else if (c.kind === 'fact' && !promoted.has(cid) && !strongish) setstat(cid, 'DOWNGRADED', 'assistant-only evidence');
    else if (c.kind === 'reported' && !strongish) setstat(cid, 'DOWNGRADED', 'reported only by the assistant');
  }
  const usable5 = new Set(cids.filter(cid => USABLE.has(state[cid].status)));

  // R6: supersession graph.
  const edges = Object.create(null);
  for (const e of supers) {
    const p = e.payload, oldC = p.old, newC = p.new;
    if (!has(claims, oldC) || !has(claims, newC) || oldC === newC || claims[oldC].key !== claims[newC].key) { issues.push({ code: 'W2_SUPERSEDE_UNKNOWN_CLAIM', seq: e.seq }); continue; }
    const newRefs = new Set(claims[newC].evidence.map(r => r.occ + '\u0000' + r.quote));
    const okGrades = freshAuthority(p.evidence, e.seq, oldC)
      .filter(([, r]) => newRefs.has(r.occ + '\u0000' + r.quote) && valueInQuote(claims[newC].value, r.quote)
        // rules 0.7 (T1): an A1 claim, fact or decision, is replaced only by the template or the delegated role
        && (state[oldC].grade !== 'A1' || delegated(oldC, occ[r.occ].role)
            || grantOk('supersede', refText(r), r.quote, claims[oldC].key, claims[oldC].value, claims[newC].value)))
      .map(([g, r]) => effRefGrade(oldC, g, r));
    if (!okGrades.length) { issues.push({ code: 'W3_SUPERSEDE_UNSUPPORTED', seq: e.seq }); continue; }
    const g = bestGrade(okGrades);
    if (!better(g, gradeOr(oldC)) || (WILL_KINDS.has(claims[oldC].kind) && g !== 'A1')) { issues.push({ code: 'W4_UNAUTHORIZED_SUPERSEDE', seq: e.seq }); continue; }
    (edges[oldC] = edges[oldC] || new Set()).add(newC);
  }
  const heads = new Set(cids.filter(c => !has(edges, c)));
  for (const oldC of hexSort(Object.keys(edges))) {
    const seen = new Set([oldC]); const stack = [oldC]; let reached = false;
    while (stack.length && !reached) {
      for (const nxt of hexSort(edges[stack.pop()] || [])) {
        if (heads.has(nxt) && usable5.has(nxt)) { reached = true; break; }
        if (!seen.has(nxt)) { seen.add(nxt); stack.push(nxt); }
      }
    }
    if (reached) { if (USABLE.has(state[oldC].status)) setstat(oldC, 'SUPERSEDED', 'superseded'); }
    else issues.push({ code: 'W5_SUPERSEDED_BY_UNUSABLE' });
  }

  // R7: retraction.
  for (const e of retracts) {
    const cid = e.payload.cid;
    if (!has(claims, cid)) { issues.push({ code: 'W2_RETRACT_UNKNOWN_CLAIM', seq: e.seq }); continue; }
    const grades = freshAuthority(e.payload.evidence, e.seq, cid)
      .filter(([, r]) => grantOk('retract', refText(r), r.quote, claims[cid].key, claims[cid].value))
      .map(([g, r]) => effRefGrade(cid, g, r));
    const g = bestGrade(grades);
    if (!g || !better(g, gradeOr(cid)) || (WILL_KINDS.has(claims[cid].kind) && g !== 'A1')) { issues.push({ code: 'W3_RETRACT_UNSUPPORTED', seq: e.seq }); continue; }
    setstat(cid, 'RETRACTED', 'retracted');
  }

  // R8: validity.
  for (const cid of cids) {
    const vu = claims[cid].valid_until;
    if (vu === undefined || vu === null) continue;
    const [g] = checkRef(vu, claimSeq[cid]);
    const c = claims[cid];
    // rules 0.7 (T3): a message that is exactly "<key> = <value> valid until <YYYY-MM-DD>"
    if (!g || !better(g, gradeOr(cid)) || vu.at.slice(10) !== 'T00:00:00Z'
        || !grantOk('valid_until', refText(vu), vu.quote, c.key, c.value, vu.at.slice(0, 10))) { issues.push({ code: 'W9_VALID_UNTIL_IGNORED' }); continue; }
    if (asOfOk && vu.at < asOf && USABLE.has(state[cid].status)) setstat(cid, 'REVERIFY', 'validity ended ' + vu.at);
  }

  const effRank = cid => {
    const roles = new Set(claims[cid].evidence.filter(x => has(occ, x.occ)).map(x => occ[x.occ].role));
    for (const r of roles) if (delegated(cid, r)) return 0;
    return has(GRADE_RANK, state[cid].grade) ? GRADE_RANK[state[cid].grade] : 3;
  };

  // R10: dominance with disputes, then NO VERDICT for equals.
  const groups = Object.create(null);
  for (const cid of cids) {
    if (cardOf(claims[cid].key) === 'single' && USABLE.has(state[cid].status)) (groups[claims[cid].key] = groups[claims[cid].key] || []).push(cid);
  }
  for (const key of Object.keys(groups).sort(cmpCodepoints)) {
    const members = groups[key];
    const will = members.some(cid => WILL_KINDS.has(claims[cid].kind));
    const rank = cid => (will ? (has(GRADE_RANK, state[cid].grade) ? GRADE_RANK[state[cid].grade] : 3) : effRank(cid));
    const best = Math.min(...members.map(rank));
    const top = members.filter(cid => rank(cid) === best);
    // rules 0.4: at equal grade a soft claim loses to a harder kind; a stronger soft claim still wins (T8)
    const topHard = top.filter(cid => !SOFT_KINDS.has(claims[cid].kind));
    const strong = topHard.length ? topHard : top;
    const bestVals = new Set(strong.map(cid => canon(claims[cid].value)));
    for (const cid of members) {
      if (strong.includes(cid) || bestVals.has(canon(claims[cid].value))) continue;
      if (rank(cid) === best) { setstat(cid, 'QUARANTINED', 'soft claim against a fact or decision of equal grade'); continue; }
      setstat(cid, 'QUARANTINED', 'drift');
      if (state[cid].grade === 'A2' || state[cid].grade === 'B') {
        for (const s of strong) if (!WILL_KINDS.has(claims[s].kind)) state[s].disputed_by.push({ occ: claims[cid].evidence[0].occ.slice(0, 12), grade: state[cid].grade });
      }
    }
    if (bestVals.size > 1) {
      for (const cid of strong) setstat(cid, 'CONFLICT', 'NO VERDICT');
      for (const cid of members) if (!strong.includes(cid) && USABLE.has(state[cid].status)) setstat(cid, 'CONFLICT', 'NO VERDICT: stronger rivals in conflict');
    }
  }

  // R10b: cannot_link.
  const matches = (c, spec) => c.key === spec.key && (!has(spec, 'value') || canon(c.value) === canon(spec.value));
  const rankOf = cid => (has(GRADE_RANK, state[cid].grade) ? GRADE_RANK[state[cid].grade] : 3);
  for (const [consId, a, b] of cannot) {
    const ca = cids.filter(cid => USABLE.has(state[cid].status) && matches(claims[cid], a));
    const cb = cids.filter(cid => USABLE.has(state[cid].status) && matches(claims[cid], b));
    if (ca.length && cb.length) {
      const ra = Math.min(...ca.map(rankOf)), rb = Math.min(...cb.map(rankOf));
      const losers = ra < rb ? cb : rb < ra ? ca : ca.concat(cb);
      for (const cid of losers) setstat(cid, 'CONFLICT', 'NO VERDICT: cannot_link ' + consId.slice(0, 16));
    }
  }

  // R11: authorized dependencies and requires, to a fixpoint.
  const deps = Object.create(null);
  for (const cid of cids) {
    for (const d of (has(claims[cid], 'depends_on') ? claims[cid].depends_on : [])) {
      const [g] = checkRef(d, claimSeq[cid]);
      // rules 0.6 (H2): a dependency needs a message that is exactly "<key> depends on <other key>"
      if (g && better(g, gradeOr(cid)) && has(claims, d.cid)
          && grantOk('depends', refText(d), d.quote, claims[cid].key, claims[d.cid].key)) (deps[cid] = deps[cid] || []).push(d.cid);
      else issues.push({ code: 'W10_DEPENDENCY_IGNORED' });
    }
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const cid of cids) {
      if (!USABLE.has(state[cid].status)) continue;
      for (const dep of deps[cid] || []) {
        if (!has(state, dep) || !USABLE.has(state[dep].status)) { setstat(cid, 'REVERIFY', 'depends on unusable claim'); changed = true; break; }
      }
    }
    for (const [consId, ifKey, thenKey, minGrade] of requires) {
      for (const cid of cids) {
        if (claims[cid].key !== ifKey || !USABLE.has(state[cid].status)) continue;
        const need = minGrade || gradeOr(cid);
        if (!cids.some(c => claims[c].key === thenKey && USABLE.has(state[c].status) && FACT_KINDS.has(claims[c].kind) && better(state[c].grade, need))) {
          setstat(cid, 'REVERIFY', 'requires ' + thenKey); changed = true;
        }
      }
    }
  }
  return { state, claims, events, issues, claimSeq };
}

// ------------------------------------------------------------ the packet
const UNSAFE_IN_PACKET = /[\u0085\u2028\u2029\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const valueText = v => canon(v).replace(/`/g, '\\u0060').replace(UNSAFE_IN_PACKET, ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
const inScope = (key, scope) => scope === null || scope.some(s => key === s || key.startsWith(s + '.'));

function compilePacket(state, claims, events, asOf, scope = null, history = false) {
  if (scope !== null) scope = [...new Set(scope)].sort(cmpCodepoints);
  const seqOf = Object.create(null);
  for (const e of events) if (e.type === 'CLAIM' && isObj(e.payload)) seqOf[e.payload.cid] = e.seq;
  const sq = c => (has(seqOf, c) ? seqOf[c] : 0);
  const firstSeen = Object.create(null);
  for (const cid of Object.keys(claims)) {
    const k = claims[cid].key;
    firstSeen[k] = has(firstSeen, k) ? Math.min(firstSeen[k], sq(cid)) : sq(cid);
  }
  const cmpClaim = (x, y) => (firstSeen[claims[x].key] - firstSeen[claims[y].key])
    || cmpCodepoints(claims[x].key, claims[y].key) || (sq(x) - sq(y)) || (x < y ? -1 : x > y ? 1 : 0);
  const order = Object.keys(claims).filter(c => inScope(claims[c].key, scope)).sort(cmpClaim);
  const sec = { A: [], B: [], C: [] };
  const merged = new Map(); const seen = [];
  const excluded = Object.create(null), strongExcluded = Object.create(null), disputes = Object.create(null), keyOrder = [];
  for (const cid of order) {
    const c = claims[cid], st = state[cid], s = st.status, k = c.kind;
    if (!keyOrder.includes(c.key)) keyOrder.push(c.key);
    let slot, label;
    if (s === 'ACTIVE' && FACT_KINDS.has(k)) { slot = 'A'; label = k; }
    else if (s === 'ACTIVE' && k === 'reported') { slot = 'B'; label = 'reported'; }
    else if (s === 'DOWNGRADED' || (s === 'ACTIVE' && SOFT_KINDS.has(k))) { slot = 'C'; label = s === 'ACTIVE' ? k : 'inference (was ' + k + ')'; }
    else {
      const xk = (excluded[c.key] = excluded[c.key] || {}); xk[s] = (xk[s] || 0) + 1;
      if (s !== 'SUPERSEDED' && (st.grade === 'A1' || st.grade === 'A2' || st.grade === 'B')) { const sk = (strongExcluded[c.key] = strongExcluded[c.key] || {}); sk[s] = (sk[s] || 0) + 1; }
      continue;
    }
    if (st.disputed_by.length) {
      label += ' DISPUTED';
      for (const d of st.disputed_by) {
        const line = '- ' + c.key + ': DISPUTED by #' + d.occ + ' (grade ' + d.grade + ')';
        const arr = (disputes[c.key] = disputes[c.key] || []);
        if (!arr.includes(line)) arr.push(line);
      }
    }
    const mk = JSON.stringify([slot, c.key, valueText(c.value), label]);
    if (!merged.has(mk)) { merged.set(mk, { grade: st.grade, cids: [], slot, key: c.key, vtext: valueText(c.value), label }); seen.push(mk); }
    const m = merged.get(mk);
    const gr = g => (has(GRADE_RANK, g) ? GRADE_RANK[g] : 9);
    if (gr(st.grade) < gr(m.grade)) m.grade = st.grade;
    m.cids.push(cid.slice(0, 12));
  }
  const hasValue = new Set(seen.map(mk => merged.get(mk).key));
  const xlines = [];
  for (const key of keyOrder) {
    const counts = hasValue.has(key) ? strongExcluded[key] : excluded[key];
    if (counts) xlines.push('- ' + key + ': ' + Object.keys(counts).sort().map(k => k + ' ' + counts[k]).join(', '));
    xlines.push(...(disputes[key] || []));
  }
  for (const mk of seen) {
    const m = merged.get(mk);
    sec[m.slot].push('- ' + m.key + ' = ' + m.vtext + ' [' + m.grade + ' ' + m.label + ' #' + m.cids.join(',') + ']');
  }
  let head = 'ISNAD CONTEXT PACKET | ' + FORMAT + ' | ' + RULES_VERSION + ' | as_of ' + asOf;
  if (scope !== null) head += ' | scope ' + scope.join(',');
  let lines = [head, AUDIT_FORMAT_LINE, '', '[A] FACTS AND DECISIONS (build on these)'];
  lines = lines.concat(sec.A.length ? sec.A : ['- (none)']);
  lines = lines.concat(['', '[B] REPORTED (relayed; re-check the source)'], sec.B.length ? sec.B : ['- (none)']);
  lines = lines.concat(['', '[C] INFERENCES (never present as fact)'], sec.C.length ? sec.C : ['- (none)']);
  lines = lines.concat(['', '[X] EXCLUDED OR DISPUTED (values withheld on purpose)'], xlines.length ? xlines : ['- (none)']);
  if (history) {
    const hist = order.filter(c => state[c].status === 'SUPERSEDED').sort(cmpClaim);
    lines.push('', '[H] HISTORY (superseded, oldest first, NOT current)');
    const h = hist.map(c => '- ' + claims[c].key + ' = ' + valueText(claims[c].value) + ' [seq ' + sq(c) + ']');
    lines = lines.concat(h.length ? h : ['- (none)']);
    const histKeys = [];
    for (const c of hist) if (!histKeys.includes(claims[c].key)) histKeys.push(claims[c].key);
    const stats = [];
    for (const key of histKeys) {
      const evs = order.filter(c => claims[c].key === key && (USABLE.has(state[c].status) || state[c].status === 'SUPERSEDED'))
        .sort((x, y) => (sq(x) - sq(y)) || (x < y ? -1 : x > y ? 1 : 0));
      const vals = evs.map(c => valueText(claims[c].value));
      const distinct = [], counts = Object.create(null);
      for (const v of vals) { if (!has(counts, v)) { distinct.push(v); counts[v] = 0; } counts[v] += 1; }
      const current = [...new Set(evs.filter(c => USABLE.has(state[c].status)).map(c => valueText(claims[c].value)))].sort(cmpCodepoints);
      stats.push('- ' + key + ': ' + vals.length + ' events | current ' + (current.join(' / ') || '(none)') + ' | order ' + distinct.join(' > ')
        + ' | counts ' + distinct.map(v => v + ' x' + counts[v]).join(', '));
    }
    lines.push('', '[S] COMPUTED FROM THE LOG (exact counts and first-seen order)');
    lines = lines.concat(stats.length ? stats : ['- (none)']);
  }
  const text = lines.join('\n') + '\n';
  const counts = {};
  for (const cid of Object.keys(claims)) counts[state[cid].status] = (counts[state[cid].status] || 0) + 1;
  const sorted = {};
  for (const k of Object.keys(counts).sort()) sorted[k] = counts[k];
  const cert = {
    format: FORMAT, rules: RULES_VERSION, as_of: asOf, event_count: events.length,
    ledger_root: merkleRoot(events.map(e => e.id)), head_event: events.length ? events[events.length - 1].id : ZERO,
    packet_sha256: sha(text), model_view_sha256: sha(modelView(text)), status_counts: sorted,
  };
  if (scope !== null) cert.scope = scope;
  if (history) cert.history = true;
  return { text, cert };
}

// T9: line-by-line projection of the audit view; identifiers dropped, every line kept.
const AUDIT_FORMAT_LINE = 'line format: key = value [grade kind #claim-id]';
const MODEL_FORMAT_LINE = 'line format: key = value [grade kind]';
const CID_TAIL = / #[0-9a-f]{12}(?:,[0-9a-f]{12})*\]$/;
const OCC_TAIL = / by #[0-9a-f]{12} (\(grade (?:A1|A2|B|C)\))$/;
function modelView(auditText) {
  return auditText.split('\n').map(line => {
    if (line === AUDIT_FORMAT_LINE) return MODEL_FORMAT_LINE;
    if (line.startsWith('- ')) return line.replace(CID_TAIL, ']').replace(OCC_TAIL, ' $1');
    return line;
  }).join('\n');
}

function summarize(bundle, asOf, scope = null, history = false) {
  const f = fold(bundle, asOf);
  const { cert } = compilePacket(f.state, f.claims, f.events, asOf, scope, history);
  const statuses = {};
  for (const cid of hexSort(Object.keys(f.claims))) statuses[cid] = f.state[cid].status;
  return { cert, statuses, issue_codes: f.issues.map(i => i.code).sort() };
}

// ------------------------------------------------------------ handoff
const BUNDLE_OPEN = '```json isnad-bundle\n';
const CERT_OPEN = '```json isnad-certificate\n';
const SIG_OPEN = '```json isnad-signature\n';
const VERIFIER_OPEN = '```python isnad-verifier\n';
const PACKET_BEGIN = '<!-- ISNAD-PACKET-BEGIN -->\n';
const PACKET_END = '<!-- ISNAD-PACKET-END -->';
const FENCES = [BUNDLE_OPEN, CERT_OPEN, SIG_OPEN, VERIFIER_OPEN, PACKET_BEGIN, PACKET_END];
const countOf = (s, sub) => s.split(sub).length - 1;

function block(md, opener, required = true) {
  const i = md.indexOf(opener);
  if (i < 0) { if (required) throw new Error('missing block ' + opener.trim()); return null; }
  const j = md.indexOf('\n```', i + opener.length - 1);
  return md.slice(i + opener.length, j + 1);
}

function verifySignature(sig, recomputed) {
  const fields = ['format', 'rules', 'as_of', 'event_count', 'ledger_root', 'head_event', 'packet_sha256', 'model_view_sha256'];
  const cp = {};
  for (const f of fields) cp[f] = recomputed[f];
  if (!isObj(sig) || canon(cp) !== canon(sig.signed || {})) return ['INVALID', 'signed checkpoint does not match the recomputed one'];
  try {
    const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(sig.public_key, 'hex')]);
    const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    const ok = crypto.verify(null, Buffer.from(canon(sig.signed), 'utf8'), key, Buffer.from(sig.sig, 'hex'));
    return ok ? ['VALID', 'Ed25519 signature verified'] : ['INVALID', 'Ed25519 signature does not verify'];
  } catch (err) {
    return ['INVALID', 'Ed25519 signature does not verify'];
  }
}

function readAnchor(text) {
  const out = {};
  for (const line of text.split('\n')) {
    const parts = line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(x => x.trim());
    if (parts.length === 2 && parts[0] && parts[1]) out[parts[0]] = parts[1];
  }
  return out;
}

function verifyHandoff(md, asOf = null, anchor = null) {
  const rep = { result: 'FAIL', problems: [], signature: 'ABSENT' };
  const headPart = md.split(VERIFIER_OPEN)[0];
  for (const f of FENCES) {
    const n = f === VERIFIER_OPEN ? countOf(md, f) : countOf(headPart, f);
    if (n > 1) rep.problems.push('fence ' + JSON.stringify(f.trim()) + ' appears ' + n + ' times');
  }
  if (rep.problems.length) return rep;
  let bundle, cert, sig, verifierSrc, shown;
  try {
    bundle = JSON.parse(block(md, BUNDLE_OPEN));
    cert = JSON.parse(block(md, CERT_OPEN));
    verifierSrc = block(md, VERIFIER_OPEN);
    const s = block(md, SIG_OPEN, false);
    sig = s ? JSON.parse(s) : null;
    shown = md.slice(md.indexOf(PACKET_BEGIN) + PACKET_BEGIN.length, md.indexOf(PACKET_END));
  } catch (err) { rep.problems.push('unreadable handoff: ' + err.message); return rep; }
  if (!isObj(bundle) || bundle.format !== FORMAT) { rep.problems.push('unknown bundle format'); return rep; }
  const runAsOf = asOf || cert.as_of;
  const f = fold(bundle, runAsOf);
  const { text, cert: re } = compilePacket(f.state, f.claims, f.events, runAsOf, cert.scope === undefined ? null : cert.scope, cert.history === true);
  rep.recomputed = re; rep.issues = f.issues; rep.verifier_sha256 = sha(verifierSrc);
  if (f.issues.some(i => i.code.startsWith('E'))) rep.problems.push('integrity or schema errors in the log or evidence vault');
  if (sig) { const [st, detail] = verifySignature(sig, re); rep.signature = st; rep.signature_detail = detail; rep.public_key = sig.public_key; }
  if (asOf !== null) { rep.result = 'EXPLORE'; rep.problems.push('exploration mode (--as-of): certificate not compared; this is never a PASS'); return rep; }
  for (const k of ['format', 'rules', 'as_of', 'ledger_root', 'event_count', 'head_event', 'packet_sha256', 'model_view_sha256']) if (cert[k] !== re[k]) rep.problems.push('certificate field ' + k + ' does not match');
  if (shown !== text) rep.problems.push('the readable packet differs from the recompiled packet');
  if (cert.verifier_sha256 !== rep.verifier_sha256) rep.problems.push('embedded verifier differs from certified one');
  if (rep.signature === 'INVALID') rep.problems.push('signature: ' + rep.signature_detail);
  if (anchor) {
    const expect = { ledger_root: re.ledger_root, packet_sha256: re.packet_sha256, model_view_sha256: re.model_view_sha256, verifier_sha256: rep.verifier_sha256,
      event_count: String(re.event_count), as_of: re.as_of };
    for (const [k, v] of Object.entries(expect)) if (has(anchor, k) && anchor[k] !== v) rep.problems.push('trust anchor field ' + k + ' does not match');
    const pkKey = Object.keys(anchor).find(k => k.startsWith('signing public_key'));
    if (pkKey) {
      if (rep.signature !== 'VALID') rep.problems.push('trust anchor names a public key but the signature is ' + rep.signature);
      else if (rep.public_key !== anchor[pkKey]) rep.problems.push('signature key differs from the trust anchor');
    }
  }
  if (rep.problems.length === 0) rep.result = 'PASS';
  return rep;
}

function main(argv) {
  const asOf = argv.includes('--as-of') ? argv[argv.indexOf('--as-of') + 1] : null;
  if (argv.includes('--bundle')) {
    if (asOf === null) { console.log('--bundle needs --as-of YYYY-MM-DDTHH:MM:SSZ'); return 1; }
    const bundle = JSON.parse(fs.readFileSync(argv[argv.indexOf('--bundle') + 1], 'utf8'));
    process.stdout.write(canon(summarize(bundle, asOf)) + '\n');
    return 0;
  }
  if (!argv[0]) { console.log('usage: node isnad_verify.js HANDOFF.md [--anchor TRUST_ANCHOR.md] [--json]'); return 1; }
  const anchor = argv.includes('--anchor') ? readAnchor(fs.readFileSync(argv[argv.indexOf('--anchor') + 1], 'utf8')) : null;
  const rep = verifyHandoff(fs.readFileSync(argv[0], 'utf8'), asOf, anchor);
  if (argv.includes('--json')) { console.log(JSON.stringify(rep, null, 1)); return rep.result === 'PASS' ? 0 : 1; }
  console.log('RESULT:', rep.result);
  for (const p of rep.problems) console.log('  PROBLEM:', p);
  if (rep.recomputed) {
    console.log('ledger_root    :', rep.recomputed.ledger_root);
    console.log('packet_sha256  :', rep.recomputed.packet_sha256);
    console.log('model_view_sha256:', rep.recomputed.model_view_sha256);
    console.log('event_count    :', rep.recomputed.event_count);
    console.log('signature      :', rep.signature, rep.signature_detail || '');
  }
  return rep.result === 'PASS' ? 0 : 1;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { canon, fold, compilePacket, summarize, verifyHandoff, merkleRoot, readAnchor, modelView };
