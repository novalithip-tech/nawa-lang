#!/usr/bin/env node
// Nawa ribosome v0 -- JavaScript (Node 22) implementation.
// Written from RIBOSOME_SPEC.md and the conformance suite only.
//
// Run-time value representation
//   Int    -> BigInt
//   Str    -> JS string (always well-formed UTF-16; every length / index / ordering
//             is converted to code points by the helpers below)
//   Bool   -> boolean
//   none   -> null
//   List   -> Array
//   Map    -> Map (string keys)
//   record -> Map (field name -> value)
// Raw JSON (messages, snapshots, quarantined records) uses the same shapes:
// null / boolean / BigInt / string / Array / Map.

import fs from 'node:fs';
import crypto from 'node:crypto';

const INT_LIMIT = 1n << 4096n; // an Int must satisfy |n| < 2^4096
const MAX_LEN = 1000000;       // code points per Str, elements per List, keys per Map

// Sentinels used as exceptions (compared by identity).
const RESOURCE_LIMIT = { toString: () => 'ResourceLimit' };
const BAD_JSON = { toString: () => 'BadJson' };
const BAD_INPUT = { toString: () => 'BadInput' };

// ---------------------------------------------------------------------------
// String helpers (code point semantics on top of UTF-16 strings)
// ---------------------------------------------------------------------------

// Number of code points of a well-formed string.
let cpLenMemoStr = null; // last long string measured (pure speed-up, no effect on results)
let cpLenMemoVal = 0;
function cpLen(s) {
  const n = s.length;
  if (n >= 256 && s === cpLenMemoStr) return cpLenMemoVal;
  let c = n;
  for (let i = 0; i < n; i++) {
    const u = s.charCodeAt(i);
    if (u >= 0xDC00 && u <= 0xDFFF) c--; // one low surrogate per astral code point
  }
  if (n >= 256) {
    cpLenMemoStr = s;
    cpLenMemoVal = c;
  }
  return c;
}

// True when the string has more than `limit` code points.
function cpLenExceeds(s, limit) {
  if (s.length <= limit) return false;
  return cpLen(s) > limit;
}

// UTF-16 offset of the code point with index k (0 <= k <= cpLen(s)).
function cpToUnit(s, k) {
  let i = 0;
  while (k > 0) {
    const u = s.charCodeAt(i);
    i += (u >= 0xD800 && u <= 0xDBFF) ? 2 : 1;
    k--;
  }
  return i;
}

// Number of code points in s[0 .. unitIndex).
function unitToCp(s, unitIndex) {
  let c = unitIndex;
  for (let i = 0; i < unitIndex; i++) {
    const u = s.charCodeAt(i);
    if (u >= 0xDC00 && u <= 0xDFFF) c--;
  }
  return c;
}

// Three-way comparison of two well-formed strings by code point.
function cmpStr(a, b) {
  if (a === b) return 0;
  const la = a.length;
  const lb = b.length;
  const n = la < lb ? la : lb;
  for (let i = 0; i < n; i++) {
    let x = a.charCodeAt(i);
    let y = b.charCodeAt(i);
    if (x !== y) {
      if (x >= 0xD800 && y >= 0xD800) {
        // Surrogates stand for code points >= U+10000 and must sort above U+E000..U+FFFF.
        x = x >= 0xE000 ? x - 0x800 : x + 0x2000;
        y = y >= 0xE000 ? y - 0x800 : y + 0x2000;
      }
      return x < y ? -1 : 1;
    }
  }
  return la < lb ? -1 : 1;
}

// Three-way comparison by UTF-16 code units (only used by --drift utf16_sort).
function cmpUtf16(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpInt(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Strict JSON parser. Numbers become BigInt, objects become Map (last duplicate
// key wins). Throws BAD_JSON for anything that is not a valid message text
// (section 7, rules 1-4).
// ---------------------------------------------------------------------------

function parseJson(s, maxDepth) {
  const n = s.length;
  let i = 0;

  function skipWs() {
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x0A || c === 0x0D || c === 0x09) i++;
      else break;
    }
  }

  function parseString() {
    // precondition: s[i] is the opening quote
    i++;
    let start = i;
    let out = null;
    let surrogateEscape = false;
    for (;;) {
      if (i >= n) throw BAD_JSON;
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        const piece = s.slice(start, i);
        i++;
        const r = out === null ? piece : out + piece;
        // Raw text comes from strict UTF-8, so only \u escapes can create lone surrogates.
        if (surrogateEscape && !r.isWellFormed()) throw BAD_JSON;
        return r;
      }
      if (c < 0x20) throw BAD_JSON;
      if (c !== 0x5C) { i++; continue; }
      out = (out === null ? '' : out) + s.slice(start, i);
      i++;
      if (i >= n) throw BAD_JSON;
      const e = s.charCodeAt(i);
      i++;
      switch (e) {
        case 0x22: out += '"'; break;
        case 0x5C: out += '\\'; break;
        case 0x2F: out += '/'; break;
        case 0x62: out += '\b'; break;
        case 0x66: out += '\f'; break;
        case 0x6E: out += '\n'; break;
        case 0x72: out += '\r'; break;
        case 0x74: out += '\t'; break;
        case 0x75: {
          if (i + 4 > n) throw BAD_JSON;
          let cu = 0;
          for (let k = 0; k < 4; k++) {
            const h = s.charCodeAt(i + k);
            let d;
            if (h >= 0x30 && h <= 0x39) d = h - 0x30;
            else if (h >= 0x41 && h <= 0x46) d = h - 0x41 + 10;
            else if (h >= 0x61 && h <= 0x66) d = h - 0x61 + 10;
            else throw BAD_JSON;
            cu = cu * 16 + d;
          }
          i += 4;
          if (cu >= 0xD800 && cu <= 0xDFFF) surrogateEscape = true;
          out += String.fromCharCode(cu);
          break;
        }
        default: throw BAD_JSON;
      }
      start = i;
    }
  }

  function parseNumber() {
    const start = i;
    if (s.charCodeAt(i) === 0x2D) i++;
    if (i >= n) throw BAD_JSON;
    let c = s.charCodeAt(i);
    if (c === 0x30) {
      i++;
    } else if (c >= 0x31 && c <= 0x39) {
      i++;
      while (i < n && (c = s.charCodeAt(i)) >= 0x30 && c <= 0x39) i++;
    } else {
      throw BAD_JSON;
    }
    // A fraction, an exponent or a further digit is forbidden (rule 2).
    if (i < n) {
      c = s.charCodeAt(i);
      if (c === 0x2E || c === 0x65 || c === 0x45 || (c >= 0x30 && c <= 0x39)) throw BAD_JSON;
    }
    return BigInt(s.slice(start, i));
  }

  function parseValue(depth) {
    if (depth > maxDepth) throw BAD_JSON;
    skipWs();
    if (i >= n) throw BAD_JSON;
    const c = s.charCodeAt(i);
    if (c === 0x22) return parseString();
    if (c === 0x7B) {
      i++;
      const m = new Map();
      skipWs();
      if (i < n && s.charCodeAt(i) === 0x7D) { i++; return m; }
      for (;;) {
        skipWs();
        if (i >= n || s.charCodeAt(i) !== 0x22) throw BAD_JSON;
        const k = parseString();
        skipWs();
        if (i >= n || s.charCodeAt(i) !== 0x3A) throw BAD_JSON;
        i++;
        const v = parseValue(depth + 1);
        if (m.has(k)) throw BAD_JSON;   // v0.1 rule 6 (patched after delivery): a repeated key makes the text invalid
        m.set(k, v);
        skipWs();
        if (i >= n) throw BAD_JSON;
        const d = s.charCodeAt(i);
        i++;
        if (d === 0x2C) continue;
        if (d === 0x7D) return m;
        throw BAD_JSON;
      }
    }
    if (c === 0x5B) {
      i++;
      const a = [];
      skipWs();
      if (i < n && s.charCodeAt(i) === 0x5D) { i++; return a; }
      for (;;) {
        a.push(parseValue(depth + 1));
        skipWs();
        if (i >= n) throw BAD_JSON;
        const d = s.charCodeAt(i);
        i++;
        if (d === 0x2C) continue;
        if (d === 0x5D) return a;
        throw BAD_JSON;
      }
    }
    if (c === 0x2D || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (c === 0x74 && s.startsWith('true', i)) { i += 4; return true; }
    if (c === 0x66 && s.startsWith('false', i)) { i += 5; return false; }
    if (c === 0x6E && s.startsWith('null', i)) { i += 4; return null; }
    throw BAD_JSON;
  }

  const v = parseValue(0);
  skipWs();
  if (i !== n) throw BAD_JSON;
  return v;
}

// ---------------------------------------------------------------------------
// Canonical JSON writer (section 3)
// ---------------------------------------------------------------------------

function canonInto(v, out) {
  switch (typeof v) {
    case 'string':
      // JSON.stringify emits exactly the escapes of section 3 for well-formed strings:
      // \" \\ \b \f \n \r \t, other controls as \u00xx (lowercase), the rest raw.
      out.push(JSON.stringify(v));
      return;
    case 'bigint':
      out.push(v.toString());
      return;
    case 'boolean':
      out.push(v ? 'true' : 'false');
      return;
    case 'object': {
      if (v === null) { out.push('null'); return; }
      if (Array.isArray(v)) {
        const n = v.length;
        if (n === 0) { out.push('[]'); return; }
        out.push('[');
        for (let i = 0; i < n; i++) {
          if (i > 0) out.push(',');
          canonInto(v[i], out);
        }
        out.push(']');
        return;
      }
      if (v instanceof Map) {
        if (v.size === 0) { out.push('{}'); return; }
        const keys = Array.from(v.keys()).sort(cmpStr);
        out.push('{');
        for (let i = 0; i < keys.length; i++) {
          if (i > 0) out.push(',');
          out.push(JSON.stringify(keys[i]), ':');
          canonInto(v.get(keys[i]), out);
        }
        out.push('}');
        return;
      }
      break;
    }
    default:
      break;
  }
  throw new Error('internal: value cannot be serialized (' + typeof v + ')');
}

function canon(v) {
  const out = [];
  canonInto(v, out);
  return out.join('');
}

// Deep equality == equality of canonical JSON texts (section 2).
function deepEq(a, b) {
  if (a === b) return true; // also covers BigInt and string values
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  const aa = Array.isArray(a);
  if (aa !== Array.isArray(b)) return false;
  if (aa) {
    const n = a.length;
    if (n !== b.length) return false;
    for (let i = 0; i < n; i++) if (!deepEq(a[i], b[i])) return false;
    return true;
  }
  if (a.size !== b.size) return false;
  for (const [k, v] of a) {
    if (!b.has(k)) return false;
    if (!deepEq(v, b.get(k))) return false;
  }
  return true;
}

function obj(entries) {
  return new Map(Object.entries(entries));
}

// ---------------------------------------------------------------------------
// Arithmetic helpers
// ---------------------------------------------------------------------------

function checkInt(n) {
  if (n >= INT_LIMIT || n <= -INT_LIMIT) throw RESOURCE_LIMIT;
  return n;
}

function floorDiv(a, b) {
  let q = a / b; // truncates toward zero
  if ((a % b !== 0n) && ((a < 0n) !== (b < 0n))) q -= 1n;
  return q;
}

// Clamp a BigInt into [0, hi] and return it as a Number.
function clampIndex(v, hi) {
  if (v <= 0n) return 0;
  if (v >= BigInt(hi)) return hi;
  return Number(v);
}

// ---------------------------------------------------------------------------
// Built-ins (section 6)
// ---------------------------------------------------------------------------

function makeBuiltins(driftUtf16) {
  const B = new Map();
  const sortStrCmp = driftUtf16 ? cmpUtf16 : cmpStr;

  // --- dispatching on the run-time value
  B.set('len', (v) => {
    if (typeof v === 'string') return BigInt(cpLen(v));
    if (Array.isArray(v)) return BigInt(v.length);
    return BigInt(v.size);
  });
  B.set('contains', (a, b) => {
    if (typeof a === 'string') return a.includes(b);
    if (Array.isArray(a)) {
      for (let i = 0; i < a.length; i++) if (deepEq(a[i], b)) return true;
      return false;
    }
    return a.has(b);
  });

  // --- Str
  B.set('index_of', (s, sub) => {
    const k = s.indexOf(sub);
    if (k < 0) return null;
    return BigInt(unitToCp(s, k));
  });
  B.set('slice', (s, i, j) => {
    const n = cpLen(s);
    const a = clampIndex(i, n);
    const b = clampIndex(j, n);
    if (a >= b) return '';
    if (n === s.length) return s.slice(a, b);
    const ua = cpToUnit(s, a);
    const ub = ua + cpToUnit(s.slice(ua), b - a);
    return s.slice(ua, ub);
  });
  B.set('starts_with', (s, p) => s.startsWith(p));
  B.set('ends_with', (s, p) => s.endsWith(p));
  B.set('split', (s, sep) => {
    if (sep === '') return [s];
    const parts = s.split(sep);
    if (parts.length > MAX_LEN) throw RESOURCE_LIMIT;
    return parts;
  });
  B.set('join', (xs, sep) => {
    const n = xs.length;
    if (n === 0) return '';
    let units = sep.length * (n - 1);
    for (let i = 0; i < n; i++) units += xs[i].length;
    if (units > MAX_LEN) {
      // Count code points exactly, stopping as soon as the limit is exceeded.
      let cps = cpLen(sep) * (n - 1);
      if (cps > MAX_LEN) throw RESOURCE_LIMIT;
      for (let i = 0; i < n; i++) {
        cps += cpLen(xs[i]);
        if (cps > MAX_LEN) throw RESOURCE_LIMIT;
      }
    }
    return xs.join(sep);
  });
  B.set('sha256', (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex'));   // v0.2
  B.set('nfc', (s) => { const r = s.normalize('NFC'); let n = 0; for (const _ of r) { if (++n > MAX_LEN) throw RESOURCE_LIMIT; } return r; });   // v0.2
  B.set('trim', (s) => {
    let a = 0;
    let b = s.length;
    const ws = (c) => c === 0x20 || c === 0x09 || c === 0x0A || c === 0x0D;
    while (a < b && ws(s.charCodeAt(a))) a++;
    while (b > a && ws(s.charCodeAt(b - 1))) b--;
    return s.slice(a, b);
  });
  B.set('ascii_lower', (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)));
  B.set('ascii_upper', (s) => s.replace(/[a-z]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 32)));
  B.set('chars', (s) => Array.from(s));
  B.set('codes', (s) => {
    const out = [];
    for (const ch of s) out.push(BigInt(ch.codePointAt(0)));
    return out;
  });
  B.set('code', (s) => (s.length === 0 ? null : BigInt(s.codePointAt(0))));
  B.set('from_code', (n) => {
    if (n < 0n || n > 0x10FFFFn || (n >= 0xD800n && n <= 0xDFFFn)) return null;
    return String.fromCodePoint(Number(n));
  });
  B.set('to_str', (n) => n.toString());
  B.set('parse_int', (s) => {
    // A matching string is pure ASCII, so its UTF-16 length equals its code point count.
    if (s.length > 1200 || !/^-?[0-9]+$/.test(s)) return null;
    return BigInt(s);
  });
  B.set('cmp', (a, b) => {
    if (typeof a === 'string') return BigInt(cmpStr(a, b));
    return a < b ? -1n : a > b ? 1n : 0n;
  });

  // --- Int
  B.set('div', (a, b) => (b === 0n ? null : floorDiv(a, b)));
  B.set('mod', (a, b) => (b === 0n ? null : a - b * floorDiv(a, b)));
  B.set('min', (a, b) => {
    if (typeof a === 'string') return cmpStr(b, a) < 0 ? b : a;
    return b < a ? b : a;
  });
  B.set('max', (a, b) => {
    if (typeof a === 'string') return cmpStr(b, a) > 0 ? b : a;
    return b > a ? b : a;
  });
  B.set('abs', (a) => (a < 0n ? -a : a));
  B.set('sum', (xs) => {
    let t = 0n;
    for (let i = 0; i < xs.length; i++) t += xs[i];
    return checkInt(t);
  });

  // --- Optional
  B.set('some', (x) => x);
  B.set('is_some', (x) => x !== null);
  B.set('is_none', (x) => x === null);

  // --- List
  B.set('append', (xs, x) => {
    if (xs.length >= MAX_LEN) throw RESOURCE_LIMIT;
    const r = xs.slice();
    r.push(x);
    return r;
  });
  B.set('get', (xs, i) => {
    if (i < 0n || i >= BigInt(xs.length)) return null;
    return xs[Number(i)];
  });
  B.set('first', (xs) => (xs.length === 0 ? null : xs[0]));
  B.set('last', (xs) => (xs.length === 0 ? null : xs[xs.length - 1]));
  B.set('take', (xs, n) => xs.slice(0, clampIndex(n, xs.length)));
  B.set('drop', (xs, n) => xs.slice(clampIndex(n, xs.length)));
  B.set('reverse', (xs) => xs.slice().reverse());
  B.set('sort', (xs) => {
    const r = xs.slice();
    if (r.length < 2) return r;
    // Array.prototype.sort is stable.
    if (typeof r[0] === 'string') r.sort(sortStrCmp);
    else r.sort(cmpInt);
    return r;
  });
  B.set('distinct', (xs) => {
    const seen = new Set();
    const out = [];
    for (let i = 0; i < xs.length; i++) {
      const key = canon(xs[i]);
      if (!seen.has(key)) {
        seen.add(key);
        out.push(xs[i]);
      }
    }
    return out;
  });

  // --- Map
  B.set('map_empty', () => new Map());
  B.set('map_get', (m, k) => (m.has(k) ? m.get(k) : null));
  B.set('map_put', (m, k, v) => {
    if (!m.has(k) && m.size >= MAX_LEN) throw RESOURCE_LIMIT;
    const r = new Map(m);
    r.set(k, v);
    return r;
  });
  B.set('map_del', (m, k) => {
    const r = new Map(m);
    r.delete(k);
    return r;
  });
  B.set('map_has', (m, k) => m.has(k));
  B.set('map_keys', (m) => Array.from(m.keys()).sort(cmpStr));
  B.set('map_values', (m) => Array.from(m.keys()).sort(cmpStr).map((k) => m.get(k)));

  return B;
}

// ---------------------------------------------------------------------------
// Calendar (proleptic Gregorian)
// ---------------------------------------------------------------------------

// Day number of a civil date (days since 1970-01-01; only differences are used).
function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

// "YYYY-MM-DD" -> day number, or null when it is not a real date with year 0001..9999.
function parseDate(s) {
  if (typeof s !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(s)) return null;
  const y = Number(s.slice(0, 4));
  const m = Number(s.slice(5, 7));
  const d = Number(s.slice(8, 10));
  if (y < 1 || m < 1 || m > 12 || d < 1) return null;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
  if (d > dim) return null;
  return daysFromCivil(y, m, d);
}

// ---------------------------------------------------------------------------
// The ribosome
// ---------------------------------------------------------------------------

const REPLY_INVALID_MESSAGE = '{"error":"invalid_message","ok":false}';
const REPLY_INVALID_INPUT = '{"error":"invalid_input","ok":false}';
const REPLY_UNKNOWN_COMMAND = '{"error":"unknown_command","ok":false}';
const REPLY_RESOURCE_LIMIT = '{"error":"resource_limit","ok":false}';
const REPLY_FROM_FUTURE = '{"error":"snapshot_from_future","ok":false}';
const REPLY_INTERNAL = '{"error":"internal_error","ok":false}';

function errorReply(name) {
  return '{"error":' + JSON.stringify(name) + ',"ok":false}';
}

function okReply(value) {
  return '{"ok":true,"result":' + canon(value) + '}';
}

class Ribosome {
  constructor(genome, shadow, driftUtf16) {
    this.shadow = shadow;           // BigInt, shadowing happens when > 0
    this.driftUtf16 = driftUtf16;   // boolean
    this.builtins = makeBuiltins(driftUtf16);
    this.keyStrCmp = driftUtf16 ? cmpUtf16 : cmpStr;

    this.name = genome.get('name');
    this.hash = genome.get('hash');

    // types: Name -> [[field, Type], ...]
    this.types = new Map();
    for (const [tn, t] of genome.get('types') || new Map()) this.types.set(tn, t.get('fields'));

    // schemas: S -> { latest, versions: "v" -> {fields, checks}, lenses: "v" -> {up, down} }
    this.schemas = new Map();
    for (const [sn, s] of genome.get('schemas') || new Map()) {
      const versions = new Map();
      for (const [vk, v] of s.get('versions')) {
        versions.set(vk, {
          fields: v.get('fields'),
          checks: (v.get('checks') || []).map((c) => this.compile(c)),
        });
      }
      const lenses = new Map();
      for (const [lk, l] of s.get('lenses') || new Map()) {
        const dir = (d) => (d ? { param: d.get('param'), body: this.compileBody(d.get('body')) } : null);
        lenses.set(lk, { up: dir(l.get('up')), down: dir(l.get('down')) });
      }
      this.schemas.set(sn, { name: sn, latest: Number(s.get('latest')), versions, lenses });
    }
    this.schemaNames = Array.from(this.schemas.keys()).sort(cmpStr);

    // fns: name -> { params: [names], body }
    this.fns = new Map();
    for (const [fname, f] of genome.get('fns') || new Map()) {
      this.fns.set(fname, {
        params: f.get('params').map((p) => p[0]),
        body: this.compileBody(f.get('body')),
      });
    }

    // genes: name -> { name, params, alleles: [{name, body}], safe: index, active: index, counter }
    this.genes = new Map();
    for (const [gname, g] of genome.get('genes') || new Map()) {
      const alleles = g.get('alleles').map((a) => ({
        name: a.get('name'),
        safe: a.get('safe') === true,
        body: this.compileBody(a.get('body')),
      }));
      this.genes.set(gname, {
        name: gname,
        params: g.get('params').map((p) => p[0]),
        alleles,
        safe: alleles.findIndex((a) => a.safe),
        active: 0,
        counter: 0n,
      });
    }

    // state declarations
    const st = genome.get('state') || new Map();
    this.truth = (st.get('truth') || []).map((t) => ({
      name: t.get('name'),
      type: t.get('type'),
      init: this.compile(t.get('init')),
    }));
    this.derived = (st.get('derived') || []).map((d) => ({
      name: d.get('name'),
      type: d.get('type'),
      rebuild: this.compile(d.get('rebuild')),
    }));
    this.truthByName = new Map(this.truth.map((t) => [t.name, t]));
    this.derivedByName = new Map(this.derived.map((d) => [d.name, d]));

    // commands: name -> { params: [[name, Type]], steps, ok }
    this.commands = new Map();
    for (const [cname, c] of genome.get('commands') || new Map()) {
      this.commands.set(cname, {
        params: c.get('params'),
        steps: (c.get('steps') || []).map((s) => {
          switch (s[0]) {
            case 'let': return { kind: 'let', name: s[1], expr: this.compile(s[2]) };
            case 'set': return { kind: 'set', name: s[1], expr: this.compile(s[2]) };
            case 'require': return { kind: 'require', expr: this.compile(s[2]), error: s[3] };
            default: return { kind: 'bad', what: String(s[0]) };
          }
        }),
        ok: this.compile(c.get('ok')),
      });
    }

    this.expires = (genome.get('expires') || []).map((e) => ({
      date: e.get('date'),
      id: e.get('id'),
      day: parseDate(e.get('date')),
    }));

    this.quarantine = [];     // raw quarantine entries (Maps)
    this.events = [];         // event Maps
    // Start-up (section 8): the initial state is evaluated once. Section 9 makes no exception for
    // gene calls made by init/rebuild expressions, so they count (counter, switch, event) like any other.
    this.initial = this.initialState();
    this.state = new Map(this.initial);   // variable -> value (truth and derived)
  }

  // -------------------------------------------------------------------------
  // Expression compiler: Expr -> (env: Map) => value
  // -------------------------------------------------------------------------

  compileBody(body) {
    const lets = (body.get('lets') || []).map((l) => [l[0], this.compile(l[1])]);
    const ret = this.compile(body.get('ret'));
    if (lets.length === 0) return ret;
    return (env) => {
      for (let i = 0; i < lets.length; i++) env.set(lets[i][0], lets[i][1](env));
      return ret(env);
    };
  }

  compileFields(m) {
    const out = [];
    for (const [f, e] of m) out.push([f, this.compile(e)]);
    return out;
  }

  compile(node) {
    const self = this;
    const kind = node[0];
    switch (kind) {
      case 'int': {
        const v = typeof node[1] === 'bigint' ? node[1] : BigInt(node[1]);
        return () => v;
      }
      case 'str': {
        const v = node[1];
        return () => v;
      }
      case 'bool': {
        const v = node[1] === true;
        return () => v;
      }
      case 'none':
        return () => null;
      case 'var': {
        const name = node[1];
        return (env) => {
          const v = env.get(name);
          if (v === undefined) throw new Error('internal: unbound variable ' + name);
          return v;
        };
      }
      case 'field': {
        const e = this.compile(node[1]);
        const f = node[2];
        return (env) => {
          const v = e(env).get(f);
          if (v === undefined) throw new Error('internal: record has no field ' + f);
          return v;
        };
      }
      case 'rec': {
        const fields = this.compileFields(node[2]);
        return (env) => {
          const m = new Map();
          for (let i = 0; i < fields.length; i++) m.set(fields[i][0], fields[i][1](env));
          return m;
        };
      }
      case 'with': {
        const e = this.compile(node[1]);
        const fields = this.compileFields(node[2]);
        return (env) => {
          const m = new Map(e(env));
          for (let i = 0; i < fields.length; i++) m.set(fields[i][0], fields[i][1](env));
          return m;
        };
      }
      case 'list': {
        const items = node[1].map((x) => this.compile(x));
        return (env) => {
          const r = new Array(items.length);
          for (let i = 0; i < items.length; i++) r[i] = items[i](env);
          return r;
        };
      }
      case 'if': {
        const c = this.compile(node[2]);
        const a = this.compile(node[3]);
        const b = this.compile(node[4]);
        return (env) => (c(env) === true ? a(env) : b(env));
      }
      case 'when': {
        const e = this.compile(node[2]);
        const name = node[3];
        const a = this.compile(node[4]);
        const b = this.compile(node[5]);
        return (env) => {
          const v = e(env);
          if (v === null) return b(env);
          const had = env.has(name);
          const old = env.get(name);
          env.set(name, v);
          try {
            return a(env);
          } finally {
            if (had) env.set(name, old); else env.delete(name);
          }
        };
      }
      case 'elvis': {
        const a = this.compile(node[2]);
        const b = this.compile(node[3]);
        return (env) => {
          const v = a(env);
          return v !== null ? v : b(env);
        };
      }
      case 'and': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => a(env) === true && b(env) === true;
      }
      case 'or': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => a(env) === true || b(env) === true;
      }
      case 'not': {
        const a = this.compile(node[1]);
        return (env) => a(env) !== true;
      }
      case 'eq': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => { const x = a(env); return deepEq(x, b(env)); };
      }
      case 'ne': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => { const x = a(env); return !deepEq(x, b(env)); };
      }
      case 'lt':
      case 'le':
      case 'gt':
      case 'ge': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        const test = kind === 'lt' ? (c) => c < 0 : kind === 'le' ? (c) => c <= 0 : kind === 'gt' ? (c) => c > 0 : (c) => c >= 0;
        return (env) => {
          const x = a(env);
          const y = b(env);
          return test(typeof x === 'string' ? cmpStr(x, y) : cmpInt(x, y));
        };
      }
      case 'add': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => { const x = a(env); return checkInt(x + b(env)); };
      }
      case 'sub': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => { const x = a(env); return checkInt(x - b(env)); };
      }
      case 'mul': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => { const x = a(env); return checkInt(x * b(env)); };
      }
      case 'neg': {
        const a = this.compile(node[1]);
        return (env) => checkInt(-a(env));
      }
      case 'cat': {
        const a = this.compile(node[1]);
        const b = this.compile(node[2]);
        return (env) => {
          const x = a(env);
          const y = b(env);
          if (typeof x === 'string') {
            if (x.length + y.length > MAX_LEN && cpLen(x) + cpLen(y) > MAX_LEN) throw RESOURCE_LIMIT;
            return x + y;
          }
          if (x.length + y.length > MAX_LEN) throw RESOURCE_LIMIT;
          return x.concat(y);
        };
      }
      case 'for': {
        const x = node[1];
        const xs = this.compile(node[2]);
        const cond = node[3] === null ? null : this.compile(node[3]);
        const y = this.compile(node[4]);
        return (env) => {
          const list = xs(env);
          const out = [];
          const had = env.has(x);
          const old = env.get(x);
          try {
            for (let i = 0; i < list.length; i++) {
              env.set(x, list[i]);
              if (cond === null || cond(env) === true) out.push(y(env));
            }
          } finally {
            if (had) env.set(x, old); else env.delete(x);
          }
          return out;
        };
      }
      case 'any':
      case 'all':
      case 'count':
      case 'find': {
        const x = node[1];
        const xs = this.compile(node[2]);
        const cond = node[3] === null ? () => true : this.compile(node[3]);
        return (env) => {
          const list = xs(env);
          const had = env.has(x);
          const old = env.get(x);
          try {
            if (kind === 'any') {
              for (let i = 0; i < list.length; i++) {
                env.set(x, list[i]);
                if (cond(env) === true) return true;
              }
              return false;
            }
            if (kind === 'all') {
              for (let i = 0; i < list.length; i++) {
                env.set(x, list[i]);
                if (cond(env) !== true) return false;
              }
              return true;
            }
            if (kind === 'count') {
              let c = 0;
              for (let i = 0; i < list.length; i++) {
                env.set(x, list[i]);
                if (cond(env) === true) c++;
              }
              return BigInt(c);
            }
            for (let i = 0; i < list.length; i++) {
              env.set(x, list[i]);
              if (cond(env) === true) return list[i];
            }
            return null;
          } finally {
            if (had) env.set(x, old); else env.delete(x);
          }
        };
      }
      case 'fold': {
        const accName = node[1];
        const init = this.compile(node[2]);
        const x = node[3];
        const xs = this.compile(node[4]);
        const body = this.compile(node[5]);
        return (env) => {
          let a = init(env);
          const list = xs(env);
          const hadAcc = env.has(accName);
          const oldAcc = env.get(accName);
          const hadX = env.has(x);
          const oldX = env.get(x);
          try {
            for (let i = 0; i < list.length; i++) {
              env.set(x, list[i]);
              env.set(accName, a);
              a = body(env);
            }
          } finally {
            if (hadX) env.set(x, oldX); else env.delete(x);
            if (hadAcc) env.set(accName, oldAcc); else env.delete(accName);
          }
          return a;
        };
      }
      case 'sort': {
        const x = node[1];
        const xs = this.compile(node[2]);
        const keys = node[3].map((k) => this.compile(k));
        const nk = keys.length;
        const strCmp = this.keyStrCmp;
        return (env) => {
          const list = xs(env);
          const rows = new Array(list.length);
          const had = env.has(x);
          const old = env.get(x);
          try {
            for (let i = 0; i < list.length; i++) {
              env.set(x, list[i]);
              const ks = new Array(nk);
              for (let k = 0; k < nk; k++) ks[k] = keys[k](env);
              rows[i] = { el: list[i], ks };
            }
          } finally {
            if (had) env.set(x, old); else env.delete(x);
          }
          rows.sort((p, q) => {
            for (let k = 0; k < nk; k++) {
              const u = p.ks[k];
              const v = q.ks[k];
              const c = typeof u === 'string' ? strCmp(u, v) : cmpInt(u, v);
              if (c !== 0) return c;
            }
            return 0;
          });
          const out = new Array(rows.length);
          for (let i = 0; i < rows.length; i++) out[i] = rows[i].el;
          return out;
        };
      }
      case 'call': {
        const fname = node[1];
        const args = node[2].map((a) => this.compile(a));
        return (env) => {
          const vals = new Array(args.length);
          for (let i = 0; i < args.length; i++) vals[i] = args[i](env);
          const fn = self.fns.get(fname);
          if (fn === undefined) throw new Error('internal: unknown function ' + fname);
          const nenv = new Map();
          for (let i = 0; i < fn.params.length; i++) nenv.set(fn.params[i], vals[i]);
          return fn.body(nenv);
        };
      }
      case 'gene': {
        const gname = node[1];
        const args = node[2].map((a) => this.compile(a));
        return (env) => {
          const vals = new Array(args.length);
          for (let i = 0; i < args.length; i++) vals[i] = args[i](env);
          return self.callGene(gname, vals);
        };
      }
      case 'builtin': {
        const bname = node[1];
        const args = node[2].map((a) => this.compile(a));
        const fn = this.builtins.get(bname);
        if (fn === undefined) return () => { throw new Error('internal: unknown builtin ' + bname); };
        switch (args.length) {
          case 0: return () => fn();
          case 1: { const a0 = args[0]; return (env) => fn(a0(env)); }
          case 2: {
            const a0 = args[0];
            const a1 = args[1];
            return (env) => { const v0 = a0(env); return fn(v0, a1(env)); };
          }
          case 3: {
            const a0 = args[0];
            const a1 = args[1];
            const a2 = args[2];
            return (env) => { const v0 = a0(env); const v1 = a1(env); return fn(v0, v1, a2(env)); };
          }
          default:
            return (env) => {
              const vals = new Array(args.length);
              for (let i = 0; i < args.length; i++) vals[i] = args[i](env);
              return fn(...vals);
            };
        }
      }
      case 'up': {
        const S = node[1];
        const from = Number(node[2]);
        const to = Number(node[3]);
        const e = this.compile(node[4]);
        return (env) => self.applyUp(S, from, to, e(env));
      }
      case 'down': {
        const S = node[1];
        const from = Number(node[2]);
        const to = Number(node[3]);
        const e = this.compile(node[4]);
        return (env) => self.applyDown(S, from, to, e(env));
      }
      default:
        return () => { throw new Error('internal: unknown expression node ' + String(kind)); };
    }
  }

  // Lenses from, from+1, ..., to-1 in the up direction.
  applyUp(S, from, to, rec) {
    const sch = this.schemas.get(S);
    let r = rec;
    for (let v = from; v < to; v++) {
      const lens = sch.lenses.get(String(v)).up;
      r = lens.body(new Map([[lens.param, r]]));
    }
    return r;
  }

  // Lenses from-1, from-2, ..., to in the down direction.
  applyDown(S, from, to, rec) {
    const sch = this.schemas.get(S);
    let r = rec;
    for (let v = from - 1; v >= to; v--) {
      const lens = sch.lenses.get(String(v)).down;
      r = lens.body(new Map([[lens.param, r]]));
    }
    return r;
  }

  // Section 9.
  callGene(gname, vals) {
    const g = this.genes.get(gname);
    if (g === undefined) throw new Error('internal: unknown gene ' + gname);
    g.counter += 1n;
    const call = g.counter;
    const activeIndex = g.active;
    const active = g.alleles[activeIndex];
    const mkEnv = () => {
      const env = new Map();
      for (let i = 0; i < g.params.length; i++) env.set(g.params[i], vals[i]);
      return env;
    };
    const result = active.body(mkEnv());
    if (g.safe >= 0 && activeIndex !== g.safe && this.shadow > 0n && call % this.shadow === 0n) {
      const safe = g.alleles[g.safe];
      const safeResult = safe.body(mkEnv());
      if (!deepEq(result, safeResult)) {
        this.events.push(obj({
          call,
          from: active.name,
          gene: g.name,
          kind: 'allele_switch',
          reason: 'mismatch',
          to: safe.name,
        }));
        g.active = g.safe;
        return safeResult;
      }
    }
    return result;
  }

  // -------------------------------------------------------------------------
  // Typed decoding (section 7)
  // -------------------------------------------------------------------------

  decode(t, j, checks) {
    if (typeof t === 'string') {
      switch (t) {
        case 'Int':
          if (typeof j !== 'bigint' || j >= INT_LIMIT || j <= -INT_LIMIT) throw BAD_INPUT;
          return j;
        case 'Str':
          if (typeof j !== 'string' || cpLenExceeds(j, MAX_LEN)) throw BAD_INPUT;
          return j;
        case 'Bool':
          if (typeof j !== 'boolean') throw BAD_INPUT;
          return j;
        default:
          throw new Error('internal: unknown type ' + t);
      }
    }
    switch (t[0]) {
      case 'opt':
        return j === null ? null : this.decode(t[1], j, checks);
      case 'list': {
        if (!Array.isArray(j) || j.length > MAX_LEN) throw BAD_INPUT;
        const out = new Array(j.length);
        for (let i = 0; i < j.length; i++) out[i] = this.decode(t[1], j[i], checks);
        return out;
      }
      case 'map': {
        if (!(j instanceof Map) || j.size > MAX_LEN) throw BAD_INPUT;
        const out = new Map();
        for (const [k, v] of j) out.set(k, this.decode(t[1], v, checks));
        return out;
      }
      case 'rec': {
        const fields = this.types.get(t[1]);
        if (fields === undefined) throw new Error('internal: unknown record type ' + t[1]);
        return this.decodeFields(fields, j, checks);
      }
      case 'schema':
        return this.decodeSchema(t[1], String(t[2]), j, checks);
      default:
        throw new Error('internal: unknown type ' + String(t[0]));
    }
  }

  decodeFields(fields, j, checks) {
    if (!(j instanceof Map) || j.size !== fields.length) throw BAD_INPUT;
    const out = new Map();
    for (let i = 0; i < fields.length; i++) {
      const fname = fields[i][0];
      if (!j.has(fname)) throw BAD_INPUT;
      out.set(fname, this.decode(fields[i][1], j.get(fname), checks));
    }
    return out;
  }

  decodeSchema(S, versionKey, j, checks) {
    const sch = this.schemas.get(S);
    if (sch === undefined) throw new Error('internal: unknown schema ' + S);
    const ver = sch.versions.get(versionKey);
    if (ver === undefined) throw new Error('internal: unknown schema version ' + S + ' ' + versionKey);
    const rec = this.decodeFields(ver.fields, j, checks);
    if (checks && !this.runChecks(ver, rec)) throw BAD_INPUT;
    return rec;
  }

  // All checks of a schema version must be true; ResourceLimit counts as false.
  runChecks(ver, rec) {
    for (let i = 0; i < ver.checks.length; i++) {
      let ok;
      try {
        ok = ver.checks[i](new Map(rec));
      } catch (e) {
        if (e !== RESOURCE_LIMIT) throw e;
        ok = false;
      }
      if (ok !== true) return false;
    }
    return true;
  }

  // -------------------------------------------------------------------------
  // State
  // -------------------------------------------------------------------------

  truthEnv(lookup) {
    const env = new Map();
    for (let i = 0; i < this.truth.length; i++) env.set(this.truth[i].name, lookup(this.truth[i].name));
    return env;
  }

  initialState() {
    const st = new Map();
    for (const t of this.truth) st.set(t.name, t.init(new Map()));
    const derivedValues = [];
    for (const d of this.derived) derivedValues.push(d.rebuild(this.truthEnv((n) => st.get(n))));
    for (let i = 0; i < this.derived.length; i++) st.set(this.derived[i].name, derivedValues[i]);
    return st;
  }

  resetGenes() {
    for (const g of this.genes.values()) {
      g.active = 0;
      g.counter = 0n;
    }
  }

  // @reset (section 10): state = initial state (the value computed at start-up; values are
  // immutable, so it is not evaluated again and no gene is called here), quarantine = [],
  // events = [], every gene back to its first allele with counter 0.
  reset() {
    // v0.1 (patched after delivery): after @reset the executor is indistinguishable from a freshly started one.
    this.quarantine = [];
    this.events = [];
    this.resetGenes();
    this.initial = this.initialState();
    this.state = new Map(this.initial);
  }

  expression() {
    const m = new Map();
    for (const g of this.genes.values()) m.set(g.name, g.alleles[g.active].name);
    return m;
  }

  schemaVersions() {
    const m = new Map();
    for (const s of this.schemas.values()) m.set(s.name, BigInt(s.latest));
    return m;
  }

  // -------------------------------------------------------------------------
  // Message handling (sections 7, 8, 10)
  // -------------------------------------------------------------------------

  // text: the decoded line. Returns the reply text (without the newline).
  handleText(text) {
    let msg;
    try {
      msg = parseJson(text, 64);
    } catch (e) {
      if (e === BAD_JSON) return REPLY_INVALID_MESSAGE;
      throw e;
    }
    if (!(msg instanceof Map)) return REPLY_INVALID_MESSAGE;
    const cmd = msg.get('cmd');
    if (typeof cmd !== 'string') return REPLY_INVALID_MESSAGE;
    for (const k of msg.keys()) if (k !== 'cmd' && k !== 'args') return REPLY_INVALID_MESSAGE;
    let args;
    if (msg.has('args')) {
      args = msg.get('args');
      if (!(args instanceof Map)) return REPLY_INVALID_MESSAGE;
    } else {
      args = new Map();
    }
    if (cmd.startsWith('@')) return this.hostCommand(cmd, args);
    return this.userCommand(cmd, args);
  }

  userCommand(name, args) {
    const cmd = this.commands.get(name);
    if (cmd === undefined) return REPLY_UNKNOWN_COMMAND;

    // 2. arguments
    const params = cmd.params;
    if (args.size !== params.length) return REPLY_INVALID_INPUT;
    for (let i = 0; i < params.length; i++) if (!args.has(params[i][0])) return REPLY_INVALID_INPUT;
    const values = new Array(params.length);
    try {
      for (let i = 0; i < params.length; i++) values[i] = this.decode(params[i][1], args.get(params[i][0]), true);
    } catch (e) {
      if (e === BAD_INPUT) return REPLY_INVALID_INPUT;
      throw e;
    }

    // 3. steps
    const env = new Map(this.state);
    for (let i = 0; i < params.length; i++) env.set(params[i][0], values[i]);
    const pending = new Map();
    const setHere = new Set();
    try {
      for (const step of cmd.steps) {
        if (step.kind === 'let') {
          env.set(step.name, step.expr(env));
        } else if (step.kind === 'set') {
          const v = step.expr(env);
          env.set(step.name, v);
          pending.set(step.name, v);
          setHere.add(step.name);
          if (this.truthByName.has(step.name)) {
            for (const d of this.derived) {
              if (setHere.has(d.name)) continue;
              const tenv = this.truthEnv((n) => (pending.has(n) ? pending.get(n) : this.state.get(n)));
              const dv = d.rebuild(tenv);
              env.set(d.name, dv);
              pending.set(d.name, dv);
            }
          }
        } else if (step.kind === 'require') {
          if (step.expr(env) !== true) return errorReply(step.error);
        } else {
          throw new Error('internal: unknown step ' + step.what);
        }
      }
      // 4. result, commit
      const result = cmd.ok(env);
      const reply = okReply(result);
      for (const [k, v] of pending) this.state.set(k, v);
      return reply;
    } catch (e) {
      if (e === RESOURCE_LIMIT) return REPLY_RESOURCE_LIMIT;
      throw e;
    }
  }

  hostCommand(cmd, args) {
    switch (cmd) {
      case '@reset':
        if (args.size !== 0) return REPLY_INVALID_INPUT;
        this.reset();
        return okReply(null);
      case '@snapshot':
        if (args.size !== 0) return REPLY_INVALID_INPUT;
        return okReply(this.snapshot());
      case '@status':
        return this.hostStatus(args);
      case '@verify':
        return this.hostVerify(args);
      case '@corrupt_derived':
        return this.hostCorrupt(args);
      case '@load':
        try {
          return this.hostLoad(args);
        } catch (e) {
          if (e === RESOURCE_LIMIT) return REPLY_RESOURCE_LIMIT;
          if (e === BAD_INPUT) return REPLY_INVALID_INPUT;
          throw e;
        }
      default:
        return REPLY_UNKNOWN_COMMAND;
    }
  }

  snapshot() {
    const truth = new Map();
    for (const t of this.truth) truth.set(t.name, this.state.get(t.name));
    return obj({
      expression: this.expression(),
      genome: this.name,
      hash: this.hash,
      nawa: 0n,
      quarantine: this.quarantine,
      schemas: this.schemaVersions(),
      truth,
    });
  }

  hostStatus(args) {
    if (args.size !== 1 || !args.has('today')) return REPLY_INVALID_INPUT;
    const today = parseDate(args.get('today'));
    if (today === null) return REPLY_INVALID_INPUT;
    const rows = this.expires.map((e) => ({ date: e.date, id: e.id, days: e.day - today }));
    rows.sort((a, b) => cmpStr(a.date, b.date) || cmpStr(a.id, b.id));
    let next = null;
    for (const r of rows) if (next === null || r.days < next) next = r.days;
    return okReply(obj({
      events: this.events,
      expires: rows.map((r) => obj({ date: r.date, days: BigInt(r.days), id: r.id })),
      expression: this.expression(),
      genome: this.name,
      hash: this.hash,
      next_expiry_days: next === null ? null : BigInt(next),
      quarantined: BigInt(this.quarantine.length),
      schemas: this.schemaVersions(),
    }));
  }

  hostVerify(args) {
    if (args.size !== 0) return REPLY_INVALID_INPUT;
    const healed = [];
    try {
      for (const d of this.derived) {
        const fresh = d.rebuild(this.truthEnv((n) => this.state.get(n)));
        if (!deepEq(fresh, this.state.get(d.name))) {
          this.state.set(d.name, fresh);
          this.events.push(obj({ kind: 'derived_healed', name: d.name }));
          healed.push(d.name);
        }
      }
    } catch (e) {
      if (e === RESOURCE_LIMIT) return REPLY_RESOURCE_LIMIT;
      throw e;
    }
    return okReply(obj({ healed }));
  }

  hostCorrupt(args) {
    if (args.size !== 2 || !args.has('name') || !args.has('value')) return REPLY_INVALID_INPUT;
    const name = args.get('name');
    if (typeof name !== 'string') return REPLY_INVALID_INPUT;
    const d = this.derivedByName.get(name);
    if (d === undefined) return REPLY_INVALID_INPUT;
    let v;
    try {
      v = this.decode(d.type, args.get('value'), true);
    } catch (e) {
      if (e === BAD_INPUT) return REPLY_INVALID_INPUT;
      throw e;
    }
    this.state.set(name, v);
    return okReply(null);
  }

  // Type ["list", ["schema", S, _]] or ["map", ["schema", S, _]] -> { kind, schema }, else null.
  recordContainer(type) {
    if (Array.isArray(type) && (type[0] === 'list' || type[0] === 'map') &&
        Array.isArray(type[1]) && type[1][0] === 'schema') {
      return { kind: type[0], schema: type[1][1] };
    }
    return null;
  }

  // Migrate one raw element stored at `version` of schema S to the latest version.
  migrate(S, version, raw) {
    const sch = this.schemas.get(S);
    let rec;
    try {
      rec = this.decodeSchema(S, String(version), raw, false);
    } catch (e) {
      if (e !== BAD_INPUT) throw e;
      return { ok: false, reason: 'malformed' };
    }
    try {
      rec = this.applyUp(S, version, sch.latest, rec);
    } catch (e) {
      if (e !== RESOURCE_LIMIT) throw e;
      return { ok: false, reason: 'resource' };
    }
    if (!this.runChecks(sch.versions.get(String(sch.latest)), rec)) return { ok: false, reason: 'check' };
    return { ok: true, value: rec };
  }

  hostLoad(args) {
    if (args.size !== 1 || !args.has('snapshot')) return REPLY_INVALID_INPUT;
    const X = args.get('snapshot');

    // 1. shape
    if (!(X instanceof Map)) return REPLY_INVALID_INPUT;
    if (X.get('nawa') !== 0n) return REPLY_INVALID_INPUT;
    if (X.get('genome') !== this.name) return REPLY_INVALID_INPUT;
    const xSchemas = X.get('schemas');
    const xTruth = X.get('truth');
    if (!(xSchemas instanceof Map) || !(xTruth instanceof Map)) return REPLY_INVALID_INPUT;
    const xQuarantine = X.has('quarantine') ? X.get('quarantine') : [];
    if (!Array.isArray(xQuarantine)) return REPLY_INVALID_INPUT;

    // 2. schema versions
    const V = new Map();
    for (const S of this.schemaNames) {
      const latest = this.schemas.get(S).latest;
      if (xSchemas.has(S)) {
        const v = xSchemas.get(S);
        if (typeof v !== 'bigint' || v < 1n) return REPLY_INVALID_INPUT;
        if (v > BigInt(latest)) return REPLY_FROM_FUTURE;
        V.set(S, Number(v));
      } else {
        V.set(S, latest);
      }
    }

    // 3. truth keys
    if (xTruth.size !== this.truth.length) return REPLY_INVALID_INPUT;
    for (const t of this.truth) if (!xTruth.has(t.name)) return REPLY_INVALID_INPUT;

    // 4. truth values, migrating schema records
    const newTruth = new Map();
    const created = [];
    let loaded = 0;
    const entry = (key, reason, record, schema, varName, version) => obj({
      key, reason, record, schema, var: varName, version: BigInt(version),
    });
    for (const t of this.truth) {
      const raw = xTruth.get(t.name);
      const rc = this.recordContainer(t.type);
      if (rc !== null && rc.kind === 'list') {
        if (!Array.isArray(raw) || raw.length > MAX_LEN) return REPLY_INVALID_INPUT;
        const version = V.get(rc.schema);
        const out = [];
        for (let i = 0; i < raw.length; i++) {
          const r = this.migrate(rc.schema, version, raw[i]);
          if (r.ok) { out.push(r.value); loaded++; }
          else created.push(entry(null, r.reason, raw[i], rc.schema, t.name, version));
        }
        newTruth.set(t.name, out);
      } else if (rc !== null && rc.kind === 'map') {
        if (!(raw instanceof Map)) return REPLY_INVALID_INPUT;
        const version = V.get(rc.schema);
        const out = new Map();
        const keys = Array.from(raw.keys()).sort(cmpStr);
        for (const k of keys) {
          const r = this.migrate(rc.schema, version, raw.get(k));
          if (r.ok) { out.set(k, r.value); loaded++; }
          else created.push(entry(k, r.reason, raw.get(k), rc.schema, t.name, version));
        }
        newTruth.set(t.name, out);
      } else {
        newTruth.set(t.name, this.decode(t.type, raw, true)); // BAD_INPUT -> invalid_input
      }
    }

    // 5. retry the old quarantine
    const kept = [];
    let restored = 0;
    for (const e of xQuarantine) {
      if (!(e instanceof Map) || e.size !== 6) return REPLY_INVALID_INPUT;
      for (const k of ['key', 'reason', 'record', 'schema', 'var', 'version']) {
        if (!e.has(k)) return REPLY_INVALID_INPUT;
      }
      const key = e.get('key');
      const reason = e.get('reason');
      const schema = e.get('schema');
      const varName = e.get('var');
      const version = e.get('version');
      if (typeof varName !== 'string') return REPLY_INVALID_INPUT;
      const t = this.truthByName.get(varName);
      if (t === undefined) return REPLY_INVALID_INPUT;
      const rc = this.recordContainer(t.type);
      if (rc === null || rc.schema !== schema) return REPLY_INVALID_INPUT;
      const latest = this.schemas.get(rc.schema).latest;
      if (typeof version !== 'bigint' || version < 1n || version > BigInt(latest)) return REPLY_INVALID_INPUT;
      if (key !== null && typeof key !== 'string') return REPLY_INVALID_INPUT;
      if (typeof reason !== 'string') return REPLY_INVALID_INPUT;

      const r = this.migrate(rc.schema, Number(version), e.get('record'));
      if (!r.ok) {
        kept.push(e);
      } else if (rc.kind === 'list') {
        const list = newTruth.get(varName);
        if (list.length >= MAX_LEN) throw RESOURCE_LIMIT;
        list.push(r.value);
        restored++;
      } else {
        const map = newTruth.get(varName);
        if (key === null || map.has(key)) {
          const c = new Map(e);
          c.set('reason', 'conflict');
          kept.push(c);
        } else {
          if (map.size >= MAX_LEN) throw RESOURCE_LIMIT;
          map.set(key, r.value);
          restored++;
        }
      }
    }
    const newQuarantine = created.concat(kept);

    // 6. derived variables, events, genes
    const derivedValues = [];
    for (const d of this.derived) derivedValues.push(d.rebuild(this.truthEnv((n) => newTruth.get(n))));
    const st = new Map(newTruth);
    for (let i = 0; i < this.derived.length; i++) st.set(this.derived[i].name, derivedValues[i]);

    this.state = st;
    this.quarantine = newQuarantine;
    this.events = [];
    this.resetGenes();
    const xExpression = X.get('expression');
    if (X.get('hash') === this.hash && xExpression instanceof Map) {
      for (const g of this.genes.values()) {
        const want = xExpression.get(g.name);
        if (typeof want !== 'string') continue;
        const idx = g.alleles.findIndex((a) => a.name === want);
        if (idx >= 0) g.active = idx;
      }
    }
    return okReply(obj({
      loaded: BigInt(loaded),
      quarantined: BigInt(newQuarantine.length),
      restored: BigInt(restored),
    }));
  }
}

// ---------------------------------------------------------------------------
// Command line and I/O (section 1)
// ---------------------------------------------------------------------------

function fail(msg) {
  process.stderr.write('ribosome: ' + msg + '\n');
  process.exit(2);
}

function parseArgs(argv) {
  let genomePath = null;
  let shadow = 1n;
  let drift = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--shadow' || a.startsWith('--shadow=')) {
      const v = a === '--shadow' ? argv[++i] : a.slice('--shadow='.length);
      if (v === undefined || !/^-?[0-9]+$/.test(v)) fail('--shadow needs an integer');
      shadow = BigInt(v);
    } else if (a === '--drift' || a.startsWith('--drift=')) {
      const v = a === '--drift' ? argv[++i] : a.slice('--drift='.length);
      if (v !== 'utf16_sort') fail('unknown --drift value: ' + String(v));
      drift = true;
    } else if (genomePath === null) {
      genomePath = a;
    } else {
      fail('unexpected argument: ' + a);
    }
  }
  if (genomePath === null) fail('usage: ribosome GENOME.json [--shadow N] [--drift utf16_sort]');
  return { genomePath, shadow, drift };
}

const sleepCell = new Int32Array(new SharedArrayBuffer(4));

function writeOut(text) {
  const buf = Buffer.from(text, 'utf8');
  let off = 0;
  while (off < buf.length) {
    try {
      off += fs.writeSync(1, buf, off, buf.length - off);
    } catch (e) {
      if (e.code === 'EAGAIN') { Atomics.wait(sleepCell, 0, 0, 1); continue; }
      if (e.code === 'EPIPE') process.exit(0);
      throw e;
    }
  }
}

function isBlank(buf) {
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b !== 0x20 && !(b >= 0x09 && b <= 0x0D)) return false;
  }
  return true;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

  let ribosome;
  try {
    const genome = parseJson(utf8.decode(fs.readFileSync(opts.genomePath)), Infinity);
    ribosome = new Ribosome(genome, opts.shadow, opts.drift);
  } catch (e) {
    fail('cannot load genome: ' + (e && e.stack ? e.stack : String(e)));
  }

  const processLine = (buf) => {
    if (isBlank(buf)) return;
    let reply;
    let text = null;
    try {
      text = utf8.decode(buf);
    } catch (e) {
      reply = REPLY_INVALID_MESSAGE;
    }
    if (text !== null) {
      try {
        reply = ribosome.handleText(text);
      } catch (e) {
        // The spec defines no behaviour for genomes that are not well typed; keep serving.
        process.stderr.write('ribosome: internal error: ' + (e && e.stack ? e.stack : String(e)) + '\n');
        reply = REPLY_INTERNAL;
      }
    }
    writeOut(reply + '\n');
  };

  // Lines end with LF only; a partial last line (no LF before EOF) is still a line.
  let pending = [];
  process.stdin.on('data', (chunk) => {
    let start = 0;
    for (;;) {
      const nl = chunk.indexOf(0x0A, start);
      if (nl < 0) break;
      let line;
      if (pending.length > 0) {
        pending.push(chunk.subarray(start, nl));
        line = Buffer.concat(pending);
        pending = [];
      } else {
        line = chunk.subarray(start, nl);
      }
      processLine(line);
      start = nl + 1;
    }
    if (start < chunk.length) pending.push(chunk.subarray(start));
  });
  const finish = () => {
    if (pending.length > 0) {
      const line = Buffer.concat(pending);
      pending = [];
      processLine(line);
    }
  };
  process.stdin.on('end', finish);
  process.stdin.on('error', (e) => {
    // An unreadable stdin is treated like end of input.
    process.stderr.write('ribosome: stdin error: ' + String(e && e.message ? e.message : e) + '\n');
    finish();
  });
}

main();
