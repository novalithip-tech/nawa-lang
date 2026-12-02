#!/usr/bin/env python3
"""ISNAD verifier v0.7 (rules isnad-rules/0.7, format isnad-handoff/0.4)

Standalone reference verifier. Python standard library only for every check
except the optional Ed25519 signature check (needs the `cryptography`
package; if it is missing the signature is reported as NOT CHECKED and the
rest of the verification still runs). It never calls a language model.

Given a handoff bundle (an append-only, hash-chained event log plus an
evidence vault) it deterministically recomputes the status of every claim,
compiles the canonical context packet, and checks the certificate.
The normative rules are SPEC_AR.md sections 3 to 5.

Usage:
    python3 isnad_verify.py HANDOFF.md --anchor TRUST_ANCHOR.md
    python3 isnad_verify.py HANDOFF.md --json
    python3 isnad_verify.py HANDOFF.md --as-of 2026-12-01T00:00:00Z   (EXPLORE, never PASS)
    python3 isnad_verify.py --bundle bundle.json --as-of 2026-11-13T00:00:00Z

Exit codes: 0 = PASS, 1 = anything else.
"""
import hashlib
import json
import re
import sys
import bisect
import unicodedata
from functools import lru_cache

FORMAT = "isnad-handoff/0.4"
RULES_VERSION = "isnad-rules/0.7"

ROLE_GRADE = {"user": "A1", "user_file": "A2", "tool": "B",
              "assistant": "C", "assistant_file": "C"}
GRADE_RANK = {"A1": 0, "A2": 1, "B": 2, "C": 3}
EVENT_TYPES = {"EVIDENCE", "POLICY", "CLAIM", "SUPERSEDE", "RETRACT", "PROMOTE",
               "CONSTRAINT", "EXTRACTION"}
FACT_KINDS = {"fact", "decision", "requirement"}
WILL_KINDS = {"decision", "requirement"}
SOFT_KINDS = {"inference", "hypothesis", "proposal"}
KINDS = FACT_KINDS | SOFT_KINDS | {"reported"}
USABLE = {"ACTIVE", "DOWNGRADED"}
ZERO = "0" * 64
MAX_SAFE = 2 ** 53 - 1
KEY_MAX = 200
VALUE_MAX = 4000
TIME_RE = re.compile("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HEX64_RE = re.compile("^[0-9a-f]{64}$")
# Closed list of function words: a quote made only of these carries no authority.
STOPWORDS = frozenset("""
a an and are as at be been but by can could did do does for from had has have he her
his i if in into is it its may me might must my no not of on or our she should so than
that the their them then they this to up us was we were will with would yes you your
في من على إلى الى عن مع هذا هذه ذلك تلك هو هي هم هن انا أنا انت أنت نحن ما لا لم لن
قد كان كانت يكون ثم او أو ان أن إن كل بعض التي الذي الذين هل نعم بل لكن حتى عند
""".split())

# Explicit whitespace class so that every implementation normalizes identically.
_WS = re.compile("[ \\t\\n\\r\\f\\v\\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]+")


# ---------------------------------------------------------------- primitives
def canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_obj(obj):
    return sha(canon(obj))


@lru_cache(maxsize=8192)
def _norm(text):
    text = unicodedata.normalize("NFC", text)
    return _WS.sub(" ", text).strip(" ")


def norm(text):
    """NFC, one explicit whitespace class collapsed to a space, trimmed. Pure, so
    results for repeated evidence texts are cached (K3); the output is unchanged."""
    return _norm(text or "") if isinstance(text, str) else _norm_uncached(text)


def _norm_uncached(text):
    text = unicodedata.normalize("NFC", text or "")
    return _WS.sub(" ", text).strip(" ")


def merkle_root(hex_leaves):
    """RFC 6962 Merkle tree hash over hex leaf strings."""
    if not hex_leaves:
        return hashlib.sha256(b"").hexdigest()

    def mth(items):
        if len(items) == 1:
            return hashlib.sha256(b"\x00" + bytes.fromhex(items[0])).digest()
        k = 1
        while k * 2 < len(items):
            k *= 2
        return hashlib.sha256(b"\x01" + mth(items[:k]) + mth(items[k:])).digest()

    return mth(list(hex_leaves)).hex()


def event_id(event):
    return hash_obj({k: v for k, v in event.items() if k != "id"})


def checkpoint_of(cert):
    """The exact object that a signature covers."""
    return {f: cert[f] for f in ("format", "rules", "as_of", "event_count",
                                 "ledger_root", "head_event", "packet_sha256",
                                 "model_view_sha256")}


# Word characters are pinned to Unicode 15.1.0 (general category L, N or M), so the
# result never depends on the Unicode tables of the running Python or Node (T1).
# Encoding: comma-separated "gap.length" pairs in base 36; probes/gen_word_table.py
# regenerates it and checks its SHA-256.
UNICODE_PIN = "15.1.0"
WORD_TABLE = ("1c.9,7.p,6.p,1b.0,7.1,1.0,3.1,1.2,1.m,1.u,1.cp,4.b,e.4,7.0,1.0,h.38,1.1,2.3,1.0,6.0,1.2,1.0,1.j,1.2a,1.3u,1.4s,1.11,2.0,6.14,8.18,1.0,1.1,1.1,1.0,8.q,4.3,t.a,5.21,4.2t,1.7,2.9,1.i,2.0,g.1m,2.2s,e.1h,4.0,2.0,2.19,i.r,4.a,5.n,1.5,9.21,1.3k,2.9,1.i,1.7,2.1,2.l,1.6,1.0,3.3,2.8,2.1,2.3,8.0,4.1,1.4,2.b,2.5,2.0,1.0,2.2,1.5,4.1,2.l,1.6,1.1,1.1,1.1,2.0,1.4,4.1,2.2,3.0,7.3,1.0,7.f,b.2,1.8,1.2,1.l,1.6,1.1,1.4,2.9,1.2,1.2,2.0,f.3,2.9,9.6,1.2,1.7,2.1,2.l,1.6,1.1,1.4,2.8,2.1,2.2,7.2,4.1,1.4,2.9,1.6,a.1,1.5,3.2,1.3,3.1,1.0,1.1,3.1,3.2,3.b,4.4,3.2,1.3,2.0,6.0,e.c,d.c,1.2,1.m,1.f,2.8,1.2,1.3,7.1,1.2,2.0,2.3,2.9,8.6,1.3,1.7,1.2,1.m,1.9,1.4,2.8,1.2,1.3,7.1,6.1,1.3,2.9,1.2,c.c,1.2,1.1e,1.2,1.4,5.f,2.i,1.5,1.2,1.h,3.n,1.8,1.0,2.6,3.0,4.5,1.0,1.7,6.9,2.1,d.1l,5.e,1.9,13.1,1.0,1.4,1.n,1.0,1.m,2.4,1.0,1.6,1.9,2.3,w.0,n.1,6.j,1.0,1.0,1.0,4.9,1.z,4.j,1.h,1.z,9.0,1l.21,6.25,2.11,1.0,5.0,2.16,1.98,1.3,2.6,1.0,1.3,2.14,1.3,2.w,1.3,2.6,1.0,1.3,2.e,1.1k,1.3,2.1u,2.2,9.j,3.f,g.2d,2.5,3.h7,2.g,1.p,5.22,3.a,7.l,9.l,b.j,c.c,1.2,1.1,c.2b,3.0,4.1,2.9,6.9,h.2,1.a,6.2g,7.16,5.1x,a.u,1.b,4.b,a.13,2.4,b.17,4.p,6.a,11.r,4.1q,1.s,2.a,6.9,d.0,8.u,1d.24,3.9,h.8,c.37,c.1j,8.9,3.1c,2.8,7.16,2.2,g.2,1.12,5.et,2.5,2.11,2.5,2.7,1.0,1.0,1.0,1.u,2.1g,1.6,1.0,3.2,1.6,3.3,2.5,4.c,5.2,1.6,37.1,2.5,5.a,6.c,1f.w,h.0,4.0,2.9,1.0,3.4,6.0,1.0,1.0,1.3,1.a,2.3,5.4,4.0,1.1l,k6.1n,26.l,hi.t,vg.6c,6.8,9.0,2.11,1.0,5.0,2.1j,7.0,f.n,9.6,1.6,1.6,1.6,1.6,1.6,1.6,1.6,1.v,1b.0,d1.2,p.e,1.4,2.4,4.2d,2.1,2.2,1.2h,1.3,5.16,1.2l,3.3,a.v,1c.f,w.9,u.7,1.e,w.9,13.e,8w.533,1s.h3g,1v.19,2.7g,3.r,k.1e,1.9,1.36,11.8,2.2u,2.1r,5.1,1.0,1.4,o.1h,4.0,3.5,a.1f,c.1x,a.9,6.n,3.0,1.1c,2.z,c.s,3.1s,e.a,6.u,1.1i,9.d,2.9,6.m,3.20,o.2,2.f,2.4,a.5,2.5,2.5,9.6,1.6,1.16,1.d,6.3e,1.1,2.9,6.8mb,c.m,4.1c,6is.a5,2.2x,12.6,c.4,5.b,1.c,1.4,1.0,1.1,1.1,1.2z,x.a2,i.1r,2.1h,14.b,4.f,g.f,1s.4,1.3q,j.9,7.p,6.p,b.2g,3.5,2.5,2.5,2.2,z.b,1.p,1.i,1.1,1.e,2.d,y.3e,c.18,c.1k,h.1,35.0,3m.s,3.1c,f.r,4.z,9.t,5.16,5.t,2.z,4.7,1.4,16.4d,2.9,6.z,4.z,4.13,8.1f,c.a,1.e,1.6,1.1,1.a,1.e,1.6,1.1,1v.8m,9.l,a.7,o.5,1.15,1.8,1x.5,2.0,1.17,1.1,3.0,2.m,2.u,2.11,8.8,1c.i,1.1,5.w,4.p,1y.1j,4.j,2.1d,1.1,5.7,1.2,1.s,2.2,4.9,n.u,1.v,w.7,1.t,4.4,g.1h,a.l,2.q,5.p,n.6,28.20,1j.1e,d.1e,7.19,8.9,86.u,1.15,1.1,3.1,23.16,8.10,r.l,16.r,k.m,9.1y,b.z,9.1n,7.0,d.o,7.9,6.1g,1.9,4.3,8.z,2.0,9.1w,4.3,1.c,1.0,4.j,b.h,1.10,6.3,1q.6,1.0,1.3,1.e,1.9,7.1m,5.9,6.3,1.7,2.1,2.l,1.6,1.1,1.4,1.9,2.1,2.2,2.0,6.0,5.6,2.6,3.4,3v.22,5.9,4.3,u.1x,1.0,8.9,4m.1h,2.8,n.5,y.1s,3.0,b.9,12.1k,7.9,1i.q,2.e,4.b,4.6,55.1m,2t.2a,c.7,2.0,2.7,1.1,1.t,1.1,2.8,c.9,1y.7,2.19,2.7,1.1,r.1q,8.0,8.21,3.0,i.20,7b.8,1.18,1.8,f.s,5.t,2.l,1.d,21.6,1.1,1.17,3.0,1.1,1.8,8.9,6.5,1.1,1.10,1.1,1.5,7.9,8m.m,9.g,1.14,3.4,d.9,2e.0,f.k,17.pl,2u.32,h.5f,218.2o,f.tr,g.l,33e.g6,6nt.fs,7.u,1.9,6.26,1.9,6.t,2.4,b.1i,9.3,c.9,1.6,1.k,5.i,j4.2e,2x.22,4.1k,7.g,1s.1,1.1,b.1,e.4qf,8.yd,16.8,6w7.3,1.6,1.1,1.82,f.0,t.2,2.0,e.3,8.az,1s4.2y,5.c,3.8,7.9,3.1,3mp.19,2.m,f2.4,3.5,8.7,2.6,u.3,44.2,3f.j,c.j,30.o,3r.2c,1.1y,1.1,2.0,2.1,2.3,1.b,1.0,1.6,1.1s,1.3,2.7,1.6,1.r,1.3,1.4,1.0,3.6,1.9f,2.o,1.o,1.u,1.o,1.u,1.o,1.u,1.o,1.u,1.o,1.7,2.1d,e8.1i,4.1d,8.0,e.0,m.4,1.e,uo.u,6.5,5x.6,1.g,2.6,1.1,1.4,5.1p,x.0,34.18,3.d,2.9,4.0,8x.u,h.1l,d2.15,km.6,1.3,1.1,1.e,1.5g,2.f,15.23,4.9,lz.1m,1.2,1.3,24.18,1.e,5e.3,1.q,1.1,1.0,2.0,1.9,1.3,1.0,1.0,6.0,4.0,1.0,1.0,1.2,1.1,1.0,2.0,1.0,1.0,1.0,1.0,1.1,1.0,2.3,1.6,1.3,1.3,1.0,1.9,1.g,5.2,1.4,1.g,g4.c,25f.9,sm.wyn,w.37d,6.65,2.4g1,e.5rk,f.h9,1wi.f1,15u.3t6,5.38f,f9e8.6n")


def _decode_ranges(enc):
    out, pos = [], 0
    for part in enc.split(","):
        gap, length = part.split(".")
        start = pos + int(gap, 36)
        end = start + int(length, 36)
        out.append((start, end))
        pos = end + 1
    return out


_WORD_RANGES = _decode_ranges(WORD_TABLE)
_WORD_STARTS = [a for a, _ in _WORD_RANGES]


@lru_cache(maxsize=65536)
def is_word_char(ch):
    """Pure on one character, so cached (K3)."""
    cp = ord(ch)
    i = bisect.bisect_right(_WORD_STARTS, cp) - 1
    return i >= 0 and cp <= _WORD_RANGES[i][1]


# Attached Arabic proclitics: a word such as "وفي" is a stopword with a prefix.
PROCLITICS = frozenset("وفبلك")


def is_stopword(w):
    w = w.lower()
    return w in STOPWORDS or (len(w) > 2 and w[0] in PROCLITICS and w[1:] in STOPWORDS)


@lru_cache(maxsize=8192)
def words(text):
    """Maximal runs of word characters (Unicode L, N, M). Cached: pure on str."""
    out, cur = [], []
    for ch in text:
        if is_word_char(ch):
            cur.append(ch)
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return tuple(out)


def quote_span(quote, text):
    """M0.3: (start, end) of the first occurrence of the normalized quote in the
    normalized text on word boundaries, or None. The quote must hold at least one
    content word of two or more characters. Positions are only ever compared with
    other positions in the same text, so code-unit and code-point indices agree."""
    q, t = norm(quote), norm(text)
    if not q or not any(len(w) >= 2 and not is_stopword(w) for w in words(q)):
        return None
    start = t.find(q)
    while start >= 0:
        end = start + len(q)
        left = start == 0 or not is_word_char(t[start - 1]) or not is_word_char(q[0])
        right = end == len(t) or not is_word_char(t[end]) or not is_word_char(q[-1])
        if left and right:
            return start, end
        start = t.find(q, start + 1)
    return None


def quote_ok(quote, text):
    return quote_span(quote, text) is not None


# ---------------------------------------------------------------- schema (R0)
def _safe_numbers(v):
    """True if every number inside v is an integer within the safe range."""
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return True
    if isinstance(v, int):
        return -MAX_SAFE <= v <= MAX_SAFE
    if isinstance(v, float):
        return False
    if isinstance(v, list):
        return all(_safe_numbers(x) for x in v)
    if isinstance(v, dict):
        return all(_safe_numbers(x) for x in v.values())
    return False


def _value_ok(v):
    if isinstance(v, (str, bool)) or v is None:
        return True
    if isinstance(v, int):
        return -MAX_SAFE <= v <= MAX_SAFE
    if isinstance(v, list):
        return all(_value_ok(x) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, str) and _value_ok(x) for k, x in v.items())
    return False


def key_ok(k):
    """R0: a key is NFC, at most KEY_MAX characters, without " = ", and every
    character is a pinned word character or printable ASCII (no line or paragraph
    separators, no bidirectional controls, no characters unknown to the pin)."""
    return (isinstance(k, str) and 0 < len(k) <= KEY_MAX
            and unicodedata.normalize("NFC", k) == k and " = " not in k
            and all(" " <= ch <= "~" or is_word_char(ch) for ch in k))


def _hex(x):
    return isinstance(x, str) and HEX64_RE.match(x) is not None


def _ref_ok(r):
    return (isinstance(r, dict) and _hex(r.get("occ")) and isinstance(r.get("quote"), str)
            and len(r["quote"]) <= VALUE_MAX)


def _refs_ok(rs):
    return isinstance(rs, list) and all(_ref_ok(r) for r in rs)


def time_ok(t):
    return isinstance(t, str) and TIME_RE.match(t) is not None


def schema_problem(e):
    """Return None if the (chain-valid) event is well formed, else a reason."""
    t, p = e.get("type"), e.get("payload")
    if t not in EVENT_TYPES or not isinstance(p, dict) or not isinstance(e.get("actor"), str):
        return "unknown type, actor or payload"
    if t == "EVIDENCE":
        if not (_hex(p.get("eid")) and p.get("role") in ROLE_GRADE
                and isinstance(p.get("label"), str)):
            return "bad EVIDENCE payload"
    elif t == "POLICY":
        for field in ("cardinality", "cardinality_suffix"):
            card = p.get(field, {})
            if not (isinstance(card, dict) and all(key_ok(k) and v in ("single", "multi")
                                                   for k, v in card.items())):
                return "bad POLICY payload"
    elif t == "CLAIM":
        if not key_ok(p.get("key")):
            return "bad key"
        if "value" not in p or not _value_ok(p["value"]) or len(canon(p["value"])) > VALUE_MAX:
            return "bad value"
        if not isinstance(p.get("kind"), str) or p.get("asserted_by") not in ROLE_GRADE:
            return "bad kind or asserted_by"
        if not _refs_ok(p.get("evidence")) or not _hex(p.get("cid")):
            return "bad evidence or cid"
        deps = p.get("depends_on", [])
        if not (isinstance(deps, list) and all(_ref_ok(d) and _hex(d.get("cid")) for d in deps)):
            return "bad depends_on"
        vu = p.get("valid_until")
        if vu is not None and not (_ref_ok(vu) and time_ok(vu.get("at"))):
            return "bad valid_until"
        if not isinstance(p.get("extractor", ""), str):
            return "bad extractor"
    elif t == "SUPERSEDE":
        if not (_hex(p.get("old")) and _hex(p.get("new")) and _refs_ok(p.get("evidence"))):
            return "bad SUPERSEDE payload"
    elif t in ("RETRACT", "PROMOTE"):
        if not (_hex(p.get("cid")) and _refs_ok(p.get("evidence"))):
            return "bad %s payload" % t
    elif t == "CONSTRAINT":
        if not (isinstance(p.get("ctype"), str) and _refs_ok(p.get("evidence"))):
            return "bad CONSTRAINT payload"
    return None


# ---------------------------------------------------------------- integrity
def check_chain(events):
    prev = ZERO
    for i, e in enumerate(events):
        bad = None
        if not isinstance(e, dict):
            bad = "event is not an object"
        elif e.get("seq") != i:
            bad = "sequence number out of order"
        elif e.get("prev") != prev:
            bad = "prev pointer does not match previous event"
        elif not _safe_numbers(e):
            bad = "non-canonical number (id not reproducible across implementations)"
        elif event_id(e) != e.get("id"):
            bad = "event content does not match its id"
        if bad:
            return events[:i], [{"code": "E2_CHAIN_BREAK", "at_seq": i,
                                 "detail": bad,
                                 "untrusted_events": len(events) - i}]
        prev = e["id"]
    return list(events), []


# ---------------------------------------------------------------- the fold
def _better(g1, g2):
    """True if grade g1 is at least as strong as g2."""
    return GRADE_RANK[g1] <= GRADE_RANK[g2]


def _occurs_bounded(n, h):
    """n occurs in h with no word character on either side. Both are already
    normalized; the comparison is exact (case included)."""
    if not n:
        return False
    i = h.find(n)
    while i >= 0:
        j = i + len(n)
        if (i == 0 or not is_word_char(h[i - 1]) or not is_word_char(n[0])) and \
                (j == len(h) or not is_word_char(h[j]) or not is_word_char(n[-1])):
            return True
        i = h.find(n, i + 1)
    return False


def _value_literal(value, quote):
    """The value itself appears in the quote on word boundaries: strings and
    integers only. Rules 0.5: a string value is matched on word boundaries, so
    "8 GB" is not found inside "128 GB" (exit review E4)."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, int):
        return str(value) in words(norm(quote))
    if isinstance(value, str):
        return _occurs_bounded(norm(value), norm(quote))
    return False


def _value_in_quote(value, quote):
    """Supersede: the new value appears in the quote (on word boundaries since 0.5);
    values that have no literal form (booleans, null, lists, objects) pass."""
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, (int, str)):
        return _value_literal(value, quote)
    return True


# Rules 0.5 (exit review E1 to E5): an event that GRANTS authority is accepted only
# from an evidence occurrence whose whole text, after normalization, is one of these
# closed templates, and only when the reference quotes that whole text. A free
# sentence never grants: "do not use sqlite" holds the very value it rejects, and
# "I do not approve" holds the approval word. The sidecar shows the template and the
# user answers with it. {value} is the value itself for a string, else canon(value).
GRANT_TEMPLATES = {
    "promote": ("approve {key} = {value}", "اعتمد {key} = {value}"),
    "retract": ("retract {key} = {value}", "اسحب {key} = {value}"),
    "authority": ("delegate {key} to {value}", "فوض {key} إلى {value}"),
    "cardinality": ("set cardinality {key} = {value}", "اضبط التعدد {key} = {value}"),
    # rules 0.6 (review of 0.5, H1 and H2): replacing a decision or requirement, and making
    # a claim depend on another, also grant authority. "I will never switch to sqlite"
    # holds the value it rejects; "no matter whether the host is linux" names both sides.
    "supersede": ("replace {key} = {value} with {new}", "استبدل {key} = {value} بـ {new}"),
    "depends": ("{key} depends on {value}", "{key} يعتمد على {value}"),
    # rules 0.7 (review of 0.6, T1 to T3): one rule for the whole class. A claim of grade
    # A1 is changed or suspended only by a user template message, whatever the event:
    # supersede (any kind, T1), requires and cannot_link (T2) and valid_until (T3).
    "requires": ("{key} requires {value}", "{key} يتطلب {value}"),
    "cannot_link": ("{key} cannot coexist with {value}", "{key} لا يجتمع مع {value}"),
    "valid_until": ("{key} = {value} valid until {new}", "{key} = {value} صالح حتى {new}"),
}
_PLACEHOLDER = re.compile(r"\{key\}|\{value\}|\{new\}")
NO_DELEGATION_ROLES = frozenset(("assistant", "assistant_file"))


def template_value(v):
    return v if isinstance(v, str) else canon(v)


_NO_NEW = object()


def grant_ok(kind, text, quote, key, value, new=_NO_NEW):
    """The whole normalized text is one template for (key, value[, new]), quoted whole."""
    t = norm(text)
    if norm(quote) != t:
        return False
    vt = template_value(value)
    nt = "" if new is _NO_NEW else template_value(new)     # a null new value is "null"
    # rules 0.7 (review of 0.6, G5): each fixed piece of the template occurs exactly once
    # in the text, so the text has one reading ("replace plan = tea with milk with honey"
    # is refused: it reads as two different replacements)
    return any(t == norm(tp.format(key=key, value=vt, new=nt))
               and all(t.count(piece) == 1 for piece in _PLACEHOLDER.split(tp) if piece)
               for tp in GRANT_TEMPLATES[kind])


def _side_text(spec):
    """cannot_link side as written in its template: the key, or "key = value"."""
    return spec["key"] if "value" not in spec else spec["key"] + " = " + template_value(spec["value"])


def fold(bundle, as_of):
    """Deterministically compute claim statuses (rules isnad-rules/0.7).

    Returns (state, claims, events, issues). Never raises on malformed input.
    """
    issues = []
    if not isinstance(bundle, dict):
        bundle = {}
    vault = bundle.get("vault") if isinstance(bundle.get("vault"), dict) else {}
    corrupt = set()
    for eid in sorted(vault):
        rec = vault[eid]
        if not isinstance(rec, dict) or not isinstance(rec.get("text"), str):
            corrupt.add(eid)
            issues.append({"code": "E4_SCHEMA", "eid": eid, "detail": "bad vault record"})
        elif sha(rec["text"]) != eid:
            corrupt.add(eid)
            issues.append({"code": "E1_EVIDENCE_HASH_MISMATCH", "eid": eid})
    raw_events = bundle.get("events") if isinstance(bundle.get("events"), list) else []
    events, chain_issues = check_chain(raw_events)
    issues += chain_issues
    return _fold_core(vault, corrupt, events, as_of, issues)


def _fold_core(vault, corrupt, events, as_of, issues, first_claim_seq_override=None):
    """The rule stages R0 and R2 to R11 over chain-checked events. fold() calls it
    on the whole log. The writer-side incremental folder (isnad_incremental.py)
    calls it on the events of the affected components only, passing the global
    position of the first claim so the POLICY prelude rule sees the whole log."""
    as_of_ok = time_ok(as_of)
    if not as_of_ok:
        issues.append({"code": "E5_BAD_AS_OF", "detail": "as_of must be YYYY-MM-DDTHH:MM:SSZ"})

    occ, claims, claim_seq = {}, {}, {}
    supers, retracts, promotes, constraints, policies = [], [], [], [], []
    first_claim_seq = None
    for e in events:
        prob = schema_problem(e)
        if prob:
            issues.append({"code": "E4_SCHEMA", "seq": e["seq"], "detail": prob})
            continue
        t, p = e["type"], e["payload"]
        if t == "EVIDENCE":
            occ[e["id"]] = {"seq": e["seq"], "eid": p["eid"], "role": p["role"]}
        elif t == "POLICY":
            policies.append(e)
        elif t == "CLAIM":
            body = {k: v for k, v in p.items() if k != "cid"}
            if hash_obj(body) != p["cid"]:
                issues.append({"code": "E3_CLAIM_ID_MISMATCH", "seq": e["seq"]})
                continue
            if p["cid"] in claims:
                continue
            claims[p["cid"]] = p
            claim_seq[p["cid"]] = e["seq"]
            if first_claim_seq is None:
                first_claim_seq = e["seq"]
            if "cardinality" in p:
                issues.append({"code": "W8_CLAIM_CARDINALITY_IGNORED", "seq": e["seq"]})
        elif t == "SUPERSEDE":
            supers.append(e)
        elif t == "RETRACT":
            retracts.append(e)
        elif t == "PROMOTE":
            promotes.append(e)
        elif t == "CONSTRAINT":
            constraints.append(e)

    if first_claim_seq_override is not None:
        first_claim_seq = first_claim_seq_override

    def check_ref(ref, at_seq):
        """Return (grade, occ_seq) or (None, reason)."""
        o = occ.get(ref["occ"])
        if o is None or o["seq"] >= at_seq:
            return None, "evidence occurrence missing or not earlier"
        if o["eid"] not in vault or o["eid"] in corrupt:
            return None, "evidence text missing or corrupt"
        if not quote_ok(ref["quote"], vault[o["eid"]]["text"]):
            return None, "quoted span not found on word boundaries, or no content word"
        return ROLE_GRADE[o["role"]], o["seq"]

    def best_grade(grades):
        return min(grades, key=GRADE_RANK.get) if grades else None

    def ref_text(ref):
        """Text of a reference that check_ref has already accepted."""
        return vault[occ[ref["occ"]]["eid"]]["text"]

    state = {}
    for cid in sorted(claims):
        c = claims[cid]
        st = {"status": "ACTIVE", "reasons": [], "grades": [], "grade": "-",
              "disputed_by": []}
        if c["kind"] not in KINDS:
            st["status"], st["reasons"] = "QUARANTINED", ["unknown kind"]
        elif not c["evidence"]:
            st["status"], st["reasons"] = "QUARANTINED", ["no evidence"]
        else:
            grades, errors = [], []
            for r in c["evidence"]:
                g, why = check_ref(r, claim_seq[cid])
                (grades.append(g) if g else errors.append(why))
            if errors:
                st["status"], st["reasons"] = "QUARANTINED", sorted(set(errors))
            st["grades"] = sorted(set(grades), key=GRADE_RANK.get)
            st["grade"] = best_grade(grades) or "-"
        state[cid] = st

    def setstat(cid, status, reason):
        state[cid]["status"] = status
        state[cid]["reasons"].append(reason)

    def own_occs(cid):
        return {r["occ"] for r in claims[cid]["evidence"]}

    def later_in_same_occurrence(r, target):
        """The ref sits in an occurrence that supports the target, strictly after
        the end of every target quote there (a later line of the same message)."""
        text = vault[occ[r["occ"]]["eid"]]["text"]
        mine = quote_span(r["quote"], text)
        ends = [quote_span(x["quote"], text) for x in claims[target]["evidence"]
                if x["occ"] == r["occ"]]
        return mine is not None and all(sp is not None and mine[0] >= sp[1] for sp in ends)

    def fresh_authority(refs, at_seq, target, same_occurrence_ok=True):
        """Grades of refs that are valid and newer than the target claim (M0.1):
        a later occurrence that does not support the target, or, for supersede and
        retract, a later span inside an occurrence that does."""
        out = []
        for r in refs:
            g, s = check_ref(r, at_seq)
            if not g:
                continue
            if r["occ"] in own_occs(target):
                if same_occurrence_ok and later_in_same_occurrence(r, target):
                    out.append((g, r))
            elif s > claim_seq[target]:
                out.append((g, r))
        return out

    # R9 (parsed early; applied in R6, R7, R10 and R11): policy prelude and user
    # constraints (M0, M1, M5.3, M12). Parsing depends only on references.
    card, card_suffix = {}, {}
    for e in policies:
        if e["actor"] != "system" or (first_claim_seq is not None and e["seq"] > first_claim_seq):
            issues.append({"code": "W11_POLICY_IGNORED", "seq": e["seq"]})
            continue
        card.update(e["payload"].get("cardinality", {}))
        card_suffix.update(e["payload"].get("cardinality_suffix", {}))

    def card_of(key):
        """Exact key first, then the longest declared suffix, else single."""
        if key in card:
            return card[key]
        hits = sorted((sfx for sfx in card_suffix if key.endswith(sfx)
                       and (len(key) == len(sfx) or not is_word_char(key[-len(sfx) - 1]))),
                      key=lambda x: (-len(x), x))
        return card_suffix[hits[0]] if hits else "single"

    cannot, requires, authority = [], [], []
    for e in constraints:
        p = e["payload"]
        ct = p["ctype"]
        if ct == "cardinality":
            keys, ok_shape = [p.get("key")], p.get("cardinality") in ("single", "multi")
        elif ct == "cannot_link":
            a, b = p.get("a"), p.get("b")
            ok_shape = isinstance(a, dict) and isinstance(b, dict)
            keys = [a.get("key"), b.get("key")] if ok_shape else []
        elif ct == "requires":
            keys = [p.get("if_key"), p.get("then_key")]
            ok_shape = p.get("min_grade") is None or p.get("min_grade") in GRADE_RANK
        elif ct == "authority":
            keys = [p.get("key_prefix")]
            ok_shape = p.get("role") in ROLE_GRADE and p.get("role") not in NO_DELEGATION_ROLES
        else:
            issues.append({"code": "W7_UNKNOWN_CONSTRAINT", "seq": e["seq"]})
            continue
        if not ok_shape or not all(key_ok(k) for k in keys):
            issues.append({"code": "W7_UNKNOWN_CONSTRAINT", "seq": e["seq"]})
            continue
        param = {"cardinality": p.get("cardinality"), "authority": p.get("role")}.get(ct)
        if ct == "requires":
            gkey, gval = keys[0], keys[1]
        elif ct == "cannot_link":
            gkey, gval = _side_text(p["a"]), _side_text(p["b"])
        else:
            gkey, gval = keys[0], param
        auth = False
        for r in p["evidence"]:
            g, _ = check_ref(r, e["seq"])
            if g != "A1":
                continue
            # rules 0.5 (cardinality, authority) and 0.7 (requires, cannot_link, T2): every
            # constraint is authorized only by a user message that is exactly its template
            auth = auth or grant_ok(ct, ref_text(r), r["quote"], gkey, gval)
        if not auth:
            issues.append({"code": "W6_CONSTRAINT_UNAUTHORIZED", "seq": e["seq"],
                           "detail": "needs a user message that is exactly the constraint template"})
            continue
        issues.append({"code": "N1_CONSTRAINT_ACCEPTED", "seq": e["seq"], "ctype": ct})
        if ct == "cardinality":
            card[p["key"]] = p["cardinality"]
        elif ct == "cannot_link":
            cannot.append((e["id"], p["a"], p["b"]))
        elif ct == "requires":
            requires.append((e["id"], p["if_key"], p["then_key"], p.get("min_grade")))
        else:
            authority.append((p["key_prefix"], p["role"]))

    def delegated(cid, role):
        c = claims[cid]
        return c["kind"] in ("fact", "reported") and any(
            (c["key"] == prefix or c["key"].startswith(prefix + ".")) and role == r
            for prefix, r in authority)

    def eff_ref_grade(target, g, ref):
        """M5.3: inside a user delegation, the delegated role counts as A1 for facts."""
        return "A1" if delegated(target, occ[ref["occ"]]["role"]) else g

    # R3: promotion (M9).
    promoted = set()
    for e in promotes:
        cid = e["payload"]["cid"]
        if cid not in state or state[cid]["status"] != "ACTIVE":
            issues.append({"code": "W1_PROMOTION_REJECTED", "seq": e["seq"],
                           "detail": "target missing or not active"})
            continue
        c = claims[cid]
        # rules 0.5: only a later user message that is exactly the template
        # "approve <key> = <value>" promotes (a tool or file text cannot say no safely)
        good = [g for g, r in fresh_authority(e["payload"]["evidence"], e["seq"], cid,
                                              same_occurrence_ok=False)
                if g == "A1" and grant_ok("promote", ref_text(r), r["quote"], c["key"], c["value"])]
        if not good:
            issues.append({"code": "W1_PROMOTION_REJECTED", "seq": e["seq"],
                           "detail": "needs a later user message that is exactly "
                                     "'approve <key> = <value>'"})
            continue
        promoted.add(cid)
        st = state[cid]
        st["grades"] = sorted(set(st["grades"]) | set(good), key=GRADE_RANK.get)
        st["grade"] = best_grade(st["grades"])

    # R4 and R5: attribution and epistemic type.
    for cid in sorted(claims):
        st, c = state[cid], claims[cid]
        if st["status"] != "ACTIVE":
            continue
        gs = set(st["grades"])
        if c["asserted_by"] in ("user", "user_file") and not gs & {"A1", "A2"}:
            setstat(cid, "QUARANTINED", "attribution drift: attributed to the user "
                    "but no user evidence supports it")
        elif c["kind"] in WILL_KINDS and "A1" not in gs:
            setstat(cid, "DOWNGRADED", "decision or requirement without user-authored "
                    "evidence; usable only as inference")
        elif c["kind"] == "fact" and cid not in promoted and not gs & {"A1", "A2", "B"}:
            setstat(cid, "DOWNGRADED", "assistant-only evidence; usable only as "
                    "inference until verified")
        elif c["kind"] == "reported" and not gs & {"A1", "A2", "B"}:
            setstat(cid, "DOWNGRADED", "reported only by the assistant")
    usable5 = {cid for cid in claims if state[cid]["status"] in USABLE}

    # R6: supersession as a graph (M0, M3, M5).
    edges = {}
    for e in supers:
        p = e["payload"]
        old, new = p["old"], p["new"]
        if (old not in claims or new not in claims or old == new
                or claims[old]["key"] != claims[new]["key"]):
            issues.append({"code": "W2_SUPERSEDE_UNKNOWN_CLAIM", "seq": e["seq"]})
            continue
        new_refs = {(r["occ"], r["quote"]) for r in claims[new]["evidence"]}
        a1 = state[old]["grade"] == "A1"
        ok_grades = [eff_ref_grade(old, g, r) for g, r in fresh_authority(p["evidence"], e["seq"], old)
                     if (r["occ"], r["quote"]) in new_refs
                     and _value_in_quote(claims[new]["value"], r["quote"])
                     # rules 0.7 (T1): a claim of grade A1, fact or decision, is replaced only by
                     # the template, or by the role the user delegated with "delegate" (M5.3)
                     and (not a1 or delegated(old, occ[r["occ"]]["role"])
                          or grant_ok("supersede", ref_text(r), r["quote"], claims[old]["key"],
                                      claims[old]["value"], claims[new]["value"]))]
        if not ok_grades:
            issues.append({"code": "W3_SUPERSEDE_UNSUPPORTED", "seq": e["seq"]})
            continue
        g = best_grade(ok_grades)
        og = state[old]["grade"] if state[old]["grade"] != "-" else "C"
        if not _better(g, og) or (claims[old]["kind"] in WILL_KINDS and g != "A1"):
            issues.append({"code": "W4_UNAUTHORIZED_SUPERSEDE", "seq": e["seq"],
                           "detail": "weaker evidence may not replace a stronger claim"})
            continue
        edges.setdefault(old, set()).add(new)
    heads = {c for c in claims if c not in edges}
    for old in sorted(edges):
        seen, stack, reached = {old}, [old], False
        while stack and not reached:
            for nxt in sorted(edges.get(stack.pop(), ())):
                if nxt in heads and nxt in usable5:
                    reached = True
                    break
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        if reached:
            if state[old]["status"] in USABLE:
                setstat(old, "SUPERSEDED", "superseded")
        else:
            issues.append({"code": "W5_SUPERSEDED_BY_UNUSABLE", "cid": old[:16]})

    # R7: retraction (M0, M5).
    for e in retracts:
        cid = e["payload"]["cid"]
        if cid not in claims:
            issues.append({"code": "W2_RETRACT_UNKNOWN_CLAIM", "seq": e["seq"]})
            continue
        # rules 0.5: a retraction grants removal, so its evidence is a message that is
        # exactly "retract <key> = <value>" (a sentence naming the key may say the opposite)
        grades = [eff_ref_grade(cid, g, r) for g, r in fresh_authority(e["payload"]["evidence"], e["seq"], cid)
                  if grant_ok("retract", ref_text(r), r["quote"], claims[cid]["key"], claims[cid]["value"])]
        tg = state[cid]["grade"] if state[cid]["grade"] != "-" else "C"
        g = best_grade(grades)
        if not g or not _better(g, tg) or (claims[cid]["kind"] in WILL_KINDS and g != "A1"):
            issues.append({"code": "W3_RETRACT_UNSUPPORTED", "seq": e["seq"]})
            continue
        setstat(cid, "RETRACTED", "retracted: " + str(e["payload"].get("reason", "")))

    # R8: validity (M2).
    for cid in sorted(claims):
        vu = claims[cid].get("valid_until")
        if vu is None:
            continue
        g, _ = check_ref(vu, claim_seq[cid])
        cg = state[cid]["grade"] if state[cid]["grade"] != "-" else "C"
        c = claims[cid]
        # rules 0.7 (T3): the validity comes from a message that is exactly
        # "<key> = <value> valid until <YYYY-MM-DD>", and `at` is that day at 00:00:00Z
        if not g or not _better(g, cg) or vu["at"][10:] != "T00:00:00Z" or not grant_ok(
                "valid_until", ref_text(vu), vu["quote"], c["key"], c["value"], vu["at"][:10]):
            issues.append({"code": "W9_VALID_UNTIL_IGNORED", "cid": cid[:16]})
            continue
        if as_of_ok and vu["at"] < as_of and state[cid]["status"] in USABLE:
            setstat(cid, "REVERIFY", "validity ended " + vu["at"])

    def eff_rank(cid):
        roles = {occ[x["occ"]]["role"] for x in claims[cid]["evidence"] if x["occ"] in occ}
        if any(delegated(cid, r) for r in roles):
            return 0
        return GRADE_RANK.get(state[cid]["grade"], 3)

    # R10: grade dominance with disputes, then NO VERDICT for equals (M5, M7).
    groups = {}
    for cid in sorted(claims):
        if card_of(claims[cid]["key"]) == "single" and state[cid]["status"] in USABLE:
            groups.setdefault(claims[cid]["key"], []).append(cid)
    for key in sorted(groups):
        members = groups[key]
        will = any(claims[cid]["kind"] in WILL_KINDS for cid in members)

        def rank(cid):
            # delegation (M5.3) never counts against a decision or requirement
            return GRADE_RANK.get(state[cid]["grade"], 3) if will else eff_rank(cid)
        best = min(rank(cid) for cid in members)
        top = [cid for cid in members if rank(cid) == best]
        # Rules 0.4: at equal grade a soft claim (inference, hypothesis, proposal)
        # loses to a fact, decision, requirement or report instead of causing a
        # conflict. A stronger soft claim still wins by grade (T8).
        top_hard = [cid for cid in top if claims[cid]["kind"] not in SOFT_KINDS]
        strong = top_hard or top
        best_vals = {canon(claims[cid]["value"]) for cid in strong}
        for cid in members:
            if cid in strong or canon(claims[cid]["value"]) in best_vals:
                continue
            if rank(cid) == best:
                setstat(cid, "QUARANTINED", "a soft claim may not contend with a fact or "
                        "decision of equal grade on the same key")
                continue
            setstat(cid, "QUARANTINED", "drift: a weaker grade contradicts the "
                    "stronger value for this key")
            # M5.2: a contradicting file or tool result is not hidden: the stronger
            # fact stays and is marked disputed. Decisions and requirements are the
            # user's will and are not disputed by evidence; assistant text (grade C)
            # never disputes anything.
            if state[cid]["grade"] in ("A2", "B"):
                for s in strong:
                    if claims[s]["kind"] not in WILL_KINDS:
                        state[s]["disputed_by"].append(
                            {"occ": claims[cid]["evidence"][0]["occ"][:12],
                             "grade": state[cid]["grade"]})
        if len(best_vals) > 1:
            for cid in strong:
                setstat(cid, "CONFLICT", "NO VERDICT: %d rival values for this key"
                        % len(best_vals))
            # Rules 0.4: a weaker claim may not break a tie between stronger rivals.
            for cid in members:
                if cid not in strong and state[cid]["status"] in USABLE:
                    setstat(cid, "CONFLICT", "NO VERDICT: stronger rivals are in conflict")

    # R10b: cannot_link (M8).
    def matches(c, spec):
        if c["key"] != spec.get("key"):
            return False
        return "value" not in spec or canon(c["value"]) == canon(spec["value"])

    for cons_id, a, b in cannot:
        ca = [cid for cid in sorted(claims) if state[cid]["status"] in USABLE and matches(claims[cid], a)]
        cb = [cid for cid in sorted(claims) if state[cid]["status"] in USABLE and matches(claims[cid], b)]
        if ca and cb:
            ra = min(GRADE_RANK.get(state[c]["grade"], 3) for c in ca)
            rb = min(GRADE_RANK.get(state[c]["grade"], 3) for c in cb)
            losers = cb if ra < rb else ca if rb < ra else ca + cb
            for cid in losers:
                setstat(cid, "CONFLICT", "NO VERDICT: cannot_link " + cons_id[:16])

    # R11: authorized dependencies (M4) and `requires` (M12), to a fixpoint.
    deps = {}
    for cid in sorted(claims):
        cg = state[cid]["grade"] if state[cid]["grade"] != "-" else "C"
        for d in claims[cid].get("depends_on", []):
            g, _ = check_ref(d, claim_seq[cid])
            # rules 0.6 (H2): a dependency grants the power to suspend a claim, so its
            # evidence is a message that is exactly "<key> depends on <other key>"
            if g and _better(g, cg) and d["cid"] in claims and \
                    grant_ok("depends", ref_text(d), d["quote"], claims[cid]["key"], claims[d["cid"]]["key"]):
                deps.setdefault(cid, []).append(d["cid"])
            else:
                issues.append({"code": "W10_DEPENDENCY_IGNORED", "cid": cid[:16]})
    changed = True
    while changed:
        changed = False
        for cid in sorted(claims):
            if state[cid]["status"] not in USABLE:
                continue
            for dep in deps.get(cid, []):
                if dep not in state or state[dep]["status"] not in USABLE:
                    setstat(cid, "REVERIFY", "depends on unusable claim " + dep[:16])
                    changed = True
                    break
        for cons_id, if_key, then_key, min_grade in requires:
            for cid in sorted(claims):
                if claims[cid]["key"] != if_key or state[cid]["status"] not in USABLE:
                    continue
                need = min_grade or (state[cid]["grade"] if state[cid]["grade"] != "-" else "C")
                if not any(claims[c]["key"] == then_key and state[c]["status"] in USABLE
                           and claims[c]["kind"] in FACT_KINDS
                           and _better(state[c]["grade"], need) for c in claims):
                    setstat(cid, "REVERIFY", "requires %s (constraint %s)" % (then_key, cons_id[:16]))
                    changed = True
    for cid in state:
        state[cid]["claim_seq"] = claim_seq[cid]
    return state, claims, events, issues


# ---------------------------------------------------------------- the packet
# Line and paragraph separators and bidirectional controls that canonical JSON
# leaves raw: escaped in every printed value, so no reader splitting lines by Unicode
# rules sees a forged line (rules 0.4).
_UNSAFE_IN_PACKET = ("\u0085\u2028\u2029\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                     "\u2066\u2067\u2068\u2069")


def _value_text(v):
    """M11: every value is printed in canonical JSON, with backticks escaped, so no
    value can write packet structure or a handoff fence."""
    out = canon(v).replace("`", "\\u0060")
    for ch in _UNSAFE_IN_PACKET:
        out = out.replace(ch, "\\u%04x" % ord(ch))
    return out


def in_scope(key, scope):
    """A scope entry matches the key itself or any key below it ("a" matches "a.b")."""
    return scope is None or any(key == s or key.startswith(s + ".") for s in scope)


def compile_packet(state, claims, events, as_of, scope=None, history=False):
    if scope is not None:
        scope = sorted(set(scope))
    seq_of = {e["payload"].get("cid"): e["seq"] for e in events
              if e.get("type") == "CLAIM" and isinstance(e.get("payload"), dict)}
    first_seen = {}
    for cid in claims:
        k = claims[cid]["key"]
        first_seen[k] = min(first_seen.get(k, seq_of.get(cid, 0)), seq_of.get(cid, 0))
    order = sorted((c for c in claims if in_scope(claims[c]["key"], scope)),
                   key=lambda c: (first_seen[claims[c]["key"]], claims[c]["key"],
                                  seq_of.get(c, 0), c))
    sec = {"A": [], "B": [], "C": []}
    merged, seen = {}, []
    excluded, strong_excluded, disputes, key_order = {}, {}, {}, []
    for cid in order:
        c, st = claims[cid], state[cid]
        s, k = st["status"], c["kind"]
        if c["key"] not in key_order:
            key_order.append(c["key"])
        if s == "ACTIVE" and k in FACT_KINDS:
            slot, label = "A", k
        elif s == "ACTIVE" and k == "reported":
            slot, label = "B", "reported"
        elif s == "DOWNGRADED" or (s == "ACTIVE" and k in SOFT_KINDS):
            slot = "C"
            label = k if s == "ACTIVE" else "inference (was %s)" % k
        else:
            # Values of excluded claims are deliberately NOT printed, so they
            # cannot compete with valid values inside the model's attention.
            xk = excluded.setdefault(c["key"], {})
            xk[s] = xk.get(s, 0) + 1
            if s != "SUPERSEDED" and st["grade"] in ("A1", "A2", "B"):
                sk = strong_excluded.setdefault(c["key"], {})
                sk[s] = sk.get(s, 0) + 1
            continue
        if st["disputed_by"]:
            label += " DISPUTED"
            for d in st["disputed_by"]:
                line = "- %s: DISPUTED by #%s (grade %s)" % (c["key"], d["occ"], d["grade"])
                if line not in disputes.setdefault(c["key"], []):
                    disputes[c["key"]].append(line)
        mk = (slot, c["key"], _value_text(c["value"]), label)
        if mk not in merged:
            merged[mk] = {"grade": st["grade"], "cids": []}
            seen.append(mk)
        if GRADE_RANK.get(st["grade"], 9) < GRADE_RANK.get(merged[mk]["grade"], 9):
            merged[mk]["grade"] = st["grade"]
        merged[mk]["cids"].append(cid[:12])
    has_value = {mk[1] for mk in seen}
    xlines = []
    for key in key_order:
        # M6: keys with no valid value list every excluded status; keys that still
        # have a value list the A1, A2 and B claims (those that can stand in [A] or
        # [B]) that left without an explicit supersession.
        counts = strong_excluded.get(key) if key in has_value else excluded.get(key)
        if counts:
            xlines.append("- %s: %s" % (key, ", ".join("%s %d" % (k, counts[k])
                                                        for k in sorted(counts))))
        xlines += disputes.get(key, [])
    for mk in seen:
        slot, key, vtext, label = mk
        m = merged[mk]
        sec[slot].append("- %s = %s [%s %s #%s]" % (key, vtext, m["grade"], label,
                                                    ",".join(m["cids"])))
    head = "ISNAD CONTEXT PACKET | %s | %s | as_of %s" % (FORMAT, RULES_VERSION, as_of)
    if scope is not None:
        head += " | scope " + ",".join(scope)
    lines = [head, AUDIT_FORMAT_LINE, "",
             "[A] FACTS AND DECISIONS (build on these)"]
    lines += sec["A"] or ["- (none)"]
    lines += ["", "[B] REPORTED (relayed; re-check the source)"]
    lines += sec["B"] or ["- (none)"]
    lines += ["", "[C] INFERENCES (never present as fact)"]
    lines += sec["C"] or ["- (none)"]
    lines += ["", "[X] EXCLUDED OR DISPUTED (values withheld on purpose)"]
    lines += xlines or ["- (none)"]
    if history:
        hist = sorted((c for c in order if state[c]["status"] == "SUPERSEDED"),
                      key=lambda c: (first_seen[claims[c]["key"]], claims[c]["key"],
                                     seq_of.get(c, 0), c))
        lines += ["", "[H] HISTORY (superseded, oldest first, NOT current)"]
        lines += ["- %s = %s [seq %d]" % (claims[c]["key"], _value_text(claims[c]["value"]),
                                          seq_of.get(c, 0)) for c in hist] or ["- (none)"]
        stats = []
        hist_keys = []
        for c in hist:
            if claims[c]["key"] not in hist_keys:
                hist_keys.append(claims[c]["key"])
        for key in hist_keys:
            evs = sorted((c for c in order if claims[c]["key"] == key
                          and state[c]["status"] in USABLE | {"SUPERSEDED"}),
                         key=lambda c: (seq_of.get(c, 0), c))
            vals = [_value_text(claims[c]["value"]) for c in evs]
            distinct, counts = [], {}
            for v in vals:
                if v not in counts:
                    distinct.append(v)
                counts[v] = counts.get(v, 0) + 1
            current = sorted({_value_text(claims[c]["value"]) for c in evs
                              if state[c]["status"] in USABLE})
            stats.append("- %s: %d events | current %s | order %s | counts %s" % (
                key, len(vals), " / ".join(current) or "(none)", " > ".join(distinct),
                ", ".join("%s x%d" % (v, counts[v]) for v in distinct)))
        lines += ["", "[S] COMPUTED FROM THE LOG (exact counts and first-seen order)"]
        lines += stats or ["- (none)"]
    text = "\n".join(lines) + "\n"
    counts = {}
    for cid in claims:
        counts[state[cid]["status"]] = counts.get(state[cid]["status"], 0) + 1
    cert = {
        "format": FORMAT,
        "rules": RULES_VERSION,
        "as_of": as_of,
        "event_count": len(events),
        "ledger_root": merkle_root([e["id"] for e in events]),
        "head_event": events[-1]["id"] if events else ZERO,
        "packet_sha256": sha(text),
        "model_view_sha256": sha(model_view(text)),
        "status_counts": dict(sorted(counts.items())),
    }
    if scope is not None:
        cert["scope"] = scope
    if history:
        cert["history"] = True
    return text, cert


AUDIT_FORMAT_LINE = "line format: key = value [grade kind #claim-id]"
MODEL_FORMAT_LINE = "line format: key = value [grade kind]"
_CID_TAIL = re.compile(r" #[0-9a-f]{12}(?:,[0-9a-f]{12})*\]$")
_OCC_TAIL = re.compile(r" by #[0-9a-f]{12} (\(grade (?:A1|A2|B|C)\))$")


def model_view(audit_text):
    """T9: the model view is a line-by-line projection of the audit view. It drops
    the claim and occurrence identifiers (they cost tokens and help only an
    auditor) and keeps every line, so line i of one view maps to line i of the
    other. Both hashes are certified."""
    out = []
    for line in audit_text.split("\n"):
        if line == AUDIT_FORMAT_LINE:
            line = MODEL_FORMAT_LINE
        elif line.startswith("- "):
            line = _OCC_TAIL.sub(r" \1", _CID_TAIL.sub("]", line))
        out.append(line)
    return "\n".join(out)


def summarize(bundle, as_of, scope=None, history=False):
    """Implementation-neutral summary used for cross-checking verifiers."""
    state, claims, events, issues = fold(bundle, as_of)
    text, cert = compile_packet(state, claims, events, as_of, scope, history)
    return {"cert": cert,
            "statuses": {cid: state[cid]["status"] for cid in sorted(claims)},
            "issue_codes": sorted(i["code"] for i in issues)}


# ---------------------------------------------------------------- signature
def verify_signature(sig_block, recomputed):
    """Return (status, detail). status in VALID / INVALID / NOT_CHECKED."""
    if not isinstance(sig_block, dict) or checkpoint_of(recomputed) != sig_block.get("signed"):
        return "INVALID", "signed checkpoint does not match the recomputed one"
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        return "NOT_CHECKED", "install the 'cryptography' package to check it"
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig_block["public_key"]))
        pk.verify(bytes.fromhex(sig_block["sig"]),
                  canon(sig_block["signed"]).encode("utf-8"))
        return "VALID", "Ed25519 signature verified"
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return "INVALID", "Ed25519 signature does not verify"


# ---------------------------------------------------------------- handoff file
BUNDLE_OPEN = "```json isnad-bundle\n"
CERT_OPEN = "```json isnad-certificate\n"
SIG_OPEN = "```json isnad-signature\n"
VERIFIER_OPEN = "```python isnad-verifier\n"
PACKET_BEGIN = "<!-- ISNAD-PACKET-BEGIN -->\n"
PACKET_END = "<!-- ISNAD-PACKET-END -->"
FENCES = (BUNDLE_OPEN, CERT_OPEN, SIG_OPEN, VERIFIER_OPEN, PACKET_BEGIN, PACKET_END)


def json_block(obj):
    """JSON for a handoff block; backticks escaped so no value can close a fence."""
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True).replace("`", "\\u0060")


def _block(md, opener, required=True):
    i = md.find(opener)
    if i < 0:
        if required:
            raise ValueError("missing block " + opener.strip())
        return None
    j = md.find("\n```", i + len(opener) - 1)
    return md[i + len(opener):j + 1]


def read_anchor(text):
    """Parse TRUST_ANCHOR.md: a markdown table of `| field | value |` rows."""
    out = {}
    for line in text.splitlines():
        parts = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(parts) == 2 and parts[0] and parts[1]:
            out[parts[0]] = parts[1]
    return out


def verify_handoff_text(md, as_of=None, anchor=None):
    """anchor: dict from read_anchor, or None. With as_of the result is EXPLORE."""
    report = {"result": "FAIL", "problems": [], "issues": [], "signature": "ABSENT"}
    # The verifier block is last and holds this file's own source, which names
    # PACKET_END literally; count the other fences only before that block.
    head = md.split(VERIFIER_OPEN, 1)[0]
    for f in FENCES:
        n = md.count(f) if f == VERIFIER_OPEN else head.count(f)
        if n > 1:
            report["problems"].append("fence %r appears %d times" % (f.strip(), n))
    if report["problems"]:
        return report
    try:
        bundle = json.loads(_block(md, BUNDLE_OPEN))
        cert = json.loads(_block(md, CERT_OPEN))
        verifier_src = _block(md, VERIFIER_OPEN)
        sig_raw = _block(md, SIG_OPEN, required=False)
        sig = json.loads(sig_raw) if sig_raw else None
        i = md.index(PACKET_BEGIN) + len(PACKET_BEGIN)
        shown_packet = md[i:md.index(PACKET_END)]
    except (ValueError, json.JSONDecodeError) as exc:
        report["problems"].append("unreadable handoff: %s" % exc)
        return report
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT:
        report["problems"].append("unknown bundle format")
        return report
    run_as_of = as_of or cert.get("as_of")
    state, claims, events, issues = fold(bundle, run_as_of)
    text, recomputed = compile_packet(state, claims, events, run_as_of, cert.get("scope"),
                                      bool(cert.get("history")))
    report.update({"issues": issues, "recomputed": recomputed, "packet": text,
                   "verifier_sha256": sha(verifier_src),
                   "claims": {cid: {"key": claims[cid]["key"], **state[cid]}
                              for cid in sorted(claims)}})
    if any(x["code"].startswith("E") for x in issues):
        report["problems"].append("integrity or schema errors in the log or evidence vault")
    if sig:
        status, detail = verify_signature(sig, recomputed)
        report["signature"], report["signature_detail"] = status, detail
        report["public_key"] = sig.get("public_key")
    if as_of is not None:
        report["result"] = "EXPLORE"
        report["problems"].append("exploration mode (--as-of): certificate not compared; "
                                  "this is never a PASS")
        return report
    for f in ("format", "rules", "as_of", "ledger_root", "event_count", "head_event",
              "packet_sha256", "model_view_sha256"):
        if cert.get(f) != recomputed.get(f):
            report["problems"].append("certificate field %s does not match" % f)
    if shown_packet != text:
        report["problems"].append("the readable packet in the file differs "
                                  "from the packet recompiled from the log")
    if cert.get("verifier_sha256") != report["verifier_sha256"]:
        report["problems"].append("embedded verifier differs from certified one")
    if report["signature"] == "INVALID":
        report["problems"].append("signature: " + report.get("signature_detail", ""))
    if anchor is not None:
        expect = {"ledger_root": recomputed["ledger_root"],
                  "packet_sha256": recomputed["packet_sha256"],
                  "model_view_sha256": recomputed["model_view_sha256"],
                  "verifier_sha256": report["verifier_sha256"],
                  "event_count": str(recomputed["event_count"]),
                  "as_of": recomputed["as_of"]}
        for f, v in expect.items():
            if f in anchor and anchor[f] != v:
                report["problems"].append("trust anchor field %s does not match" % f)
        pk = next((v for k, v in anchor.items() if k.startswith("signing public_key")), None)
        if pk:
            if report["signature"] != "VALID":
                report["problems"].append("trust anchor names a public key but the "
                                          "signature is %s" % report["signature"])
            elif report.get("public_key") != pk:
                report["problems"].append("signature key differs from the trust anchor")
    if not report["problems"]:
        report["result"] = "PASS"
    return report


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    as_of = argv[argv.index("--as-of") + 1] if "--as-of" in argv else None
    if "--bundle" in argv:
        if as_of is None:
            print("--bundle needs --as-of YYYY-MM-DDTHH:MM:SSZ")
            return 1
        with open(argv[argv.index("--bundle") + 1], encoding="utf-8") as fh:
            bundle = json.load(fh)
        print(canon(summarize(bundle, as_of)))
        return 0
    anchor = None
    if "--anchor" in argv:
        with open(argv[argv.index("--anchor") + 1], encoding="utf-8") as fh:
            anchor = read_anchor(fh.read())
    with open(argv[1], encoding="utf-8") as fh:
        md = fh.read()
    rep = verify_handoff_text(md, as_of, anchor)
    if "--json" in argv:
        out = {k: v for k, v in rep.items() if k != "packet"}
        print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
        return 0 if rep["result"] == "PASS" else 1
    print("RESULT:", rep["result"])
    for p in rep["problems"]:
        print("  PROBLEM:", p)
    for x in rep["issues"]:
        print("  ISSUE:", canon(x))
    if "recomputed" in rep:
        print("ledger_root    :", rep["recomputed"]["ledger_root"])
        print("packet_sha256  :", rep["recomputed"]["packet_sha256"])
        print("model_view_sha256:", rep["recomputed"]["model_view_sha256"])
        print("event_count    :", rep["recomputed"]["event_count"])
        print("verifier_sha256:", rep["verifier_sha256"])
        print("signature      :", rep["signature"], rep.get("signature_detail", ""))
        if rep.get("public_key"):
            print("public_key     :", rep["public_key"])
        print("status counts  :", canon(rep["recomputed"]["status_counts"]))
        print()
        print(rep["packet"])
    return 0 if rep["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
