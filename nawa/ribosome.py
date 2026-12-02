#!/usr/bin/env python3
"""Nawa ribosome v0: reference implementation (Python, standard library only).
Executes a compiled genome (JSON written by nawa.py) and speaks the JSON-lines protocol.
Semantics are defined by RIBOSOME_SPEC.md; this file is one implementation of that spec."""
import json, sys, re, os, hashlib, datetime

sys.set_int_max_str_digits(0)
INT_BITS = 4096            # |Int| must stay below 2**4096
SIZE_LIMIT = 1_000_000     # max code points in a Str, elements in a List, keys in a Map
SURR = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
INT_RE = re.compile(r"-?[0-9]+")
DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
LOWER = {c: c + 32 for c in range(65, 91)}
UPPER = {c: c - 32 for c in range(97, 123)}
MISSING = object()


class Reject(Exception):
    """Input does not match its declared type or checks."""


class ResourceLimit(Exception):
    """A value grew past the fixed limits."""


class AlleleMismatch(Exception):
    def __init__(self, gene, detail):
        Exception.__init__(self, gene)
        self.gene, self.detail = gene, detail


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def canon(v):
    """Canonical JSON: no spaces, object keys sorted by code point, integers as digits."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(map(canon, v)) + "]"
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canon(v[k]) for k in sorted(v)) + "}"


def chk_int(x):
    if x.bit_length() > INT_BITS:
        raise ResourceLimit()
    return x


def chk_len(v):
    if len(v) > SIZE_LIMIT:
        raise ResourceLimit()
    return v


def parse_date(s):
    m = DATE_RE.fullmatch(s) if isinstance(s, str) else None
    if not m:
        raise Reject("date")
    try:
        return datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).toordinal()
    except ValueError:
        raise Reject("date")


def utf16_key(s):
    return s.encode("utf-16-be", "surrogatepass")


def clamp(i, n):
    return 0 if i < 0 else (n if i > n else i)


def b_join(vm, xs, sep):
    if sum(map(len, xs)) + len(sep) * max(0, len(xs) - 1) > SIZE_LIMIT:
        raise ResourceLimit()
    return sep.join(xs)


def b_sort(vm, xs):
    if "utf16_sort" in vm.drift and xs and isinstance(xs[0], str):
        return sorted(xs, key=utf16_key)
    return sorted(xs)


def b_distinct(vm, xs):
    seen, out = set(), []
    for x in xs:
        k = canon(x)
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def b_sum(vm, xs):
    return chk_int(sum(xs))        # only the total is limited (v0.1: partial sums are not results)


def b_parse_int(vm, s):
    if len(s) > 1200 or not INT_RE.fullmatch(s):
        return None
    return int(s)


def b_from_code(vm, i):
    return chr(i) if 0 <= i <= 0x10FFFF and not 0xD800 <= i <= 0xDFFF else None


def b_map_put(vm, m, k, v):
    m = dict(m)
    m[k] = v
    return chk_len(m)


def b_map_del(vm, m, k):
    m = dict(m)
    m.pop(k, None)
    return m


def b_index_of(vm, s, sub):
    i = s.find(sub)
    return None if i < 0 else i


def b_slice(vm, s, i, j):
    n = len(s)
    return s[clamp(i, n):clamp(j, n)]


BUILTINS = {
    "len": lambda vm, v: len(v),
    "contains": lambda vm, a, b: (b in a) if isinstance(a, str) else any(x == b for x in a),
    "index_of": b_index_of,
    "slice": b_slice,
    "starts_with": lambda vm, s, p: s.startswith(p),
    "ends_with": lambda vm, s, p: s.endswith(p),
    "to_str": lambda vm, i: str(i),
    "parse_int": b_parse_int,
    "ascii_lower": lambda vm, s: s.translate(LOWER),
    "ascii_upper": lambda vm, s: s.translate(UPPER),
    "trim": lambda vm, s: s.strip(" \t\n\r"),
    "sha256": lambda vm, s: hashlib.sha256(s.encode("utf-8")).hexdigest(),     # v0.2
    "nfc": lambda vm, s: chk_len(__import__("unicodedata").normalize("NFC", s)),  # v0.2
    "chars": lambda vm, s: list(s),
    "code": lambda vm, s: ord(s[0]) if s else None,
    "codes": lambda vm, s: [ord(c) for c in s],
    "from_code": b_from_code,
    "join": b_join,
    "split": lambda vm, s, sep: chk_len(s.split(sep)) if sep else [s],
    "cmp": lambda vm, a, b: (a > b) - (a < b),
    "div": lambda vm, a, b: None if b == 0 else a // b,
    "mod": lambda vm, a, b: None if b == 0 else a % b,
    "min": lambda vm, a, b: a if a <= b else b,
    "max": lambda vm, a, b: a if a >= b else b,
    "abs": lambda vm, a: -a if a < 0 else a,
    "some": lambda vm, x: x,
    "is_some": lambda vm, x: x is not None,
    "is_none": lambda vm, x: x is None,
    "append": lambda vm, xs, x: chk_len(xs + [x]),
    "get": lambda vm, xs, i: xs[i] if 0 <= i < len(xs) else None,
    "first": lambda vm, xs: xs[0] if xs else None,
    "last": lambda vm, xs: xs[-1] if xs else None,
    "take": lambda vm, xs, n: xs[:clamp(n, len(xs))],
    "drop": lambda vm, xs, n: xs[clamp(n, len(xs)):],
    "reverse": lambda vm, xs: xs[::-1],
    "sort": b_sort,
    "distinct": b_distinct,
    "sum": b_sum,
    "map_empty": lambda vm: {},
    "map_get": lambda vm, m, k: m.get(k),
    "map_put": b_map_put,
    "map_del": b_map_del,
    "map_has": lambda vm, m, k: k in m,
    "map_keys": lambda vm, m: sorted(m),
    "map_values": lambda vm, m: [m[k] for k in sorted(m)],
}
CMP = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "lt": lambda a, b: a < b,
       "le": lambda a, b: a <= b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b}
INVALID = {"ok": False, "error": "invalid_input"}


class VM:
    def __init__(self, genome, shadow=1, drift=(), check_mode=False):
        self.g = genome
        self.shadow, self.drift, self.check_mode = shadow, set(drift), check_mode
        self.cov = None                 # set of (branch id, side) when coverage is recorded
        self.gene_checks = 0            # build-time counter: gene calls compared across alleles
        self.t_truth = genome["state"]["truth"]
        self.t_derived = genome["state"]["derived"]
        self.latest = {S: d["latest"] for S, d in genome["schemas"].items()}
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self):
        self.active = {n: d["alleles"][0]["name"] for n, d in self.g["genes"].items()}
        self.calls = {n: 0 for n in self.g["genes"]}
        self.events, self.quarantine = [], []
        self.state = {}
        for t in self.t_truth:
            self.state[t["name"]] = self.ev(t["init"], {})
        self.state = self.with_derived(self.state, None)

    def truth_env(self, st=None):
        st = self.state if st is None else st
        return {t["name"]: st[t["name"]] for t in self.t_truth}

    def with_derived(self, st, keep):
        """Return a copy of st whose derived variables are rebuilt from truth (except names in keep)."""
        st = dict(st)
        env = self.truth_env(st)
        for d in self.t_derived:
            if keep is None or d["name"] not in keep:
                st[d["name"]] = self.ev(d["rebuild"], dict(env))
        return st

    def hit(self, i, side):
        if self.cov is not None:
            self.cov.add((i, bool(side)))

    # ------------------------------------------------------------- evaluation
    def body(self, b, env):
        for name, e in b["lets"]:
            env[name] = self.ev(e, env)
        return self.ev(b["ret"], env)

    def ev(self, e, env):
        op = e[0]
        if op == "var":
            return env[e[1]]
        if op == "field":
            return self.ev(e[1], env)[e[2]]
        if op == "str" or op == "bool":
            return e[1]
        if op == "int":
            return int(e[1])
        if op == "none":
            return None
        if op == "builtin":
            return BUILTINS[e[1]](self, *[self.ev(a, env) for a in e[2]])
        if op in CMP:
            return CMP[op](self.ev(e[1], env), self.ev(e[2], env))
        if op == "and":
            return self.ev(e[1], env) and self.ev(e[2], env)
        if op == "or":
            return self.ev(e[1], env) or self.ev(e[2], env)
        if op == "not":
            return not self.ev(e[1], env)
        if op == "if":
            c = self.ev(e[2], env)
            self.hit(e[1], c)
            return self.ev(e[3] if c else e[4], env)
        if op == "when":
            v = self.ev(e[2], env)
            self.hit(e[1], v is not None)
            if v is None:
                return self.ev(e[5], env)
            env[e[3]] = v
            r = self.ev(e[4], env)
            del env[e[3]]
            return r
        if op == "elvis":
            v = self.ev(e[2], env)
            self.hit(e[1], v is not None)
            return v if v is not None else self.ev(e[3], env)
        if op == "call":
            f = self.g["fns"][e[1]]
            return self.body(f["body"], {p[0]: self.ev(a, env) for p, a in zip(f["params"], e[2])})
        if op == "gene":
            return self.gene_call(e[1], [self.ev(a, env) for a in e[2]])
        if op == "rec":
            return {k: self.ev(x, env) for k, x in e[2].items()}
        if op == "with":
            r = dict(self.ev(e[1], env))
            for k, x in e[2].items():
                r[k] = self.ev(x, env)
            return r
        if op == "list":
            return [self.ev(x, env) for x in e[1]]
        if op == "add":
            return chk_int(self.ev(e[1], env) + self.ev(e[2], env))
        if op == "sub":
            return chk_int(self.ev(e[1], env) - self.ev(e[2], env))
        if op == "mul":
            return chk_int(self.ev(e[1], env) * self.ev(e[2], env))
        if op == "neg":
            return -self.ev(e[1], env)
        if op == "cat":
            a, b = self.ev(e[1], env), self.ev(e[2], env)
            if len(a) + len(b) > SIZE_LIMIT:
                raise ResourceLimit()
            return a + b
        if op in ("for", "any", "all", "count", "find"):
            x, xs, cond = e[1], self.ev(e[2], env), e[3]
            try:
                if op == "for":
                    out = []
                    for item in xs:
                        env[x] = item
                        if cond is None or self.ev(cond, env):
                            out.append(self.ev(e[4], env))
                    return out
                if op == "count":
                    n = 0
                    for item in xs:
                        env[x] = item
                        if self.ev(cond, env):
                            n += 1
                    return n
                for item in xs:
                    env[x] = item
                    c = self.ev(cond, env)
                    if op == "any" and c:
                        return True
                    if op == "all" and not c:
                        return False
                    if op == "find" and c:
                        return item
                return {"any": False, "all": True, "find": None}[op]
            finally:
                env.pop(x, None)
        if op == "fold":
            acc, xs = self.ev(e[2], env), self.ev(e[4], env)
            try:
                for item in xs:
                    env[e[3]] = item
                    env[e[1]] = acc
                    acc = self.ev(e[5], env)
                return acc
            finally:
                env.pop(e[3], None)
                env.pop(e[1], None)
        if op == "sort":
            x, xs, keys = e[1], self.ev(e[2], env), e[3]
            drift = "utf16_sort" in self.drift
            keyed = []
            try:
                for item in xs:
                    env[x] = item
                    k = [self.ev(kx, env) for kx in keys]
                    if drift:
                        k = [utf16_key(v) if isinstance(v, str) else v for v in k]
                    keyed.append(k)
            finally:
                env.pop(x, None)
            return [xs[i] for i in sorted(range(len(xs)), key=keyed.__getitem__)]
        if op == "up":
            return self.lens_up(e[1], self.ev(e[4], env), e[2], e[3])
        if op == "down":
            return self.lens_down(e[1], self.ev(e[4], env), e[2], e[3])
        raise RuntimeError("unknown node " + str(op))

    def lens_up(self, S, rec, frm, to):
        lenses = self.g["schemas"][S]["lenses"]
        for v in range(frm, to):
            d = lenses[str(v)]["up"]
            rec = self.body(d["body"], {d["param"]: rec})
        return rec

    def lens_down(self, S, rec, frm, to):
        lenses = self.g["schemas"][S]["lenses"]
        for v in range(frm - 1, to - 1, -1):
            d = lenses[str(v)]["down"]
            rec = self.body(d["body"], {d["param"]: rec})
        return rec

    def valid(self, S, ver, rec):
        """Index of the first failing check of schema S version ver, or None when all hold."""
        for i, chk in enumerate(self.g["schemas"][S]["versions"][str(ver)]["checks"]):
            try:
                if not self.ev(chk, dict(rec)):
                    return i
            except ResourceLimit:
                return i
        return None

    # ------------------------------------------------------------------ genes
    def gene_call(self, name, args):
        gd = self.g["genes"][name]
        self.calls[name] += 1
        alleles = {a["name"]: a for a in gd["alleles"]}
        safe = next(a["name"] for a in gd["alleles"] if a["safe"])

        def run(a):
            return self.body(alleles[a]["body"], {p[0]: v for p, v in zip(gd["params"], args)})

        if self.check_mode:                      # build time: every allele must agree
            res = [(a["name"], run(a["name"])) for a in gd["alleles"]]
            self.gene_checks += 1
            ref = canon(dict(res)[safe])
            for an, r in res:
                if canon(r) != ref:
                    raise AlleleMismatch(name, {"allele": an, "args": args, "got": r, "safe": dict(res)[safe]})
            return dict(res)[safe]
        act = self.active[name]
        if act == safe:
            return run(safe)
        try:
            r = run(act)
        except ResourceLimit:
            raise
        except Exception:
            self.events.append({"call": self.calls[name], "from": act, "gene": name, "kind": "allele_switch",
                                "reason": "failure", "to": safe})
            self.active[name] = safe
            return run(safe)
        if self.shadow and self.calls[name] % self.shadow == 0:
            rs = run(safe)
            if canon(r) != canon(rs):
                self.events.append({"call": self.calls[name], "from": act, "gene": name, "kind": "allele_switch",
                                    "reason": "mismatch", "to": safe})
                self.active[name] = safe
                return rs
        return r

    # -------------------------------------------------------------- ingestion
    def decode(self, t, v, vers=None, checks=True):
        if t == "Int":
            if not is_int(v) or v.bit_length() > INT_BITS:
                raise Reject("Int")
            return v
        if t == "Str":
            if not isinstance(v, str) or len(v) > SIZE_LIMIT or SURR.search(v):
                raise Reject("Str")
            return v
        if t == "Bool":
            if not isinstance(v, bool):
                raise Reject("Bool")
            return v
        k = t[0]
        if k == "opt":
            return None if v is None else self.decode(t[1], v, vers, checks)
        if k == "list":
            if not isinstance(v, list) or len(v) > SIZE_LIMIT:
                raise Reject("List")
            return [self.decode(t[1], x, vers, checks) for x in v]
        if k == "map":
            if not isinstance(v, dict) or len(v) > SIZE_LIMIT or any(SURR.search(key) for key in v):
                raise Reject("Map")
            return {key: self.decode(t[1], x, vers, checks) for key, x in v.items()}
        S = ver = None
        if k == "rec":
            fields = self.g["types"][t[1]]["fields"]
        else:
            S = t[1]
            ver = vers[S] if vers and S in vers else t[2]
            fields = self.g["schemas"][S]["versions"][str(ver)]["fields"]
        if not isinstance(v, dict) or len(v) != len(fields):
            raise Reject("record")
        out = {}
        for fname, ft in fields:
            if fname not in v:
                raise Reject("field " + fname)
            out[fname] = self.decode(ft, v[fname], vers, checks)
        if S is not None and checks and self.valid(S, ver, out) is not None:
            raise Reject("check")
        return out

    # --------------------------------------------------------------- commands
    def handle(self, msg):
        if not isinstance(msg, dict) or not isinstance(msg.get("cmd"), str) or set(msg) - {"cmd", "args"}:
            return {"ok": False, "error": "invalid_message"}
        args = msg.get("args", {})
        if not isinstance(args, dict):
            return {"ok": False, "error": "invalid_message"}
        cmd = msg["cmd"]
        if cmd.startswith("@"):
            try:
                return self.host(cmd, args)
            except Reject:
                return INVALID
            except ResourceLimit:
                return {"ok": False, "error": "resource_limit"}
        return self.run(cmd, args)

    def run(self, name, args):
        c = self.g["commands"].get(name)
        if c is None:
            return {"ok": False, "error": "unknown_command"}
        params = c["params"]
        if len(args) != len(params) or any(p[0] not in args for p in params):
            return INVALID
        env = dict(self.state)
        try:
            for pn, pt in params:
                env[pn] = self.decode(pt, args[pn])
        except Reject:
            return INVALID
        pending, explicit = {}, set()
        truth_names = [t["name"] for t in self.t_truth]
        try:
            for st in c["steps"]:
                if st[0] == "let":
                    env[st[1]] = self.ev(st[2], env)
                elif st[0] == "set":
                    v = self.ev(st[2], env)
                    env[st[1]] = v
                    pending[st[1]] = v
                    if st[1] in truth_names:        # truth changed: derived values follow at once
                        tenv = {n: env[n] for n in truth_names}
                        for d in self.t_derived:
                            if d["name"] not in explicit:
                                env[d["name"]] = pending[d["name"]] = self.ev(d["rebuild"], dict(tenv))
                    else:
                        explicit.add(st[1])
                else:
                    ok = self.ev(st[2], env)
                    self.hit(st[1], ok)
                    if not ok:
                        return {"ok": False, "error": st[3]}
            result = self.ev(c["ok"], env)
            if pending:
                new = dict(self.state)
                new.update(pending)
                self.state = new
        except ResourceLimit:
            return {"ok": False, "error": "resource_limit"}
        return {"ok": True, "result": result}

    def host(self, cmd, args):
        if cmd == "@reset":
            if args:
                raise Reject()
            self.reset()
            return {"ok": True, "result": None}
        if cmd == "@snapshot":
            if args:
                raise Reject()
            return {"ok": True, "result": self.snapshot()}
        if cmd == "@load":
            if set(args) != {"snapshot"}:
                raise Reject()
            return self.load(args["snapshot"])
        if cmd == "@status":
            if set(args) != {"today"}:
                raise Reject()
            return {"ok": True, "result": self.status(args["today"])}
        if cmd == "@verify":
            if args:
                raise Reject()
            return {"ok": True, "result": {"healed": self.verify()}}
        if cmd == "@corrupt_derived":
            if set(args) != {"name", "value"}:
                raise Reject()
            d = next((d for d in self.t_derived if d["name"] == args["name"]), None)
            if d is None:
                raise Reject()
            self.state[d["name"]] = self.decode(d["type"], args["value"])
            return {"ok": True, "result": None}
        return {"ok": False, "error": "unknown_command"}

    def snapshot(self):
        return {"expression": dict(self.active), "genome": self.g["name"], "hash": self.g["hash"], "nawa": 0,
                "quarantine": list(self.quarantine), "schemas": dict(self.latest), "truth": self.truth_env()}

    def status(self, today):
        t = parse_date(today)
        exp = [{"date": x["date"], "days": parse_date(x["date"]) - t, "id": x["id"]} for x in self.g["expires"]]
        exp.sort(key=lambda r: (r["date"], r["id"]))
        return {"events": list(self.events), "expires": exp, "expression": dict(self.active),
                "genome": self.g["name"], "hash": self.g["hash"],
                "next_expiry_days": min(r["days"] for r in exp) if exp else None,
                "quarantined": len(self.quarantine), "schemas": dict(self.latest)}

    def verify(self):
        healed = []
        env = self.truth_env()
        for d in self.t_derived:
            fresh = self.ev(d["rebuild"], dict(env))
            if canon(fresh) != canon(self.state[d["name"]]):
                self.state[d["name"]] = fresh
                healed.append(d["name"])
                self.events.append({"kind": "derived_healed", "name": d["name"]})
        return healed

    # ------------------------------------------------- loading old snapshots
    def migrate_one(self, S, v, raw):
        try:
            rec = self.decode(["schema", S, v], raw, None, False)
        except Reject:
            return None, "malformed"
        try:
            rec = self.lens_up(S, rec, v, self.latest[S])
        except ResourceLimit:
            return None, "resource"
        if self.valid(S, self.latest[S], rec) is not None:
            return None, "check"
        return rec, None

    def truth_shape(self, typ):
        """('list'|'map', schema name) when a truth variable holds schema records, else None."""
        if isinstance(typ, list) and typ[0] in ("list", "map") and isinstance(typ[1], list) and typ[1][0] == "schema":
            return typ[0], typ[1][1]
        return None

    def load(self, snap):
        g = self.g
        if not isinstance(snap, dict) or not is_int(snap.get("nawa")) or snap["nawa"] != 0 \
                or snap.get("genome") != g["name"]:
            raise Reject()
        vers, truth, quar = snap.get("schemas"), snap.get("truth"), snap.get("quarantine", [])
        if not isinstance(vers, dict) or not isinstance(truth, dict) or not isinstance(quar, list):
            raise Reject()
        V = {}
        for S, lat in self.latest.items():
            v = vers.get(S, lat)
            if not is_int(v) or v < 1:
                raise Reject()
            if v > lat:
                return {"ok": False, "error": "snapshot_from_future"}
            V[S] = v
        if set(truth) != {t["name"] for t in self.t_truth}:
            raise Reject()
        st, q, kept, restored, shapes = {}, [], 0, 0, {}
        for t in self.t_truth:
            name, raw, shape = t["name"], truth[t["name"]], self.truth_shape(t["type"])
            shapes[name] = shape
            if shape is None:
                st[name] = self.decode(t["type"], raw)
                continue
            kind, S = shape
            if kind == "list":
                if not isinstance(raw, list) or len(raw) > SIZE_LIMIT:
                    raise Reject()
                items = [(None, x) for x in raw]
                out = []
            else:
                if not isinstance(raw, dict) or len(raw) > SIZE_LIMIT or any(SURR.search(k) for k in raw):
                    raise Reject()
                items = [(k, raw[k]) for k in sorted(raw)]
                out = {}
            for key, item in items:
                rec, why = self.migrate_one(S, V[S], item)
                if rec is None:
                    q.append({"key": key, "reason": why, "record": item, "schema": S, "var": name, "version": V[S]})
                elif kind == "list":
                    out.append(rec)
                    kept += 1
                else:
                    out[key] = rec
                    kept += 1
            st[name] = out
        for qe in quar:                           # earlier quarantine: try again with today's lenses and checks
            if not (isinstance(qe, dict) and set(qe) == {"key", "reason", "record", "schema", "var", "version"}
                    and isinstance(qe["schema"], str) and isinstance(qe["var"], str) and isinstance(qe["reason"], str)
                    and shapes.get(qe["var"]) is not None and shapes[qe["var"]][1] == qe["schema"]
                    and is_int(qe["version"]) and 1 <= qe["version"] <= self.latest[qe["schema"]]
                    and (qe["key"] is None or isinstance(qe["key"], str))):
                raise Reject()
            kind = shapes[qe["var"]][0]
            rec, why = self.migrate_one(qe["schema"], qe["version"], qe["record"])
            if rec is None:
                q.append(qe)
            elif kind == "list":
                if len(st[qe["var"]]) >= SIZE_LIMIT:
                    raise ResourceLimit()
                st[qe["var"]].append(rec)
                restored += 1
            elif qe["key"] is None or qe["key"] in st[qe["var"]]:
                q.append(dict(qe, reason="conflict"))
            else:
                st[qe["var"]][qe["key"]] = rec
                restored += 1
        self.state = self.with_derived(st, None)
        self.quarantine, self.events = q, []
        self.calls = {n: 0 for n in g["genes"]}
        expr = snap.get("expression")
        same = snap.get("hash") == g["hash"] and isinstance(expr, dict)
        for n, d in g["genes"].items():
            names = [a["name"] for a in d["alleles"]]
            self.active[n] = expr[n] if same and isinstance(expr.get(n), str) and expr.get(n) in names else names[0]
        return {"ok": True, "result": {"loaded": kept, "quarantined": len(q), "restored": restored}}


# ------------------------------------------------------------------ host loop
class Store:
    """Two alternating snapshot slots (a/b). A torn or corrupted slot falls back to the other one.
    Derived state is never written to disk: it is rebuilt from truth at every start."""

    def __init__(self, directory):
        self.dir, self.seq, self.last = directory, 0, None
        self.info = {"slot": None, "seq": 0, "discarded": []}
        os.makedirs(directory, exist_ok=True)

    def boot(self, vm):
        cands = []
        for slot in "ab":
            p = os.path.join(self.dir, slot + ".json")
            if not os.path.exists(p):
                continue
            try:
                obj = json.loads(open(p, encoding="utf-8").read())
                if hashlib.sha256(canon(obj["snapshot"]).encode("utf-8")).hexdigest() != obj["sha256"]:
                    raise ValueError("hash")
                cands.append((obj["seq"], slot, obj["snapshot"]))
            except Exception:
                self.set_aside(slot)
        for seq, slot, snap in sorted(cands, key=lambda c: -c[0]):
            r = vm.handle({"cmd": "@load", "args": {"snapshot": snap}})
            if r["ok"]:
                self.seq, self.last = seq, slot
                self.info.update(slot=slot, seq=seq, load=r["result"])
                return
            self.set_aside(slot)

    def set_aside(self, slot):
        """A slot that cannot be used is never overwritten or deleted: its bytes are kept under a new name."""
        self.info["discarded"].append(slot)
        src, n = os.path.join(self.dir, slot + ".json"), 1
        while os.path.exists(os.path.join(self.dir, "%s.damaged.%d" % (slot, n))):
            n += 1
        os.replace(src, os.path.join(self.dir, "%s.damaged.%d" % (slot, n)))

    def save(self, vm):
        self.seq += 1
        slot = "b" if self.last == "a" else "a"
        snap = vm.snapshot()
        obj = {"seq": self.seq, "sha256": hashlib.sha256(canon(snap).encode("utf-8")).hexdigest(), "snapshot": snap}
        tmp = os.path.join(self.dir, slot + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(canon(obj))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(self.dir, slot + ".json"))
        self.last = slot


def _no_dup(pairs):
    """v0.1: an object that repeats a key is not a valid message (two parsers must never read one text differently)."""
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def _no_token(tok):
    raise ValueError(tok)


def clean(v, depth=0):
    """Message-level validity: nesting <= 64, no lone surrogates in any string or key."""
    if depth > 64:
        raise ValueError("depth")
    if isinstance(v, str):
        if SURR.search(v):
            raise ValueError("surrogate")
    elif isinstance(v, list):
        for x in v:
            clean(x, depth + 1)
    elif isinstance(v, dict):
        for k, x in v.items():
            if SURR.search(k):
                raise ValueError("surrogate")
            clean(x, depth + 1)


def respond(vm, raw):
    """One protocol line (bytes or str) in, one reply object out."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        msg = json.loads(text, parse_constant=_no_token, parse_float=_no_token, object_pairs_hook=_no_dup)
        clean(msg)
    except (ValueError, RecursionError):
        return None, {"ok": False, "error": "invalid_message"}
    return msg, vm.handle(msg)


def serve(vm, inp, out, store=None, verify_every=0):
    n = 0
    for raw in inp:
        if not raw.strip():
            continue
        msg, reply = respond(vm, raw)
        if reply["ok"] and msg["cmd"] not in ("@snapshot", "@status"):
            n += 1
            if verify_every and n % verify_every == 0:
                vm.verify()
            if store:
                store.save(vm)
        out.write(canon(reply) + "\n")
        out.flush()


def main(argv):
    if len(argv) < 2:
        sys.exit("usage: ribosome.py genome.json [--store DIR] [--shadow N] [--verify N] [--drift NAME]")
    opts = {"--store": None, "--shadow": "1", "--verify": "0", "--drift": None}
    i = 2
    while i < len(argv):
        if argv[i] not in opts or i + 1 >= len(argv):
            sys.exit("bad option " + argv[i])
        opts[argv[i]] = argv[i + 1]
        i += 2
    genome = json.loads(open(argv[1], encoding="utf-8").read())
    vm = VM(genome, shadow=int(opts["--shadow"]), drift=[opts["--drift"]] if opts["--drift"] else [])
    store = None
    if opts["--store"]:
        store = Store(opts["--store"])
        store.boot(vm)
        sys.stderr.write(canon({"boot": store.info}) + "\n")
    sys.stdout.reconfigure(encoding="utf-8")
    serve(vm, sys.stdin.buffer, sys.stdout, store, int(opts["--verify"]))


if __name__ == "__main__":
    main(sys.argv)
