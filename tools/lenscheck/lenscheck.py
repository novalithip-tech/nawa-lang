#!/usr/bin/env python3
"""lenscheck: test a pair of data-migration functions (a "lens") in any Python codebase, with no new language.

The module under test defines:
  OLD_FIELDS, NEW_FIELDS : dict field -> type, types: "str", "int", "bool", "str?", "int?"
  up(old) -> new, down(new) -> old           : the migration and its rollback (plain dicts)
  valid_old(rec) -> bool, valid_new(rec) -> bool   (optional; default: always valid)
  UP_FORGETS, DOWN_FORGETS : sets of field names a direction is allowed to lose (optional)
Laws checked on generated records (boundary strings, non-ASCII, big ints, the module's own string literals):
  L1 for a valid old record o: up(o) is valid, or the old record is declared quarantinable (QUARANTINE = True)
  L2 down(up(o)) == o, except fields in UP_FORGETS
  L3 for a valid new record n: down(n) is valid, and up(down(n)) == n except fields in DOWN_FORGETS
  L4 a declared forgotten field that is never actually lost is reported (stale declaration)
Exit code 0 when every law holds. Output: one JSON report.
Usage: python3 lenscheck.py MODULE.py [--n 2000] [--seed 1]"""
import ast, importlib.util, itertools, json, random, sys

def load(path):
    spec = importlib.util.spec_from_file_location("lens_under_test", path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    lits = {n.value for n in ast.walk(ast.parse(open(path, encoding="utf-8").read())) if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) <= 20}
    return m, sorted(lits)

def pools(lits):
    s = ["", " ", "a", "A b", "@", "a@b", "@b", "a@", ",", "a,b", "هاني", "\U0001F600", "x" * 50, "0", "-1", "null"]
    s += lits + [a + b for a, b in itertools.product(lits[:12], ["", "x", "@", ","])] + [a + b for a, b in itertools.product(["x", "@"], lits[:12])]
    return {"str": s, "int": [0, 1, -1, 2, 5, 6, 10 ** 6, -(2 ** 31), 2 ** 53], "bool": [True, False]}

def gen(fields, P, r):
    rec = {}
    for f, t in fields.items():
        opt = t.endswith("?"); base = t.rstrip("?")
        rec[f] = None if opt and r.random() < 0.25 else r.choice(P[base])
    return rec

def run(path, n, seed):
    m, lits = load(path)
    P, r = pools(lits), random.Random(seed)
    vo = getattr(m, "valid_old", lambda x: True); vn = getattr(m, "valid_new", lambda x: True)
    uf, df = set(getattr(m, "UP_FORGETS", ())), set(getattr(m, "DOWN_FORGETS", ()))
    quarantine = getattr(m, "QUARANTINE", False)
    fails, lost_up, lost_down, counts = [], set(), set(), {"old": 0, "new": 0, "quarantined": 0}
    def bad(law, rec, detail):
        if sum(1 for f in fails if f["law"] == law) < 3: fails.append({"law": law, "record": rec, "detail": detail})
    for _ in range(n):
        o = gen(m.OLD_FIELDS, P, r)
        if not vo(o): continue
        counts["old"] += 1
        try: u = m.up(o)
        except Exception as e: bad("L1", o, "up raised " + type(e).__name__); continue
        if not vn(u):
            if quarantine: counts["quarantined"] += 1; continue
            bad("L1", o, {"up": u}); continue
        try: back = m.down(u)
        except Exception as e: bad("L2", o, "down raised " + type(e).__name__); continue
        diff = {f for f in m.OLD_FIELDS if back.get(f) != o.get(f)}
        lost_up |= diff
        if diff - uf: bad("L2", o, {"down(up(old))": back, "lost": sorted(diff - uf)})
    for _ in range(n):
        nw = gen(m.NEW_FIELDS, P, r)
        if not vn(nw): continue
        counts["new"] += 1
        try: d = m.down(nw)
        except Exception as e: bad("L3", nw, "down raised " + type(e).__name__); continue
        if not vo(d): bad("L3", nw, {"down": d, "problem": "rollback gives an invalid old record"}); continue
        try: again = m.up(d)
        except Exception as e: bad("L3", nw, "up raised " + type(e).__name__); continue
        diff = {f for f in m.NEW_FIELDS if again.get(f) != nw.get(f)}
        lost_down |= diff
        if diff - df: bad("L3", nw, {"up(down(new))": again, "lost": sorted(diff - df)})
    for f in sorted(uf - lost_up): bad("L4", None, "UP_FORGETS declares %s, which is never lost" % f)
    for f in sorted(df - lost_down): bad("L4", None, "DOWN_FORGETS declares %s, which is never lost" % f)
    return {"ok": not fails, "tested": counts, "failures": fails}

if __name__ == "__main__":
    a = sys.argv[1:]; n = int(a[a.index("--n") + 1]) if "--n" in a else 2000; s = int(a[a.index("--seed") + 1]) if "--seed" in a else 1
    rep = run(a[0], n, s); print(json.dumps(rep, ensure_ascii=False, indent=1, default=str)); sys.exit(0 if rep["ok"] else 1)
