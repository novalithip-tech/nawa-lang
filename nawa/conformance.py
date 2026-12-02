#!/usr/bin/env python3
"""Builds conformance suites: input lines plus the reference ribosome's exact output.
Usage: conformance.py OUTDIR SEED"""
import json, sys, os, random, subprocess, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nawa
from ribosome import VM, canon, respond

MAIN = __name__ == "__main__"
OUT, SEED = (sys.argv[1], int(sys.argv[2])) if MAIN else (None, 0)
HERE = os.path.dirname(os.path.abspath(__file__))
if MAIN:
    os.makedirs(OUT, exist_ok=True)


def build(path, lax):
    src = open(path, encoding="utf-8").read()
    p = nawa.Parser(nawa.lex(src))
    name, decls = p.program()
    ck = nawa.Checker(name, decls, lax=lax)
    ck.run()
    assert not p.errors and not ck.diags, (p.errors, ck.diags)
    g = ck.genome()
    return ck, g


def J(o):
    return json.dumps(o, ensure_ascii=False).encode("utf-8")


class Suite:
    def __init__(self, name, ck, genome, flags=""):
        self.name, self.ck, self.g, self.flags = name, ck, genome, flags
        drift = ["utf16_sort"] if "--drift" in flags else []
        import re as _re
        _m = _re.search(r"--shadow (\d+)", flags)
        shadow = int(_m.group(1)) if _m else 1
        self.final_lf = True
        self.vm = VM(genome, shadow=shadow, drift=drift)
        self.gen = nawa.Gen(ck, VM(genome), SEED)
        self.lines = []

    def send(self, raw):
        """Append one input line (bytes or object) and return the reference reply object (or None)."""
        if not isinstance(raw, bytes):
            raw = J(raw)
        self.lines.append(raw)
        if not raw.strip():
            return None
        return respond(self.vm, raw)[1]

    def cmd(self, _c, **args):
        return self.send({"cmd": _c, "args": args})

    def random_commands(self, per_cmd):
        r = self.gen.rnd
        for name, c in self.g["commands"].items():
            for i in range(per_cmd):
                args = {}
                for pn, pt in c["params"]:
                    pool = self.gen.pool(pt)
                    args[pn] = pool[i % len(pool)] if i < 12 else self.gen.rand(pt)
                self.cmd(name, **json.loads(canon(args)))

    def write(self):
        base = os.path.join(OUT, self.name)
        with open(base + ".genome.json", "w", encoding="utf-8") as f:
            f.write(canon(self.g))
        with open(base + ".in.jsonl", "wb") as f:
            f.write(b"\n".join(self.lines) + (b"\n" if self.final_lf else b""))
        if self.flags:
            open(base + ".flags", "w").write(self.flags + "\n")
        cmdline = [sys.executable, os.path.join(HERE, "ribosome.py"), base + ".genome.json"] + self.flags.split()
        out = subprocess.run(cmdline, stdin=open(base + ".in.jsonl", "rb"), capture_output=True, check=True).stdout
        open(base + ".out.jsonl", "wb").write(out)
        return len(self.lines), out.count(b"\n")


def main():
    ck_k, g_k = build(os.path.join(HERE, "kitchen.nawa"), True)
    ck_c, g_c = build(os.path.join(HERE, "contacts.nawa"), False)
    stats = {}

    # ------------------------------------------------------------------ suite 1: built-ins and expressions
    s = Suite("kitchen", ck_k, g_k)
    s.random_commands(40)
    big = 2 ** 4095
    H = [
        {"cmd": "ints", "args": {"a": 7, "b": 0}}, {"cmd": "ints", "args": {"a": -7, "b": 2}}, {"cmd": "ints", "args": {"a": 7, "b": -2}},
        {"cmd": "ints", "args": {"a": -7, "b": -2}}, {"cmd": "ints", "args": {"a": -6, "b": 3}}, {"cmd": "ints", "args": {"a": 0, "b": -5}},
        {"cmd": "ints", "args": {"a": big, "b": 1}}, {"cmd": "ints", "args": {"a": big, "b": 2}}, {"cmd": "ints", "args": {"a": big, "b": big}},
        {"cmd": "ints", "args": {"a": -big, "b": -1}}, {"cmd": "ints", "args": {"a": 2 * big, "b": 1}}, {"cmd": "ints", "args": {"a": 2 * big - 1, "b": 1}},
        {"cmd": "ints", "args": {"a": 1114111, "b": 55296}}, {"cmd": "ints", "args": {"a": 55295, "b": 57344}}, {"cmd": "ints", "args": {"a": 57343, "b": 1114112}},
        {"cmd": "ints", "args": {"a": 128512, "b": 65281}}, {"cmd": "ints", "args": {"a": True, "b": 1}}, {"cmd": "ints", "args": {"a": "1", "b": 1}},
        {"cmd": "ints", "args": {"a": 1}}, {"cmd": "ints", "args": {"a": 1, "b": 2, "c": 3}}, {"cmd": "ints", "args": {"a": None, "b": 2}},
    ]
    for sv in [" \t x \n\r", " x ", "İIßZ", "Ａa", "007", "-0", "+5", " 5", "5_0", "٣", "-", "", "--1", "1" * 1200,
               "1" * 1201, "-" + "9" * 1199, "a\U0001F600b", "هاني", "A\u0000B", "\u2028\u007f\u001f\"\\/", "é"]:
        H.append({"cmd": "str_info", "args": {"s": sv}})
    for a, b in [("a\U0001F600b\U0001F600c", "\U0001F600"), ("", ""), ("abc", ""), ("\U0001F600", "！"), ("！", "\U0001F600"), ("aXbXc", "X"),
                 ("XX", "X"), ("aaa", "aa"), ("abc", "abcd"), ("ab", "ab"), ("퟿", ""), ("z", "é"), ("a,b,,c", ","), (",", ",")]:
        H.append({"cmd": "str2", "args": {"a": a, "b": b}})
    for sv, i, j in [("a\U0001F600b", 1, 2), ("abc", -5, 100), ("abc", 2, 1), ("abc", 3, 3), ("", 0, 0), ("\U0001F600\U0001F600", 1, 5), ("abc", 0, -1)]:
        H.append({"cmd": "str_slice", "args": {"s": sv, "i": i, "j": j}})
    for xs, i, x in [(["\U0001F600", "！", "a"], 1, ","), (["b", "a", "b", "a"], -1, "a"), ([], 0, ""), (["x"], 100, "y"), (["a", "A", "é", "e"], 2, ""),
                     (["퟿", "", "\U00010000", "￿"], 2, "-")]:
        H.append({"cmd": "lists", "args": {"xs": xs, "i": i, "x": x}})
    H += [{"cmd": "int_list", "args": {"xs": [3, -1, 10 ** 30, 2, -10 ** 30]}}, {"cmd": "int_list", "args": {"xs": []}}, {"cmd": "int_list", "args": {"xs": [big, big]}},
          {"cmd": "maps", "args": {"m": {"\U0001F600": 1, "！": 2, "a": 3}, "k": "a", "v": 9}}, {"cmd": "maps", "args": {"m": {}, "k": "", "v": 0}},
          {"cmd": "maps", "args": {"m": {"": 5}, "k": "", "v": 6}}, {"cmd": "maps", "args": {"m": {"k": None}, "k": "k", "v": 1}},
          {"cmd": "opts", "args": {"a": None, "b": None}}, {"cmd": "opts", "args": {"a": "", "b": 0}}, {"cmd": "opts", "args": {"a": "x", "b": None}},
          {"cmd": "comps", "args": {"xs": ["", "ab", "abc", "b", "aaaaa"], "ps": [{"a": 2, "b": None}, {"a": 1, "b": "z"}, {"a": 1, "b": None}, {"a": 0, "b": "\U0001F600"}, {"a": 0, "b": "！"}]}},
          {"cmd": "comps", "args": {"xs": [], "ps": []}}, {"cmd": "recs", "args": {"p": {"a": 1, "b": None}}}, {"cmd": "recs", "args": {"p": {"b": "q", "a": -1}}},
          {"cmd": "recs", "args": {"p": {"a": 1}}}, {"cmd": "recs", "args": {"p": {"a": 1, "b": None, "c": 0}}}, {"cmd": "recs", "args": {"p": [1, None]}},
          {"cmd": "optlist", "args": {"xs": [None, 1, None]}}, {"cmd": "optlist", "args": {"xs": [None, "x"]}},
          {"cmd": "nested", "args": {"m": {"b": [], "a": [{"a": 1, "b": None}, {"a": 2, "b": "x"}]}}}, {"cmd": "nested", "args": {"m": {"a": [{"a": "x", "b": None}]}}},
          {"cmd": "guarded", "args": {"a": -1, "s": ""}}, {"cmd": "guarded", "args": {"a": 1, "s": ""}}, {"cmd": "guarded", "args": {"a": 0, "s": "ok"}},
          {"cmd": "blowup", "args": {"n": 2}}, {"cmd": "blowup", "args": {"n": 1}}, {"cmd": "blowup", "args": {"n": -1}}, {"cmd": "blowup", "args": {"n": 0}},
          {"cmd": "grow", "args": {"s": "ab"}}, {"cmd": "grow", "args": {"s": ""}}, {"cmd": "upgrade", "args": {"o": {"name": "", "qty": -5}}},
          {"cmd": "upgrade", "args": {"o": {"name": "n", "qty": 5, "note": None}}}]
    for h in H:
        s.send(h)
    deep = lambda n: "[" * n + "]" * n
    RAW = [b"{oops", b"[]", b"7", b"null", b'"cmd"', b'{"cmd":5}', b'{"cmd":"get_state","args":null}', b'{"cmd":"get_state","args":[]}',
           b'{"cmd":"get_state","extra":1}', b'{"cmd":"get_state"}', b'{"args":{}}', b'{"cmd":"nope"}', b'{"cmd":"@nope"}', b'{"cmd":""}',
           b'{"cmd":"str_info","args":{"s":"\\ud800"}}', b'{"cmd":"str_info","args":{"s":"\\ud83d\\ude00"}}', b'{"cmd":"str_info","args":{"s":"\\ude00\\ud83d"}}',
           b'{"cmd":"str_info","args":{"s":"a","s":"b"}}', b'\xef\xbb\xbf{"cmd":"get_state"}', b'{"cmd":"str_info","args":{"s":"\xff"}}',
           b'{"cmd":"str_info","args":{"s":"\xc3\xa9"}}', b"   ", b"\t", b"", b'{"cmd":\r"get_state"}', b'{"cmd":"get_state"}\r', b'  {"cmd" : "get_state" , "args" : { } }  ',
           b'{"cmd":"ints","args":{"a":1.0,"b":2}}', b'{"cmd":"ints","args":{"a":1e2,"b":2}}', b'{"cmd":"ints","args":{"a":-0,"b":2}}',
           b'{"cmd":"ints","args":{"a":01,"b":2}}', b'{"cmd":"ints","args":{"a":NaN,"b":1}}', b'{"cmd":"ints","args":{"a":Infinity,"b":1}}',
           b'{"cmd":"ints","args":{"a":' + b"9" * 5000 + b',"b":1}}', b'{"cmd":"ints","args":{"a":' + str(2 ** 4096 - 1).encode() + b',"b":0}}',
           b'{"cmd":"ints","args":{"a":-' + str(2 ** 4096).encode() + b',"b":0}}', b'{"cmd":"maps","args":{"m":{"\\ud800":1},"k":"a","v":1}}',
           ('{"cmd":"nested","args":{"m":%s}}' % deep(63)).encode(), ('{"cmd":"nested","args":{"m":%s}}' % deep(64)).encode(),
           ('{"cmd":"nested","args":{"m":{"a":%s}}}' % deep(62)).encode(), ('{"cmd":"nested","args":{"m":{"a":%s}}}' % deep(63)).encode(),
           b'{"cmd":"get_state","args":{}}{"cmd":"get_state"}', b'{"cmd":"get_state","args":{}} x', b"{'cmd':'get_state'}", b'{"cmd":"get_state",}']
    for raw in RAW:
        s.send(raw)
    # stateful part
    item = lambda n, q, note=None: {"name": n, "qty": q, "note": note}
    for i in range(6):
        s.cmd("put_item", item=item("i%d" % i, i + 1, "n" if i % 2 else None))
    s.cmd("put_item", item=item("bad", -1)); s.cmd("put_item", item={"name": "x", "qty": 1}); s.cmd("put_item", item=dict(item("x", 1), extra=1))
    s.cmd("key_item", k="\U0001F600", item=item("m1", 1)); s.cmd("key_item", k="a", item=item("m2", 2)); s.cmd("key_item", k="a", item=item("m3", 3))
    s.cmd("note", s="first"); s.cmd("get_state"); s.cmd("export_old")
    snap1 = s.cmd("@snapshot")["result"]
    s.cmd("@status", today="2026-12-01"); s.cmd("@status", today="2027-03-15"); s.cmd("@status", today="2028-02-29"); s.cmd("@status", today="2026-02-30")
    s.cmd("@status", today="2026-2-3"); s.cmd("@status", today="0000-01-01"); s.cmd("@status", today="2024-02-29"); s.cmd("@status", today="2025-02-29")
    s.cmd("@status", today=20261201); s.cmd("@status"); s.cmd("@status", today="2026-12-01", extra=1); s.cmd("@status", today="9999-12-31"); s.cmd("@status", today="0001-01-01")
    s.cmd("@verify"); s.cmd("@corrupt_derived", name="total", value=999); s.cmd("get_state"); s.cmd("@corrupt_derived", name="names", value=["zz"]); s.cmd("note", s="second")
    s.cmd("@verify"); s.cmd("get_state"); s.cmd("@status", today="2026-12-01"); s.cmd("@corrupt_derived", name="nope", value=1); s.cmd("@corrupt_derived", name="total", value="x")
    s.cmd("@corrupt_derived", name="items", value=[]); s.cmd("@verify", x=1); s.cmd("@reset", x=1); s.cmd("@snapshot", x=1)
    s.cmd("@load", snapshot=snap1); s.cmd("@snapshot"); s.cmd("@reset"); s.cmd("@snapshot")
    old = {"nawa": 0, "genome": "kitchen", "schemas": {"Item": 1}, "truth": {
        "items": [{"name": "a", "qty": 1}, {"name": "", "qty": 2}, {"junk": 1}, {"name": "c", "qty": -3}, None, {"name": "d", "qty": 4, "note": None}, {"name": "e", "qty": 2 ** 4096}, "x", {"name": "f", "qty": 0}],
        "by_key": {"\U0001F600": {"name": "k1", "qty": 1}, "！": {"name": "", "qty": 1}, "a": [1], "b": {"name": "k2", "qty": 7}},
        "counter": 41, "notes": ["n"]}}
    s.cmd("@load", snapshot=old); snap2 = s.cmd("@snapshot")["result"]; s.cmd("get_state"); s.cmd("export_old")
    s.cmd("@load", snapshot=snap2); s.cmd("@snapshot")
    retry = dict(snap2, quarantine=[
        {"key": None, "reason": "check", "record": {"name": "back", "qty": 5}, "schema": "Item", "var": "items", "version": 1},
        {"key": "b", "reason": "check", "record": {"name": "dup", "qty": 5, "note": None}, "schema": "Item", "var": "by_key", "version": 2},
        {"key": "new", "reason": "malformed", "record": {"name": "fresh", "qty": 5, "note": "ok"}, "schema": "Item", "var": "by_key", "version": 2},
        {"key": None, "reason": "x", "record": {"name": "nokey", "qty": 5, "note": None}, "schema": "Item", "var": "by_key", "version": 2},
        {"key": None, "reason": "still", "record": {"name": "", "qty": 5}, "schema": "Item", "var": "items", "version": 1}])
    s.cmd("@load", snapshot=retry); s.cmd("@snapshot")
    for bad in [dict(old, schemas={"Item": 3}), dict(old, schemas={"Item": 0}), dict(old, schemas={"Item": "1"}), dict(old, schemas={"Item": True}), dict(old, genome="other"),
                dict(old, nawa=1), dict(old, nawa=False), dict(old, nawa="0"), dict(old, truth={"items": []}), dict(old, truth=dict(old["truth"], counter="x")),
                dict(old, truth=dict(old["truth"], items={})), dict(old, truth=dict(old["truth"], by_key=[])), dict(old, truth=dict(old["truth"], extra=1)),
                dict(old, quarantine={}), dict(old, quarantine=[{"key": None}]), dict(old, quarantine=[{"key": 5, "reason": "r", "record": {}, "schema": "Item", "var": "items", "version": 1}]),
                dict(old, quarantine=[{"key": None, "reason": "r", "record": {}, "schema": "Item", "var": "counter", "version": 1}]),
                dict(old, quarantine=[{"key": None, "reason": "r", "record": {}, "schema": "Item", "var": "items", "version": 3}]),
                dict(old, quarantine=[{"key": None, "reason": "r", "record": {}, "schema": "Nope", "var": "items", "version": 1}]),
                dict(old, schemas={}), dict(old, schemas={"Other": 9, "Item": 2}), [old], None]:
        s.cmd("@load", snapshot=bad)
    s.send({"cmd": "@load", "args": {}}); s.send({"cmd": "@load", "args": {"snapshot": old, "x": 1}}); s.cmd("@snapshot")
    # ---- v0.1: every point the first independent port listed as unsettled is now pinned by a case
    VT, FF = bytes([0x0b]), bytes([0x0c])
    s.send({"cmd": "int_list", "args": {"xs": [2 ** 4096 - 1, 1, -1]}})
    for raw in [b'{"cmd":"str_info","args":{"s":"\\ud800","s":"b"}}', b'{"cmd":"ints","args":{"a":1.5,"a":1,"b":2}}', b'{"cmd":"get_state","args":{},"args":{}}',
                b'{"cmd":"nested","args":{"m":{"a":[],"a":[]}}}', b'{"cmd":"get_state","cmd":"get_state"}',
                b'{"cmd":"nested","args":{"m":' + b"[" * 63 + b"1" + b"]" * 63 + b"}}", b'{"cmd":"nested","args":{"m":' + b"[" * 62 + b"1" + b"]" * 62 + b"}}",
                VT + b'{"cmd":"get_state"}', b'{"cmd":"get_state"}' + FF, FF, VT + b" " + FF]:
        s.send(raw)
    for sv in ["12\n", "\n12", "12 ", chr(0x662) + chr(0x660)]:
        s.cmd("str_info", s=sv)
    for dt in ["2026-12-01\n", "".join(chr(0x660 + int(ch)) if ch.isdigit() else ch for ch in "2026-12-01"), chr(0xFF12) + "026-12-01", " 2026-12-01"]:
        s.cmd("@status", today=dt)
    base = {"nawa": 0, "genome": "kitchen", "schemas": {"Item": 2}, "truth": {"items": [], "by_key": {}, "counter": 0, "notes": []}}
    qe = {"key": None, "reason": "r", "record": {"name": "back", "qty": 5}, "schema": "Item", "var": "items", "version": 1}
    for snapx in [dict(base, quarantine=[dict(qe, key="k")]), dict(base, quarantine=[dict(qe, var="by_key")]), dict(base, schemas={"Item": 10 ** 30}),
                  dict(base, nawa=10 ** 30), dict(base, quarantine=[dict(qe, version=10 ** 30)])]:
        s.cmd("@load", snapshot=snapx); s.cmd("@snapshot")
    s.send(b'{"cmd":"@load","args":{"snapshot":{"nawa":0,"genome":"kitchen","schemas":{"Item":' + str(2 ** 4097).encode() + b'},"truth":{"items":[],"by_key":{},"counter":0,"notes":[]}}}}')
    stats["kitchen"] = s.write()

    s = Suite("nolf", ck_k, g_k)          # the last line has no line feed
    s.cmd("counter"); s.cmd("get_state")
    s.final_lf = False
    stats["nolf"] = s.write()

    # ---- gene corners: resource limits inside alleles, nested gene calls, genes in conditions and in derived state
    ck_g, g_g = build(os.path.join(HERE, "genelab.nawa"), True)
    E, F, LONG = chr(0x1F600), chr(0xFF01), "x" * 600000
    for name, flags in (("genelab", ""), ("genelab_shadow2", "--shadow 2"), ("genelab_drift", "--drift utf16_sort"), ("genelab_drift2", "--shadow 2 --drift utf16_sort"),
                        ("genelab_drift5", "--shadow 5 --drift utf16_sort"), ("genelab_drift0", "--shadow 0 --drift utf16_sort")):
        s = Suite(name, ck_g, g_g, flags)
        st = lambda: s.cmd("@status", today="2026-12-01")
        s.cmd("q_any", xs=["abc", LONG]); s.cmd("q_any", xs=["a", LONG]); s.cmd("q_all", xs=["a", LONG]); s.cmd("q_all", xs=["abc", LONG]); s.cmd("q_find", xs=["a", "abc", LONG])
        s.cmd("q_count", xs=["abc", LONG]); s.cmd("q_and", a="a", b=LONG); s.cmd("q_and", a="abc", b=LONG); s.cmd("q_or", a="abc", b=LONG); s.cmd("q_or", a="a", b=LONG); st()
        s.cmd("nest", xs=[F, E]); st(); s.cmd("nest", xs=[E, F]); s.cmd("nest", xs=["b", "a"]); s.cmd("nest", xs=["b", "a"]); s.cmd("nest", xs=[E, F, "a"]); st()
        s.cmd("note", s=E); s.cmd("note", s=F); s.cmd("note", s="a"); s.cmd("view"); st()
        snap = s.cmd("@snapshot")["result"]
        s.cmd("@reset"); s.cmd("view"); st(); s.cmd("@load", snapshot=snap); s.cmd("view"); st(); s.cmd("q_any", xs=["abc"]); s.cmd("q_any", xs=["abc"]); s.cmd("nest", xs=[F, E])
        s.cmd("note", s=F); s.cmd("view"); st(); s.cmd("@verify")
        s.cmd("@load", snapshot=dict(snap, expression={"srt": "slow", "dbl": "fast", "outer": "direct"})); st(); s.cmd("@load", snapshot=dict(snap, hash="x")); st()
        s.random_commands(8)
        stats[name] = s.write()

    # ------------------------------------------------------------------ suite 2: a real app with old data
    s = Suite("contacts", ck_c, g_c)
    s.random_commands(60)
    c2 = lambda n, u, d: {"full_name": n, "created": "2026-01-01", "user": u, "domain": d}
    s.cmd("@reset")
    for n, u, d in [("Sara", "sara", "ex.com"), ("\U0001F600", "e", "ex.com"), ("！", "f", "ex.com"), ("Omar", None, None), ("Bad", "a@b", None), ("Bad2", None, "x.org"), ("", "u", None)]:
        s.cmd("add", record=c2(n, u, d))
    s.cmd("find_domain", d="ex.com"); s.cmd("find_domain", d=""); s.cmd("export"); s.cmd("@status", today="2026-12-01")
    olds = [{"name": n, "email": e, "legacy_flag": f} for n in ["", "A", "هاني", "\U0001F600"] for e in [None, "", "@", "a@", "@b", "a@b", "a@b@c", "x"] for f in (True, False)]
    s.cmd("@load", snapshot={"nawa": 0, "genome": "contacts", "schemas": {"Contact": 1}, "truth": {"contacts": olds + [{"name": 1}, 5]}})
    s.cmd("export"); s.cmd("find_domain", d="b"); s.cmd("find_domain", d="b@c"); sn = s.cmd("@snapshot")["result"]; s.cmd("@load", snapshot=sn); s.cmd("@snapshot")
    stats["contacts"] = s.write()

    # ------------------------------------------------------------------ suite 3 and 4: simulated platform drift
    for name, flags in (("drift", "--drift utf16_sort"), ("drift_noshadow", "--shadow 0 --drift utf16_sort"), ("shadow3", "--shadow 3 --drift utf16_sort")):
        s = Suite(name, ck_k, g_k, flags)
        for xs in (["b", "a"], ["a", "é"], ["！", "\U0001F600"], ["\U0001F600", "！"], ["\U0001F600", "！", "a"], ["z", "a"]):
            s.cmd("lists", xs=xs, i=0, x="-")
            s.cmd("@status", today="2026-12-01")
        for n in ("\U0001F600", "！", "m"):
            s.cmd("put_item", item=item(n, 1))
        s.cmd("note", s="x"); sn = s.cmd("@snapshot")["result"]; s.cmd("@reset"); s.cmd("@status", today="2026-12-01")
        s.cmd("@load", snapshot=sn); s.cmd("@status", today="2026-12-01"); s.cmd("lists", xs=["！", "\U0001F600"], i=0, x="-")
        s.cmd("@load", snapshot=dict(sn, hash="other")); s.cmd("@status", today="2026-12-01")
        s.cmd("@load", snapshot=dict(sn, expression={"sorted_strs": "nope"})); s.cmd("@status", today="2026-12-01")
        s.random_commands(6)
        stats[name] = s.write()
    print(json.dumps(stats))


if MAIN:
    main()
