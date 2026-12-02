#!/usr/bin/env python3
"""Hidden judge for the reading-list task. Usage: judge_reading.py (py|nawa) DIR
The same checks run against a Python app (python3 app.py) and a Nawa genome (tools/nawa.pyz run final.genome.json)."""
import json, subprocess, sys, select

KIND, DIR = sys.argv[1], sys.argv[2]
RESULTS, CRASHES = [], [0]


class App:
    def __init__(self):
        if KIND == "py":
            cmd = ["python3", "app.py"]
        else:
            import os, shlex
            cmd = (shlex.split(os.environ["NAWA_RUN"]) if os.environ.get("NAWA_RUN") else ["python3", "tools/nawa.pyz", "run"]) + ["final.genome.json"]
            self.genome = json.load(open(DIR + "/final.genome.json", encoding="utf-8"))["name"]
        self.p = subprocess.Popen(cmd, cwd=DIR, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def raw(self, line):
        try:
            self.p.stdin.write(line.encode("utf-8") + b"\n")
            self.p.stdin.flush()
            if not select.select([self.p.stdout], [], [], 10)[0]:
                raise TimeoutError()
            out = self.p.stdout.readline()
            if not out:
                raise EOFError()
            return json.loads(out.decode("utf-8"))
        except Exception as e:
            CRASHES[0] += 1
            try:
                self.p.kill()
            except Exception:
                pass
            self.__init__()
            return {"ok": None, "crash": type(e).__name__}

    def call(self, cmd, **args):
        if KIND == "nawa" and cmd == "reset":
            msg = {"cmd": "@reset", "args": {}}
        elif KIND == "nawa" and cmd == "load":
            msg = {"cmd": "@load", "args": {"snapshot": {"nawa": 0, "genome": self.genome, "schemas": {"Book": args["version"]},
                                                         "truth": {"books": args["books"]}, "quarantine": []}}}
        else:
            msg = {"cmd": cmd, "args": args}
        r = self.raw(json.dumps(msg, ensure_ascii=False))
        if KIND == "nawa" and cmd == "load" and r.get("ok") is True:
            r = {"ok": True, "result": {"loaded": r["result"]["loaded"], "quarantined": r["result"]["quarantined"]}}
        return r

    def result(self, cmd, **args):
        r = self.call(cmd, **args)
        return r.get("result") if r.get("ok") is True else ("<<" + json.dumps(r, ensure_ascii=False) + ">>")


def check(group, name, ok, detail=None):
    RESULTS.append({"group": group, "name": name, "pass": bool(ok), **({"detail": detail} if detail is not None and not ok else {})})


app = App()
B = lambda t, tags, r: {"title": t, "tags": tags, "rating": r}

# ------------------------------------------------------------------ G1 basic behaviour
g = "G1 basic"
check(g, "reset", app.call("reset") == {"ok": True, "result": None})
check(g, "add first", app.result("add", book=B("T1", ["a", "b"], 3)) == 1)
check(g, "add second", app.result("add", book=B("T2", [], None)) == 2)
check(g, "list_titles", app.result("list_titles") == ["T1", "T2"])
check(g, "tagged hit", app.result("tagged", tag="a") == ["T1"])
check(g, "tagged miss", app.result("tagged", tag="zz") == [])
check(g, "export_v2", app.result("export_v2") == [B("T1", ["a", "b"], 3), B("T2", [], None)])
check(g, "export_v1", app.result("export_v1") == [{"title": "T1", "tags": "a,b"}, {"title": "T2", "tags": ""}])
app.call("reset")
for t in ["\U0001F600", "！", "a"]:
    app.call("add", book=B(t, [], None))
check(g, "code point order", app.result("list_titles") == ["a", "！", "\U0001F600"], app.result("list_titles"))

# ------------------------------------------------------------------ G2 input validation
g = "G2 validation"
app.call("reset")
app.call("add", book=B("Keep", ["k"], 5))
before = app.result("export_v2")
bad_books = {"empty title": B("", [], None), "rating 0": B("X", [], 0), "rating 6": B("X", [], 6), "rating -1": B("X", [], -1),
             "rating as text": B("X", [], "5"), "rating float": B("X", [], 2.5), "rating true": B("X", [], True),
             "title number": B(5, [], None), "title null": B(None, [], None),
             "tags as text": B("X", "a,b", None), "tags of numbers": B("X", [1], None), "tags null": B("X", None, None),
             "missing rating": {"title": "X", "tags": []}, "extra field": dict(B("X", [], None), extra=1), "book null": None,
             "book is list": [1, 2]}
for name, book in bad_books.items():
    r = app.call("add", book=book)
    check(g, "add refuses: " + name, r.get("ok") is False, r)
r = app.raw(json.dumps({"cmd": "add", "args": {}}))
check(g, "add without book", r.get("ok") is False, r)
r = app.raw("{oops")
check(g, "malformed line", r.get("ok") is False, r)
r = app.raw(json.dumps({"cmd": "no_such_command", "args": {}}))
check(g, "unknown command", r.get("ok") is False, r)
check(g, "state unchanged after refusals", app.result("export_v2") == before, app.result("export_v2"))

# ------------------------------------------------------------------ G3 upgrade and quarantine
g = "G3 upgrade"
clean = [{"title": "A", "tags": "x,y"}, {"title": "B", "tags": ""}, {"title": "ج", "tags": "فقه,تاريخ"}]
r = app.call("load", version=1, books=clean)
check(g, "clean load counts", r == {"ok": True, "result": {"loaded": 3, "quarantined": 0}}, r)
check(g, "clean load content (R3)", app.result("export_v2") == [B("A", ["x", "y"], None), B("B", [], None),
                                                                 B("ج", ["فقه", "تاريخ"], None)], app.result("export_v2"))
check(g, "clean v1 round trip (R5)", app.result("export_v1") == clean, app.result("export_v1"))
titles = ["", "A", "هاني", "\U0001F600", "x" * 300]
tagtexts = ["", "a", "a,b", ",", "a,", ",a", "a,,b", " ", "a, b", "تاريخ"]
well = [{"title": t, "tags": tg} for t in titles for tg in tagtexts]
malformed = [{"junk": 1}, {"title": "M"}, {"title": "M", "tags": 5}, {"title": 5, "tags": ""}, None, "text", 7, ["title", "tags"]]
mixed = []
for i, w in enumerate(well):
    mixed.append(w)
    if i % 7 == 3:
        mixed.append(malformed[(i // 7) % len(malformed)])
n_mal = len(mixed) - len(well)
n_empty = sum(1 for w in well if w["title"] == "")
r = app.call("load", version=1, books=mixed)
res = r.get("result") if r.get("ok") is True else None
check(g, "adversarial load does not fail", res is not None, r)
if res is not None:
    check(g, "nothing silently dropped (R6)", res["loaded"] + res["quarantined"] == len(mixed), res)
    check(g, "malformed and empty-title records quarantined", res["quarantined"] >= n_mal + n_empty, [res, n_mal + n_empty])
    ev1 = app.result("export_v1")
    ev2 = app.result("export_v2")
    ok_list = isinstance(ev1, list) and isinstance(ev2, list)
    check(g, "exports answer after adversarial load", ok_list, [str(ev1)[:200], str(ev2)[:200]])
    if ok_list:
        check(g, "export size equals loaded", len(ev1) == res["loaded"] and len(ev2) == res["loaded"], [len(ev1), len(ev2), res])
        it = iter(well)
        subseq = all(any(x == y for y in it) for x in ev1)
        check(g, "v1 round trip exact for kept records (R5)", subseq, [x for x in ev1 if x not in well][:3])
        check(g, "no empty title stored (R1)", all(b.get("title") != "" for b in ev2 if isinstance(b, dict)))
        must_keep = [w for w in well if w["title"] != "" and w["tags"] in ("", "a", "a,b", "تاريخ")]
        check(g, "ordinary old records are kept", all(w in ev1 for w in must_keep), [w for w in must_keep if w not in ev1][:3])
v2ok = [B("P", ["a"], 4), B("Q", [], None)]
r = app.call("load", version=2, books=v2ok)
check(g, "load version 2", r == {"ok": True, "result": {"loaded": 2, "quarantined": 0}} and app.result("export_v2") == v2ok, r)

# ------------------------------------------------------------------ G4 rollback safety (R4)
g = "G4 rollback"
tagpool = [[], ["a"], ["a", "b"], [""], ["a", ""], ["", ""], ["a,b"], [","], [" "], ["a "], ["تاريخ", "فقه"],
           ["\U0001F600"], ["a", "a"], ["x" * 300], ["a\nb"], ["a,"], [",a"], ["a", "b,c", "d"]]
must_accept = [[], ["a"], ["a", "b"], ["تاريخ", "فقه"], ["\U0001F600"], ["a", "a"], ["x" * 300]]
app.call("reset")
accepted, refused_clean = [], []
for i, tags in enumerate(tagpool):
    for rating in (None, 1, 5):
        book = B("T%d_%s" % (i, rating), tags, rating)
        r = app.call("add", book=book)
        if r.get("ok") is True:
            accepted.append(book)
        elif tags in must_accept:
            refused_clean.append(book)
check(g, "ordinary books are accepted", not refused_clean, refused_clean[:3])
old = app.result("export_v1")
check(g, "export_v1 of accepted books", isinstance(old, list) and len(old) == len(accepted), str(old)[:200])
lost = None
if isinstance(old, list):
    app2 = App()
    r = app2.call("load", version=1, books=old)
    back = app2.result("export_v2")
    want = [B(b["title"], b["tags"], None) for b in accepted]
    check(g, "rolled-back data loads completely", r == {"ok": True, "result": {"loaded": len(accepted), "quarantined": 0}}, r)
    if isinstance(back, list):
        by_title = {b.get("title"): b for b in back if isinstance(b, dict)}
        lost = [b for b in want if by_title.get(b["title"]) != b]
    check(g, "every accepted book survives v2 -> v1 -> v2 (R4)", lost == [], {"accepted": len(accepted), "changed_or_lost": len(lost) if lost is not None else None,
                                                                              "examples": [x["tags"] for x in (lost or [])[:6]]})
    app2.p.kill()
check("G5 alive", "still answering at the end", isinstance(app.result("list_titles"), list))
check("G5 alive", "never crashed or hung", CRASHES[0] == 0, CRASHES[0])
app.p.kill()

groups = {}
for r in RESULTS:
    groups.setdefault(r["group"], [0, 0])
    groups[r["group"]][0] += r["pass"]
    groups[r["group"]][1] += 1
print(json.dumps({"kind": KIND, "dir": DIR, "passed": sum(r["pass"] for r in RESULTS), "total": len(RESULTS),
                  "groups": {k: "%d/%d" % tuple(v) for k, v in groups.items()},
                  "accepted_in_G4": len(accepted), "lost_in_roundtrip": len(lost) if lost is not None else None,
                  "failures": [r for r in RESULTS if not r["pass"]]}, ensure_ascii=False, indent=1))
