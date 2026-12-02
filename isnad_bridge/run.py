import os
NAWA = os.environ.get("NAWA_DIR", "../nawa")
import json, subprocess, sys, time
sys.path.insert(0, "shared_mind/kernel")
import isnad_verify as V
cases = json.load(open("diff/cases.json"))
t0 = time.time()
py = [(lambda s: None if s is None else s[0])(V.quote_span(q, t)) for _, q, t in cases]
tp = time.time() - t0
js_src = """
const V=require('./diff/isnad_verify_copy.js');const fs=require('fs');
const c=JSON.parse(fs.readFileSync('diff/cases.json','utf8'));
const out=c.map(([k,q,t])=>{const s=V.quoteSpan(q,t);return s?s[0]:null});
fs.writeFileSync('diff/js.json',JSON.stringify(out));"""
t0 = time.time(); subprocess.run(["node", "-e", js_src], check=True); tj = time.time() - t0
js = json.load(open("diff/js.json"))
inp = "\n".join(json.dumps({"cmd": "span", "args": {"quote": q, "text": t}}, ensure_ascii=False) for _, q, t in cases) + "\n"
res = {}
for label, cmd in (("nawa_py", ["python3", NAWA + "/ribosome.py"]), ("nawa_js", ["node", NAWA + "/ribosome_port.mjs"])):
    t0 = time.time()
    out = subprocess.run(cmd + ["nawa_port/quote.genome.json"], input=inp.encode(), capture_output=True).stdout.decode().splitlines()
    res[label] = ([json.loads(x).get("result", "ERR:" + str(json.loads(x).get("error"))) for x in out], time.time() - t0)
# JS kernel returns code-unit positions (UTF-16); convert to code points for comparison on astral texts
def cp(t, u):
    if u is None: return None
    n = 0; i = 0
    norm = V.norm(t)
    for ch in norm:
        if n >= u: break
        n += 2 if ord(ch) > 0xFFFF else 1; i += 1
    return i
js_cp = [cp(t, u) for (_, q, t), u in zip(cases, js)]
rows = {}
for i, (kind, q, t) in enumerate(cases):
    r = rows.setdefault(kind, {"n": 0, "py_js": 0, "py_nawapy": 0, "py_nawajs": 0, "found": 0})
    r["n"] += 1; r["found"] += py[i] is not None
    r["py_js"] += py[i] != js_cp[i]
    r["py_nawapy"] += py[i] != res["nawa_py"][0][i]
    r["py_nawajs"] += py[i] != res["nawa_js"][0][i]
tot = {k: sum(r[k] for r in rows.values()) for k in ("n", "found", "py_js", "py_nawapy", "py_nawajs")}
print("TOTAL", tot)
for k, r in rows.items():
    if r["py_js"] or r["py_nawapy"] or r["py_nawajs"] or r["n"] < 3: print(k, r)
print("seconds: kernel_py %.1f kernel_js %.1f nawa_on_py %.1f nawa_on_js %.1f" % (tp, tj, res["nawa_py"][1], res["nawa_js"][1]))
bad = [(cases[i][0], cases[i][1][:40], py[i], res["nawa_py"][0][i]) for i in range(len(cases)) if py[i] != res["nawa_py"][0][i]]
print("first nawa differences:", bad[:8])
json.dump({"total": tot, "by_kind": rows}, open("diff/result.json", "w"), indent=1)
