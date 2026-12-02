#!/usr/bin/env python3
"""Differential suites for programs the port author never saw.
Usage: conf_programs.py OUTDIR SEED LABEL=FILE.nawa ..."""
import sys, os, json
import conformance as C
C.OUT, C.SEED = sys.argv[1], int(sys.argv[2])
os.makedirs(C.OUT, exist_ok=True)
stats = {}
for spec in sys.argv[3:]:
    label, path = spec.split("=", 1)
    ck, g = C.build(path, False)
    s = C.Suite(label, ck, g)
    s.random_commands(80)
    snap = s.cmd("@snapshot")["result"]
    s.cmd("@reset"); s.cmd("@load", snapshot=snap); s.cmd("@snapshot"); s.cmd("@status", today="2026-12-01"); s.cmd("@verify")
    lists = [t for t in g["state"]["truth"] if isinstance(t["type"], list) and t["type"][0] == "list" and isinstance(t["type"][1], list) and t["type"][1][0] == "schema"]
    if len(g["state"]["truth"]) == 1 and lists and g["schemas"][lists[0]["type"][1][1]]["latest"] > 1:
        S = lists[0]["type"][1][1]
        for v in range(1, g["schemas"][S]["latest"]):
            recs = [s.gen.raw_record(S, v) for _ in range(120)] + [{"junk": 1}, None, 5, "x", []]
            s.cmd("@load", snapshot={"nawa": 0, "genome": g["name"], "schemas": {S: v}, "truth": {lists[0]["name"]: json.loads(C.canon(recs))}})
            s.cmd("@snapshot")
            s.random_commands(10)
    stats[label] = s.write()
print(json.dumps(stats))
