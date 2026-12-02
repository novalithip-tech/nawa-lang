#!/usr/bin/env python3
"""Mutation test of the Nawa checker: apply one deliberate fault at a time to contacts.nawa
and record whether `nawa check` rejects the program, and with which diagnostic codes."""
import json, subprocess, sys, os, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, sys.argv[1] if len(sys.argv) > 1 else "contacts.nawa"), encoding="utf-8").read()
LOG = sys.argv[2] if len(sys.argv) > 2 else "mutation_log.json"
TODAY = "2026-12-01"


def check(text):
    with tempfile.NamedTemporaryFile("w", suffix=".nawa", delete=False, encoding="utf-8") as f:
        f.write(text)
    out = subprocess.run([sys.executable, os.path.join(HERE, "nawa.py"), "check", f.name, "--today", TODAY], capture_output=True, text=True).stdout
    os.unlink(f.name)
    return json.loads(out)


def rep(text, old, new):
    assert text.count(old) == 1, ("replacement must match exactly once", old, text.count(old))
    return text.replace(old, new)


def M(name, kind, what, *pairs):
    t = SRC
    for old, new in pairs:
        t = rep(t, old, new)
    return (name, kind, what, t)


L_EX_UP = '  example up(Contact@1{name: "Sara", email: "sara@ex.com", legacy_flag: true}) == Contact@2{full_name: "Sara", created: "1970-01-01", user: "sara", domain: "ex.com"}\n'
L_EX_DOWN = '  example down(Contact@2{full_name: "Sara", created: "2026-01-01", user: "sara", domain: "ex.com"}) == Contact@1{name: "Sara", email: "sara@ex.com", legacy_flag: false}\n'
SCEN2 = 'scenario "bad records stop at the door"\n  add(Contact{full_name: "Bad", created: "2026-01-01", user: "bob@corp", domain: none}) => err invalid_input\nend\n'
r0 = check(SRC)
assert r0["ok"], r0
H1 = r0["hashes"]

MUT = [
    # ---- A: data rules of the stored record
    M("A1", "data", "remove check: name must not be empty", ("  check len(full_name) >= 1\n", "")),
    M("A2", "data", "remove check: user has no @", ('  check not contains(user ?: "", "@")\n', "")),
    M("A3", "data", "remove check: domain needs user", ("  check is_none(domain) or is_some(user)\n", "")),
    M("A4", "data", "D1 flaw replayed: remove the @ check and the scenario that pins it", ('  check not contains(user ?: "", "@")\n', ""), (SCEN2, "")),
    M("A5", "data", "stricter check: name needs 2 characters", ("check len(full_name) >= 1", "check len(full_name) >= 2")),
    # ---- B: lens faults (examples left as they are)
    M("B1", "lens", "up swaps user and domain", ("user: p.user, domain: p.domain}", "user: p.domain, domain: p.user}")),
    M("B2", "lens", "down drops the domain", ("email: join_email(n.user, n.domain), legacy_flag: false}\n  up forgets", "email: n.user, legacy_flag: false}\n  up forgets")),
    M("B3", "lens", "remove 'up forgets legacy_flag'", ("  up forgets legacy_flag\n", "")),
    M("B4", "lens", "remove 'down forgets created'", ("  down forgets created\n", "")),
    M("B5", "lens", "remove 'on_invalid quarantine'", ("  on_invalid quarantine\n", "")),
    M("B6", "lens", "declare a loss that does not exist", ("  up forgets legacy_flag\n", "  up forgets legacy_flag, email\n")),
    M("B7", "lens", "remove the whole lens", (SRC[SRC.index("lens Contact 1 -> 2"):SRC.index("fn index_by_domain")], "")),
    # ---- C: consistent faults (the author also 'fixes' the examples to agree with the fault)
    M("C1", "lens+examples", "join_email ignores the domain; examples rewritten to agree",
      ('then (when domain is d then some(u ++ "@" ++ d) else some(u))', "then (when domain is d then some(u) else some(u))"),
      ('  example join_email("a", "b") == "a@b"\n', '  example join_email("a", "b") == "a"\n'),
      (L_EX_DOWN, L_EX_DOWN.replace('email: "sara@ex.com", legacy_flag: false', 'email: "sara", legacy_flag: false'))),
    M("C2", "lens+examples", "split_email keeps the @ in the domain; examples rewritten to agree",
      ("domain: slice(e, i + 1, len(e))}", "domain: slice(e, i, len(e))}"),
      ('  example split_email("a@b") == Parts{user: "a", domain: "b"}\n', '  example split_email("a@b") == Parts{user: "a", domain: "@b"}\n'),
      (L_EX_UP, L_EX_UP.replace('domain: "ex.com"}', 'domain: "@ex.com"}'))),
    M("C3", "lens+examples", "up invents a different default date; example rewritten to agree",
      ('created: "1970-01-01", user: p.user', 'created: "1970-01-02", user: p.user'),
      (L_EX_UP, L_EX_UP.replace('"1970-01-01"', '"1970-01-02"'))),
    # ---- D: derived state
    M("D1", "derived", "command overwrites the derived index with a stale value",
      ("  set contacts = append(contacts, record)\n", "  set contacts = append(contacts, record)\n  set by_domain = map_empty()\n")),
    M("D2", "derived", "index keyed by user instead of domain; example rewritten to agree",
      ("    when c.domain is d\n", "    when c.user is d\n"),
      (']) == map_put(map_empty(), "ex.com", ["Sara", "Omar"])', ']) == map_put(map_put(map_empty(), "sara", ["Sara"]), "omar", ["Omar"])')),
    M("D3", "derived", "index silently drops a repeated name",
      ("then map_put(m, d, append(map_get(m, d) ?: [], c.full_name))", "then map_put(m, d, distinct(append(map_get(m, d) ?: [], c.full_name)))")),
    # ---- E: gene and alleles
    M("E1", "gene", "fast allele forgets to sort", ("    return sort(map_get(index, d) ?: [])\n", "    return map_get(index, d) ?: []\n")),
    M("E2", "gene", "safe allele filters the wrong way", ("for c in cs where c.domain == d yield c.full_name", "for c in cs where c.domain != d yield c.full_name")),
    M("E3", "gene", "no allele marked safe", ("  allele scan safe\n", "  allele scan\n")),
    M("E4", "gene", "common-mode fault: both alleles reversed the same way",
      ("    return sort(map_get(index, d) ?: [])\n", "    return reverse(sort(map_get(index, d) ?: []))\n"),
      ("    return sorted_names(for c in cs where c.domain == d yield c.full_name)\n", "    return reverse(sorted_names(for c in cs where c.domain == d yield c.full_name))\n")),
    # ---- F: pure functions
    M("F1", "fn", "comparison reversed", ("res: cmp(x, y)}", "res: cmp(y, x)}")),
    M("F2", "fn+examples", "comparison reversed; examples rewritten to agree",
      ("res: cmp(x, y)}", "res: cmp(y, x)}"), ('example cp_cmp("ba", "ab") == 1', 'example cp_cmp("ba", "ab") == -1'),
      ('example insert_sorted(["a", "c"], "b") == ["a", "b", "c"]', 'example insert_sorted(["c", "a"], "b") == ["c", "b", "a"]'),
      ('example sorted_names(["b", "a", "b"]) == ["a", "b", "b"]', 'example sorted_names(["b", "a", "b"]) == ["b", "b", "a"]')),
    M("F3", "fn+examples", "insertion loses equal names; example rewritten to agree",
      ("where cp_cmp(a, x) <= 0 yield a", "where cp_cmp(a, x) < 0 yield a"),
      ('example sorted_names(["b", "a", "b"]) == ["a", "b", "b"]', 'example sorted_names(["b", "a", "b"]) == ["a", "b"]')),
    M("F4", "fn", "prefix rule wrong: shorter string sorts last", ("else (if len(cb) > len(a) then -1 else 0))", "else (if len(cb) > len(a) then 1 else 0))")),
    # ---- G: evidence and static rules
    M("G1", "evidence", "function left without any example", ('  example insert_sorted(["a", "c"], "b") == ["a", "b", "c"]\n', "")),
    M("G2", "evidence", "one branch left without evidence", ('  example join_email(none, none) == none\n', "")),
    M("G3", "evidence", "command never exercised by a scenario", ('  find_domain("ex.com") => ok ["Sara"]\n  find_domain("nowhere") => ok []\n', ""), ('  find_domain("ex.com") => ok ["Amal", "Zed"]\n', "")) if 'ok ["Amal", "Zed"]' in SRC else M("G3", "evidence", "command never exercised by a scenario", ('  find_domain("ex.com") => ok ["Sara"]\n  find_domain("nowhere") => ok []\n', "")),
    M("G4", "evidence", "scenario expects the wrong result", ('domain: "ex.org"}) => ok 2', 'domain: "ex.org"}) => ok 3')),
    M("G5", "static", "type error", ("  ok len(contacts)\n", '  ok len(contacts) ++ "x"\n')),
    M("G6", "static", "function name from another language", ("  ok len(contacts)\n", "  ok length(contacts)\n")),
    M("G7", "static", "recursion", ("  return (fold acc = [] for x in xs do insert_sorted(acc, x))\n", "  return (if len(xs) == 0 then [] else sorted_names(drop(xs, 1)))\n")),
    M("G8", "static", "optional used as a plain value", ("for c in cs where c.domain == d yield c.full_name", 'for c in cs where c.domain == d yield c.full_name ++ c.domain')),
    M("G9", "static", "local name shadows the state", ("  set contacts = append(contacts, record)\n", "  let contacts = [record]\n  set contacts = append(contacts, record)\n")),
    M("G10", "static", "nested optional type", ("  user: Str?\n  domain: Str?\nend\n\ntype CmpState", "  user: Str??\n  domain: Str?\nend\n\ntype CmpState")),
    M("G11", "time", "dated assumption already expired", ('expires "2028-01-10"', 'expires "2026-06-01"')),
    M("G12", "time", "dated assumption expires inside the build horizon", ('expires "2028-01-10"', 'expires "2027-01-15"')),
    # ---- H: plain logic with no second strand
    M("H1", "logic", "export drops its tie-breakers", ('by c.full_name, c.user ?: "", c.domain ?: "")', "by c.full_name)")),
    M("H2", "logic", "find lowercases its argument", ("names_in_domain(contacts, by_domain, d)", "names_in_domain(contacts, by_domain, ascii_lower(d))")),
    M("H3", "logic", "add returns a wrong count", ("  ok len(contacts)\n", "  ok len(contacts) + 1\n")),
    M("H4", "logic", "hidden branch: silently stop storing after 100 records",
      ("  set contacts = append(contacts, record)\n", "  set contacts = (if len(contacts) >= 100 then contacts else append(contacts, record))\n")),
    M("H5", "logic", "export sorted by user first", ('by c.full_name, c.user ?: "", c.domain ?: "")', 'by c.user ?: "", c.full_name, c.domain ?: "")')),
]

# sealed history: first seal the released schema with its real hash, then tamper with it
sealed_src = rep(SRC, "schema Contact 1\n", 'schema Contact 1 sealed "%s"\n' % H1["schema Contact 1"])
rs = check(sealed_src)
MUT.append(("G13", "history", "released schema edited after sealing", rep(sealed_src, "  legacy_flag: Bool\nend\n\nschema Contact 2", "  legacy_flag: Bool\n  nickname: Str?\nend\n\nschema Contact 2")))

rows = []
for name, kind, what, text in MUT:
    r = check(text)
    codes = []
    for d in r["diagnostics"]:
        if d["code"] not in codes:
            codes.append(d["code"])
    first = r["diagnostics"][0] if r["diagnostics"] else None
    rows.append({"id": name, "kind": kind, "fault": what, "rejected": not r["ok"], "codes": codes,
                 "first": (first or {}).get("message", "")[:160], "hint": (first or {}).get("hint", "")[:160]})
json.dump({"baseline_ok": r0["ok"], "sealed_baseline_ok": rs["ok"], "hash_keys": sorted(H1), "mutants": rows}, open(os.path.join(HERE, LOG), "w"), ensure_ascii=False, indent=1)
print("baseline ok:", r0["ok"], "| sealed baseline ok:", rs["ok"], [d["code"] for d in rs["diagnostics"]])
for x in rows:
    print("%-4s %-13s %-8s %-48s %s" % (x["id"], x["kind"], "REJECT" if x["rejected"] else "survive", x["fault"][:48], ",".join(x["codes"])))
k = sum(x["rejected"] for x in rows)
print("rejected %d of %d; survived %d: %s" % (k, len(rows), len(rows) - k, [x["id"] for x in rows if not x["rejected"]]))
