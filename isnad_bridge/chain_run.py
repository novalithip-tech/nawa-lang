import os
NAWA = os.environ.get("NAWA_DIR", "../nawa")
import json, sys, copy, random, subprocess, time
sys.path.insert(0, "shared_mind/kernel")
import isnad_verify as V
R = random.Random(11)
base = [json.loads(l) for l in open("shared_mind/ledger/events.jsonl", encoding="utf-8")]
REASON = {"sequence number out of order": "seq", "prev pointer does not match previous event": "prev", "event content does not match its id": "id"}
def kernel(evs):
    _, iss = V.check_chain(evs)
    return None if not iss else "%d:%s" % (iss[0]["at_seq"], REASON.get(iss[0]["detail"], iss[0]["detail"]))
def to_nawa(evs):
    return [{"seq": e["seq"], "id": e["id"], "prev": e["prev"], "body": V.canon({k: v for k, v in e.items() if k != "id"})} for e in evs]
variants = [("intact", base)]
for _ in range(12):
    k = R.randrange(len(base)); v = copy.deepcopy(base)
    f = "value" if "value" in v[k]["payload"] else "label" if "label" in v[k]["payload"] else "eid"
    v[k]["payload"][f] = str(v[k]["payload"].get(f)) + " x"; variants.append(("edit_payload@%d" % k, v))
for _ in range(6):
    k = R.randrange(1, len(base) - 1); v = copy.deepcopy(base); v[k], v[k + 1] = v[k + 1], v[k]; variants.append(("swap@%d" % k, v))
for _ in range(6):
    k = R.randrange(len(base)); v = copy.deepcopy(base); del v[k]; variants.append(("delete@%d" % k, v))
for _ in range(4):
    k = R.randrange(1, len(base)); v = copy.deepcopy(base); v[k]["prev"] = "f" * 64; variants.append(("bad_prev@%d" % k, v))
for _ in range(4):
    k = R.randrange(len(base)); v = copy.deepcopy(base); v[k]["seq"] += 1; variants.append(("bad_seq@%d" % k, v))
for n in (0, 1, 350):
    variants.append(("truncate_to_%d" % n, base[:n]))
# a forged event appended with a correct hash: detectable only by a signature, not by the chain
forged = copy.deepcopy(base[-1]); forged["seq"] = len(base); forged["prev"] = base[-1]["id"]; forged["payload"] = dict(forged["payload"], value="forged")
forged["id"] = V.event_id(forged); variants.append(("append_forged_with_valid_hash", base + [forged]))
# a re-hashed edit: change event k, then recompute every later id and prev
v = copy.deepcopy(base); k = 400; v[k]["payload"]["value"] = "rewritten"
for i in range(k, len(v)):
    if i > k: v[i]["prev"] = v[i - 1]["id"]
    v[i]["id"] = V.event_id(v[i])
variants.append(("rewrite_history_and_rehash@400", v))
lines = "\n".join(json.dumps({"cmd": "check", "args": {"events": to_nawa(ev)}}, ensure_ascii=False) for _, ev in variants) + "\n"
out = {}
for label, cmd in (("nawa_py", ["python3", NAWA + "/ribosome.py"]), ("nawa_js", ["node", NAWA + "/ribosome_port.mjs"])):
    t0 = time.time()
    r = subprocess.run(cmd + ["nawa_port/chain.genome.json"], input=lines.encode(), capture_output=True).stdout.decode().splitlines()
    out[label] = ([json.loads(x).get("result", "ERR " + str(json.loads(x).get("error"))) for x in r], time.time() - t0)
rows = []
for i, (name, ev) in enumerate(variants):
    k = kernel(ev)
    rows.append((name, k, out["nawa_py"][0][i], out["nawa_js"][0][i]))
same = sum(1 for r in rows if r[1] == r[2] == r[3])
print("variants:", len(rows), "all three agree:", same)
for r in rows:
    if not (r[1] == r[2] == r[3]) or r[0].startswith(("intact", "append", "rewrite", "truncate")): print("  ", r)
print("seconds nawa_py %.1f nawa_js %.1f" % (out["nawa_py"][1], out["nawa_js"][1]))
json.dump(rows, open("diff/chain_result.json", "w"), indent=1)
