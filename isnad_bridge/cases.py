import json, random, unicodedata
R = random.Random(7)
ev=[json.loads(l) for l in open("shared_mind/ledger/events.jsonl",encoding="utf-8")]
vault={json.loads(l)["eid"]:json.loads(l)["text"] for l in open("shared_mind/ledger/vault.jsonl",encoding="utf-8")}
occ={e["id"]:e["payload"]["eid"] for e in ev if e["type"]=="EVIDENCE"}
pairs=[]
def walk(x):
    if isinstance(x,dict):
        if "occ" in x and "quote" in x: pairs.append((x["quote"], vault[occ[x["occ"]]]))
        for v in x.values(): walk(v)
    elif isinstance(x,list):
        for v in x: walk(v)
for e in ev: walk(e["payload"])
cases=[("real",q,t) for q,t in pairs]
for q,t in pairs:
    i=t.find(q)
    if len(q)>2: cases += [("drop_first",q[1:],t),("drop_last",q[:-1],t)]
    if i>0: cases.append(("extend_left",t[i-1:i+len(q)],t))
    if i>=0 and i+len(q)<len(t): cases.append(("extend_right",t[i:i+len(q)+1],t))
    cases.append(("nbsp_tabs",q.replace(" "," \t "),t))
    cases.append(("upper",q.upper(),t))
for _ in range(1500):
    q,t=R.choice(pairs)
    a=R.randrange(len(t)); b=min(len(t),a+R.randint(1,40))
    cases.append(("random_slice",t[a:b],t))
small=[("stopwords_only","the of في من","the of في من كتاب"),("proclitic","وفي","قال وفي البيت"),("kelvin","Key","the Key"),
       ("dotted_I","İf","İf it"),("non_nfc","café","the café here"),("nfc_vs_decomposed","café","the café here"),
       ("periodic","aaaa","baaaaab aaaa"),("empty","", "x"),("ws_only"," 　 ","a b"),("tanween","جداً","كبير جداً"),("emoji","\U0001F600 ok","x \U0001F600 ok y"),
       ("zero_width","ab​cd","ab​cd"),("line_sep","a book","a book")]
cases += small
json.dump(cases, open("diff/cases.json","w"), ensure_ascii=False)
print(len(cases))
