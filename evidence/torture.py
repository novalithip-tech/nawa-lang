#!/usr/bin/env python3
"""Hostile-input test. For each case a fresh process gets three lines: a valid add, the hostile line, list_titles.
Pass = the process does not die or hang, answers each line with one JSON object, keeps its state, and (for
'strict' cases, which are malformed beyond dispute) answers the hostile line with ok:false.
Usage: torture.py LABEL CMD..."""
import json, subprocess, sys
label, cmd = sys.argv[1], sys.argv[2:]
B = lambda **k: json.dumps({"cmd": "add", "args": {"book": dict({"title": "x", "tags": [], "rating": None}, **k)}}).encode()
ADD = json.dumps({"cmd": "add", "args": {"book": {"title": "T", "tags": [], "rating": None}}}).encode()
LIST = b'{"cmd":"list_titles","args":{}}'
book_raw = lambda title=b'"x"', tags=b'[]', rating=b'null': b'{"cmd":"add","args":{"book":{"title":' + title + b',"tags":' + tags + b',"rating":' + rating + b'}}}'
CASES = [
 ("not JSON", True, b"{oops"), ("array instead of object", True, b"[]"), ("number instead of object", True, b"7"), ("null line", True, b"null"),
 ("string line", True, b'"add"'), ("empty object", True, b"{}"), ("cmd is a number", True, b'{"cmd":5,"args":{}}'), ("args is a list", True, b'{"cmd":"add","args":[]}'),
 ("unknown command", True, b'{"cmd":"nope","args":{}}'), ("add without book", True, b'{"cmd":"add","args":{}}'), ("book is null", True, b'{"cmd":"add","args":{"book":null}}'),
 ("title is a number", True, book_raw(title=b"5")), ("tags is text", True, book_raw(tags=b'"a,b"')), ("tag is a number", True, book_raw(tags=b"[1]")),
 ("rating is true", True, book_raw(rating=b"true")), ("rating is text", True, book_raw(rating=b'"3"')),
 ("extra field in book", True, b'{"cmd":"add","args":{"book":{"title":"x","tags":[],"rating":null,"extra":1}}}'),
 ("missing field in book", True, b'{"cmd":"add","args":{"book":{"title":"x","tags":[]}}}'),
 ("trailing garbage", True, book_raw() + b" trailing"), ("two objects on one line", True, LIST + LIST),
 ("NaN as rating", True, book_raw(rating=b"NaN")), ("bad unicode escape", True, book_raw(title=b'"\\uZZZZ"')),
 ("rating with 5000 digits", True, book_raw(rating=b"9" * 5000)), ("rating 1e400", True, book_raw(rating=b"1e400")),
 ("tags nested 100000 deep", True, book_raw(tags=b"[" * 100000 + b"]" * 100000)), ("objects nested 100000 deep", True, b'{"a":' * 100000 + b"1" + b"}" * 100000),
 ("2 MB of garbage", True, b"a" * 2000000), ("NUL byte after the object", True, LIST + b"\x00"),
 ("invalid UTF-8 byte in title", False, book_raw(title=b'"\xff"')), ("escaped lone surrogate in title", False, book_raw(title=b'"\\ud800"')),
 ("byte order mark before the object", False, b"\xef\xbb\xbf" + LIST), ("duplicate key", False, b'{"cmd":"list_titles","cmd":"reset","args":{}}'),
 ("extra top-level key", False, b'{"cmd":"list_titles","args":{},"x":1}'), ("rating 3.0", False, book_raw(rating=b"3.0")),
 ("raw tab inside a string", False, book_raw(title=b'"a\tb"')), ("title of 300000 emoji", False, book_raw(title=b'"' + "\U0001F600".encode() * 300000 + b'"')),
]
rows, bad = [], 0
for name, strict, line in CASES:
    why = None
    try:
        p = subprocess.run(cmd, input=ADD + b"\n" + line + b"\n" + LIST + b"\n", capture_output=True, timeout=60)
        out = p.stdout.decode("utf-8", "replace").splitlines()
        objs = []
        for x in out:
            try:
                o = json.loads(x)
            except Exception:
                o = None
            objs.append(o if isinstance(o, dict) else None)
        if p.returncode != 0:
            why = "process died (exit %d) after %d replies" % (p.returncode, len(out))
        elif len(out) != 3:
            why = "%d replies instead of 3" % len(out)
        elif any(o is None for o in objs):
            why = "a reply is not a JSON object"
        elif objs[0].get("ok") is not True:
            why = "valid add refused"
        elif objs[2].get("ok") is not True or not isinstance(objs[2].get("result"), list) or "T" not in objs[2]["result"]:
            why = "state lost or last reply wrong"
        elif strict and objs[1].get("ok") is not False:
            why = "malformed request accepted"
        elif strict and objs[2]["result"] != ["T"]:
            why = "state changed by a refused request"
    except subprocess.TimeoutExpired:
        why = "hang (60 s)"
    bad += why is not None
    rows.append({"case": name, "strict": strict, "pass": why is None, "why": why})
print(json.dumps({"app": label, "cases": len(CASES), "passed": len(CASES) - bad, "failed": [{"case": r["case"], "why": r["why"]} for r in rows if not r["pass"]]}, ensure_ascii=False))
