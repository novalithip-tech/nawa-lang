# The same lens with the losses declared and the missing rules written down (as Nawa forced them).
OLD_FIELDS = {"name": "str", "email": "str?", "legacy_flag": "bool"}
NEW_FIELDS = {"full_name": "str", "created": "str", "user": "str?", "domain": "str?"}
UP_FORGETS = {"legacy_flag"}
DOWN_FORGETS = {"created"}
QUARANTINE = True
def split(e):
    if e is None: return None, None
    i = e.find("@")
    return (e, None) if i < 0 else (e[:i], e[i + 1:])
def join(u, d):
    return None if u is None else (u if d is None else u + "@" + d)
def up(o):
    u, d = split(o["email"])
    return {"full_name": o["name"], "created": "1970-01-01", "user": u, "domain": d}
def down(n):
    return {"name": n["full_name"], "email": join(n["user"], n["domain"]), "legacy_flag": False}
def valid_new(n):
    return len(n["full_name"]) >= 1 and "@" not in (n["user"] or "") and (n["domain"] is None or n["user"] is not None)
def valid_old(o):
    return len(o["name"]) >= 1
