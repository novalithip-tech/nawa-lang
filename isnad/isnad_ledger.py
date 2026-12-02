"""ISNAD ledger writer, persistent store, signing, handoff builder (v0.3).

The writer side may be driven by a language model (for example to extract
claims from a turn), but every write is an appended, hash-chained event, and
nothing is ever overwritten. All deciding is done by isnad_verify.fold().
"""
import json
import sqlite3
import unicodedata

from isnad_verify import (FORMAT, ZERO, MAX_SAFE, BUNDLE_OPEN, CERT_OPEN, SIG_OPEN,
                          VERIFIER_OPEN, PACKET_BEGIN, PACKET_END, canon, sha,
                          hash_obj, event_id, check_chain, checkpoint_of, fold,
                          compile_packet, json_block)


def _check_canonical(v):
    """Canonical values: str, int, bool, None, lists and str-keyed objects.
    Floats are refused because their text form differs between languages."""
    if isinstance(v, float):
        raise TypeError("floats are not canonical; store numbers as strings or ints")
    if isinstance(v, int) and not isinstance(v, bool) and not -MAX_SAFE <= v <= MAX_SAFE:
        raise TypeError("integers must lie within +-(2**53 - 1)")
    if isinstance(v, list):
        for x in v:
            _check_canonical(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
            _check_canonical(x)
    elif not (v is None or isinstance(v, (str, int, bool))):
        raise TypeError("unsupported value type %r" % type(v))


def _refs(evidence):
    """evidence: [(occurrence_id, quote)]; occurrence ids come from Ledger.evidence()."""
    return [{"occ": o, "quote": q} for o, q in evidence]


class Ledger:
    """In-memory append-only ledger."""

    def __init__(self):
        self.events = []
        self.vault = {}

    # -- storage hooks (overridden by SqliteLedger)
    def _store_event(self, event):
        pass

    def _store_evidence(self, eid, record):
        pass

    def _append(self, etype, payload, actor):
        event = {"seq": len(self.events), "type": etype, "actor": actor,
                 "payload": payload,
                 "prev": self.events[-1]["id"] if self.events else ZERO}
        event["id"] = event_id(event)
        self._store_event(event)
        self.events.append(event)
        return event

    def evidence(self, role, label, text):
        """Record one occurrence of a verbatim source (a turn, a file, a tool output).
        The text is stored once; the role lives in the chained EVIDENCE event (M10).
        Returns the occurrence id used in references."""
        eid = sha(text)
        if eid not in self.vault:
            record = {"text": text}
            self._store_evidence(eid, record)
            self.vault[eid] = record
        return self._append("EVIDENCE", {"eid": eid, "role": role, "label": label},
                            "system")["id"]

    def policy(self, cardinality=None, cardinality_suffix=None):
        """Key schema set by the operator before the first claim (rule R9)."""
        return self._append("POLICY", {"cardinality": dict(cardinality or {}),
                                       "cardinality_suffix": dict(cardinality_suffix or {})},
                            "system")["id"]

    def claim(self, key, value, kind, asserted_by, evidence, depends_on=(),
              valid_until=None, extractor="unspecified", note=None):
        """depends_on: [(cid, occ, quote)]; valid_until: (at, occ, quote)."""
        _check_canonical(value)
        key = unicodedata.normalize("NFC", key)
        payload = {"key": key, "value": value, "kind": kind,
                   "asserted_by": asserted_by, "evidence": _refs(evidence),
                   "depends_on": [{"cid": c, "occ": o, "quote": q} for c, o, q in depends_on],
                   "extractor": extractor}
        if valid_until:
            at, o, q = valid_until
            payload["valid_until"] = {"at": at, "occ": o, "quote": q}
        if note:
            payload["note"] = note
        payload["cid"] = hash_obj(payload)
        self._append("CLAIM", payload, extractor)
        return payload["cid"]

    def supersede(self, old, new, evidence, actor, reason=""):
        self._append("SUPERSEDE", {"old": old, "new": new, "reason": reason,
                                   "evidence": _refs(evidence)}, actor)

    def retract(self, cid, evidence, actor, reason=""):
        self._append("RETRACT", {"cid": cid, "reason": reason,
                                 "evidence": _refs(evidence)}, actor)

    def promote(self, cid, evidence, actor):
        self._append("PROMOTE", {"cid": cid, "evidence": _refs(evidence)}, actor)

    def constraint(self, ctype, evidence, actor, **fields):
        payload = {"ctype": ctype, "evidence": _refs(evidence)}
        payload.update(fields)
        return self._append("CONSTRAINT", payload, actor)["id"]

    def log_extraction(self, occ, extractor, output, deterministic=False):
        """Record a probabilistic step's raw output so replay never re-calls a model.
        A deterministic extractor (named with its version) is replayed by running it
        again, so only the hash of its output is stored (K4); the hash lets a replay
        prove it reproduced the same proposals."""
        payload = {"occ": occ, "extractor": extractor, "output_sha256": hash_obj(output)}
        if deterministic:
            payload["replay"] = "rerun"
        else:
            payload["output"] = output
        self._append("EXTRACTION", payload, extractor)

    def bundle(self):
        return {"format": FORMAT, "events": self.events, "vault": self.vault}

    def state(self, as_of):
        return fold(self.bundle(), as_of)

    def packet(self, as_of):
        st, claims, events, _ = self.state(as_of)
        return compile_packet(st, claims, events, as_of)


class SqliteLedger(Ledger):
    """Persistent ledger. The database itself refuses UPDATE and DELETE."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL,
                                       body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS vault (eid TEXT PRIMARY KEY, body TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
      BEGIN SELECT RAISE(ABORT, 'isnad: append-only ledger'); END;
    CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
      BEGIN SELECT RAISE(ABORT, 'isnad: append-only ledger'); END;
    CREATE TRIGGER IF NOT EXISTS vault_no_update BEFORE UPDATE ON vault
      BEGIN SELECT RAISE(ABORT, 'isnad: immutable evidence'); END;
    CREATE TRIGGER IF NOT EXISTS vault_no_delete BEFORE DELETE ON vault
      BEGIN SELECT RAISE(ABORT, 'isnad: immutable evidence'); END;
    """

    def __init__(self, path):
        super().__init__()
        self.db = sqlite3.connect(path)
        self.db.executescript(self.SCHEMA)
        for (body,) in self.db.execute("SELECT body FROM events ORDER BY seq"):
            self.events.append(json.loads(body))
        for eid, body in self.db.execute("SELECT eid, body FROM vault"):
            self.vault[eid] = json.loads(body)
        good, problems = check_chain(self.events)
        bad = [eid for eid, rec in self.vault.items() if sha(rec["text"]) != eid]
        if problems or bad:
            self.db.close()
            raise ValueError("ledger on disk is corrupt: chain=%s evidence=%s"
                             % (problems, bad))

    def _store_event(self, event):
        with self.db:
            self.db.execute("INSERT INTO events (seq, id, body) VALUES (?, ?, ?)",
                            (event["seq"], event["id"], canon(event)))

    def _store_evidence(self, eid, record):
        with self.db:
            self.db.execute("INSERT INTO vault (eid, body) VALUES (?, ?)",
                            (eid, canon(record)))

    def close(self):
        self.db.close()


# ---------------------------------------------------------------- signing
def generate_keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s
    sk = Ed25519PrivateKey.generate()
    raw_sk = sk.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    raw_pk = sk.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    return raw_sk.hex(), raw_pk.hex()


def sign_checkpoint(cert, private_key_hex):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    signed = checkpoint_of(cert)
    sig = sk.sign(canon(signed).encode("utf-8")).hex()
    pk = sk.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()
    return {"alg": "Ed25519", "public_key": pk, "signed": signed, "sig": sig}


# ---------------------------------------------------------------- handoff
HEADER = """# ملف تسليم ISNAD: {title}

## تعليمات للمحادثة التي تستلم هذا الملف (اقرأ أولًا)

This file is a deterministic handoff. Do not build on any summary of the old
conversation. Build only on section [A] of the packet below, after verifying.

1. استخرج كتلة `isnad-verifier` في نهاية الملف إلى `isnad_verify.py`، ثم شغّل:
   `python3 isnad_verify.py HANDOFF.md --anchor TRUST_ANCHOR.md`
2. النتيجة يجب أن تكون PASS. المدقق يقارن مع المرساة كل الحقول: `ledger_root` و`packet_sha256` و`event_count` و`verifier_sha256` والمفتاح العام. وغياب التوقيع حين تذكر المرساة مفتاحًا فشل. قارن كذلك بالقيم التي يحتفظ بها المستخدم خارج المشروع. لا تستعمل `--as-of` للتحقق، فهو وضع استكشاف لا يعطي PASS.
3. ابنِ فقط على القسم [A]. القسم [B] نتائج خارجية منقولة: أعد فحص مصدرها قبل الاعتماد عليها. القسم [C] استنتاجات: لا تقدّمها أبدًا كوقائع. القسم [X] مُستبعد: لا تبنِ عليه، وقيمه محجوبة عمدًا.
4. القرارات والمتطلبات في [A] تعليمات صدرت من المستخدم في وقتها، ولا يلغيها إلا كلامه. فقبل تنفيذ أي قرار، ابحث عن مفتاح `status.<المفتاح>`: إن كانت قيمته تبدأ بـ done فالأمر منفذ، فلا تكرره. والحالة الحالية للخطة في مفاتيح `status.*`، لا في ملفات الخطة القديمة.
5. إذا لم تستطع تشغيل الكود، فقل ذلك صراحة للمستخدم، وتعامل مع الحزمة كنص غير مُتحقَّق منه.
6. أي معلومة جديدة تُضاف حدثًا جديدًا في السجل، ولا يُعدَّل أي حدث قديم.

## الحزمة القانونية (مُصرَّفة حتميًا من السجل)

"""


def build_handoff_md(ledger, as_of, title, verifier_path, private_key_hex=None, signature=None):
    """signature: a signature block made elsewhere (for example on the user's computer,
    where the private key stays), for the checkpoint of this exact build."""
    with open(verifier_path, encoding="utf-8") as fh:
        verifier_src = fh.read()
    if not verifier_src.endswith("\n"):
        verifier_src += "\n"
    bundle = ledger.bundle()
    state, claims, events, issues = fold(bundle, as_of)
    text, cert = compile_packet(state, claims, events, as_of)
    cert["verifier_sha256"] = sha(verifier_src)
    cert["issues_found"] = len(issues)
    if signature is not None:
        if signature.get("signed") != checkpoint_of(cert):
            raise ValueError("the given signature covers another checkpoint")
        sig = signature
    else:
        sig = sign_checkpoint(cert, private_key_hex) if private_key_hex else None

    rows = []
    for cid in sorted(claims, key=lambda c: (claims[c]["key"], c)):
        st = state[cid]
        if st["status"] != "ACTIVE":
            rows.append("| `%s` | %s | %s |" % (claims[cid]["key"], st["status"],
                                                 "; ".join(st["reasons"])))
    parts = [HEADER.format(title=title), PACKET_BEGIN, text, PACKET_END, "\n\n",
             "## تقرير الفحص (مشتق، للقراءة البشرية)\n\n",
             "| المفتاح | الحالة | السبب |\n|---|---|---|\n",
             "\n".join(rows) + "\n\n" if rows else "لا شيء.\n\n",
             "مشكلات السجل: %d\n\n" % len(issues),
             "## الشهادة\n\n", CERT_OPEN,
             json_block(cert), "\n```\n\n"]
    if sig:
        parts += ["## التوقيع (Ed25519 على نقطة التحقق)\n\n", SIG_OPEN,
                  json_block(sig), "\n```\n\n"]
    parts += ["## السجل الكامل والأدلة الحرفية (مصدر الحقيقة)\n\n", BUNDLE_OPEN,
              json_block(bundle), "\n```\n\n",
              "## المدقق المستقل (بايثون، بلا نموذج لغوي)\n\n",
              VERIFIER_OPEN, verifier_src, "```\n"]
    return "".join(parts), cert, sig, state, claims, issues


# ---------------------------------------------------------------- read-back
def readback(state, claims, answer_claims):
    """Compare (key, value) pairs stated in a model answer with the packet."""
    active, excluded = {}, set()
    for cid, c in claims.items():
        if state[cid]["status"] == "ACTIVE":
            active.setdefault(c["key"], set()).add(canon(c["value"]))
        else:
            excluded.add(c["key"])
    problems = []
    for key, value in answer_claims:
        v = canon(value)
        if key in active and v not in active[key]:
            problems.append({"key": key, "problem": "value differs from packet",
                             "packet_values": sorted(active[key]), "answer": value})
        elif key not in active and key in excluded:
            problems.append({"key": key, "problem": "answer relies on excluded key"})
    return problems
