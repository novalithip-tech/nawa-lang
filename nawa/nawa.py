#!/usr/bin/env python3
"""Nawa toolchain v0 (parse, check, test-by-generation, compile). Standard library only.
Usage: nawa.py check FILE.nawa [--out genome.json] [--today YYYY-MM-DD] [--horizon DAYS] [--lax] [--seed N]
Prints ONE JSON report: {"ok": bool, "diagnostics": [...], "stats": {...}, "hashes": {...}}; exit code 0 when ok."""
import sys, re, json, hashlib, random, difflib, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ribosome import VM, canon, ResourceLimit, AlleleMismatch, Reject, parse_date, INT_BITS

TOP = ("type", "schema", "lens", "fn", "state", "command", "gene", "scenario", "expires")
KW = set("let return if then else when is for in where yield any all count find fold do sort by with and or not "
         "true false none end".split())
RESERVED_ERRORS = {"invalid_input", "invalid_message", "unknown_command", "resource_limit", "snapshot_from_future"}
TOK = re.compile(r'''(?P<ws>[ \t\r]+)|(?P<com>\#[^\n]*)|(?P<nl>\n)|(?P<int>[0-9]+)|(?P<id>[A-Za-z_][A-Za-z0-9_]*)'''
                 r'''|(?P<str>"(?:[^"\\\n]|\\.)*")|(?P<op>->|=>|==|!=|<=|>=|\+\+|\?:|[-+*<>=(){}\[\],.:@?])''')


class Diag(Exception):
    def __init__(self, code, line, msg, hint=None, **extra):
        Exception.__init__(self, msg)
        self.d = {"code": code, "line": line, "msg": msg}
        if hint:
            self.d["hint"] = hint
        self.d.update(extra)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def close(name, options):
    return difflib.get_close_matches(name, sorted(options), n=4, cutoff=0.5)


# =============================================================== lexer / parser
def unescape(tok, line):
    s, out, i = tok[1:-1], [], 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        n = s[i + 1] if i + 1 < len(s) else ""
        if n in ('"', "\\"):
            out.append(n)
            i += 2
        elif n == "n":
            out.append("\n")
            i += 2
        elif n == "t":
            out.append("\t")
            i += 2
        elif n == "u":
            m = re.match(r"\{([0-9A-Fa-f]{1,6})\}", s[i + 2:])
            cp = int(m.group(1), 16) if m else -1
            if cp < 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise Diag("E-SYNTAX", line, "bad \\u escape", hint="write a code point like \\u{1F600}")
            out.append(chr(cp))
            i += 2 + len(m.group(0))
        else:
            raise Diag("E-SYNTAX", line, "unknown escape \\" + n, hint='allowed escapes: \\" \\\\ \\n \\t \\u{HEX}')
    return "".join(out)


def lex(src):
    toks, line, pos, depth = [], 1, 0, 0
    while pos < len(src):
        m = TOK.match(src, pos)
        if not m:
            raise Diag("E-SYNTAX", line, "unexpected character " + json.dumps(src[pos], ensure_ascii=False),
                       hint="strings use double quotes; comments start with #")
        kind, text, pos = m.lastgroup, m.group(), m.end()
        if kind in ("ws", "com"):
            continue
        if kind == "nl":
            if depth == 0 and toks and toks[-1][0] != "nl":
                toks.append(("nl", "\n", line))
            line += 1
            continue
        if kind == "op":
            if text in "([{":
                depth += 1
            elif text in ")]}":
                depth = max(0, depth - 1)
        if kind == "str":
            text = unescape(text, line)
        if kind == "id" and text in KW:
            kind = "kw"
        toks.append((kind, text, line))
    if toks and toks[-1][0] != "nl":
        toks.append(("nl", "\n", line))
    toks.append(("eof", "", line))
    return toks


def describe(tok):
    if tok[0] == "nl":
        return "end of line"
    if tok[0] == "eof":
        return "end of file"
    if tok[0] == "str":
        return "string " + json.dumps(tok[1], ensure_ascii=False)
    return "`" + tok[1] + "`"


class Parser:
    def __init__(self, toks):
        self.t, self.i, self.errors = toks, 0, []

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def is_op(self, text, k=0):
        return self.peek(k)[0] == "op" and self.peek(k)[1] == text

    def is_kw(self, text, k=0):
        return self.peek(k)[0] == "kw" and self.peek(k)[1] == text

    def is_word(self, text, k=0):
        return self.peek(k)[0] == "id" and self.peek(k)[1] == text

    def err(self, expected, hint=None):
        tok = self.peek()
        raise Diag("E-SYNTAX", tok[2], "expected " + expected + ", found " + describe(tok), hint=hint)

    def op(self, text):
        if not self.is_op(text):
            self.err("`" + text + "`")
        return self.next()

    def kw(self, text):
        if not self.is_kw(text):
            self.err("`" + text + "`")
        return self.next()

    def word(self, text):
        if not self.is_word(text):
            self.err("`" + text + "`")
        return self.next()

    def ident(self, what="a name"):
        tok = self.peek()
        if tok[0] == "id":
            return self.next()[1]
        if tok[0] == "kw":
            raise Diag("E-SYNTAX", tok[2], "`" + tok[1] + "` is a reserved word and cannot be used as " + what,
                       hint="rename it, for example `" + tok[1] + "_`")
        self.err(what)

    def string(self, what="a string in double quotes"):
        if self.peek()[0] != "str":
            self.err(what)
        return self.next()[1]

    def integer(self):
        if self.peek()[0] != "int":
            self.err("an integer")
        return int(self.next()[1])

    def nl(self):
        if self.peek()[0] != "nl":
            self.err("end of line")
        self.next()

    # ---------------------------------------------------------------- program
    def program(self):
        name, decls = "?", []
        try:
            self.word("genome")
            name = self.ident()
            self.nl()
        except Diag as d:
            d.d.setdefault("hint", "the first line must be: genome <name>")
            self.errors.append(d.d)
            self.sync()
        while self.peek()[0] != "eof":
            try:
                decls.append(self.decl())
            except Diag as d:
                self.errors.append(d.d)
                self.sync()
        return name, decls

    def sync(self):
        while self.peek()[0] != "eof":
            if self.next()[0] == "nl" and self.peek()[0] == "id" and self.peek()[1] in TOP:
                return

    def decl(self):
        tok = self.peek()
        if tok[0] != "id" or tok[1] not in TOP:
            self.err("a declaration (" + ", ".join(TOP) + ")")
        return getattr(self, "d_" + tok[1])(self.next()[2])

    def typ(self):
        tok = self.peek()
        if tok[0] != "id":
            self.err("a type (Int, Str, Bool, List[T], Map[T], a type name; add ? for optional)")
        self.next()
        name = tok[1]
        if name in ("Int", "Str", "Bool"):
            t = name
        elif name in ("List", "Map"):
            self.op("[")
            t = [name.lower(), self.typ()]
            self.op("]")
        else:
            ver = None
            if self.is_op("@"):
                self.next()
                ver = self.integer()
            t = ["named", name, ver, tok[2]]
        if self.is_op("?"):
            self.next()
            if self.is_op("?"):
                raise Diag("E-NESTED-OPT", tok[2], "nested optional types (`??`) are not allowed")
            t = ["opt", t]
        return t

    def params(self):
        self.op("(")
        ps = []
        while not self.is_op(")"):
            if ps:
                self.op(",")
            n = self.ident("a parameter name")
            self.op(":")
            ps.append((n, self.typ()))
        self.op(")")
        return ps

    def field_decl(self):
        line = self.peek()[2]
        n = self.ident("a field name")
        self.op(":")
        t = self.typ()
        self.nl()
        return (n, t, line)

    def body(self):
        lets = []
        while self.is_kw("let"):
            line = self.next()[2]
            n = self.ident()
            self.op("=")
            lets.append((n, self.expr(), line))
            self.nl()
        if not self.is_kw("return"):
            self.err("`let` or `return`", hint="a body is zero or more `let name = expr` lines, then `return expr`")
        line = self.next()[2]
        e = self.expr()
        self.nl()
        return {"lets": lets, "ret": e, "line": line}

    def end(self):
        self.kw("end")
        self.nl()

    def d_type(self, line):
        name = self.ident()
        self.nl()
        fields = []
        while not self.is_kw("end"):
            fields.append(self.field_decl())
        self.end()
        return {"kind": "type", "line": line, "name": name, "fields": fields}

    def d_schema(self, line):
        name = self.ident()
        version = self.integer()
        sealed = None
        if self.is_word("sealed"):
            self.next()
            sealed = self.string()
        self.nl()
        fields, checks = [], []
        while not self.is_kw("end"):
            if self.is_word("check") and not self.is_op(":", 1):
                self.next()
                checks.append(self.expr())
                self.nl()
            else:
                fields.append(self.field_decl())
        self.end()
        return {"kind": "schema", "line": line, "name": name, "version": version, "sealed": sealed,
                "fields": fields, "checks": checks}

    def d_lens(self, line):
        name = self.ident()
        a = self.integer()
        self.op("->")
        b = self.integer()
        d = {"kind": "lens", "line": line, "name": name, "from": a, "to": b, "sealed": None, "why": None,
             "up": None, "down": None, "up_forgets": [], "down_forgets": [], "on_invalid": "error", "examples": []}
        if self.is_word("sealed"):
            self.next()
            d["sealed"] = self.string()
        self.nl()
        while not self.is_kw("end"):
            tok = self.peek()
            if self.is_word("why"):
                self.next()
                d["why"] = self.string()
                self.nl()
            elif (self.is_word("up") or self.is_word("down")) and self.is_op("(", 1):
                which = self.next()[1]
                self.op("(")
                p = self.ident("a parameter name")
                self.op(")")
                self.nl()
                d[which] = {"param": p, "body": self.body(), "line": tok[2]}
            elif (self.is_word("up") or self.is_word("down")) and self.is_word("forgets", 1):
                which = self.next()[1]
                self.next()
                names = [self.ident("a field name")]
                while self.is_op(","):
                    self.next()
                    names.append(self.ident("a field name"))
                d[which + "_forgets"] += names
                self.nl()
            elif self.is_word("on_invalid"):
                self.next()
                self.word("quarantine")
                d["on_invalid"] = "quarantine"
                self.nl()
            elif self.is_word("example"):
                self.next()
                d["examples"].append((self.expr(), tok[2]))
                self.nl()
            else:
                self.err("one of: why, up(x), down(x), up forgets, down forgets, on_invalid quarantine, example, end")
        self.end()
        return d

    def d_fn(self, line):
        name = self.ident()
        ps = self.params()
        self.op("->")
        ret = self.typ()
        self.nl()
        d = {"kind": "fn", "line": line, "name": name, "params": ps, "ret": ret, "body": self.body(),
             "examples": [], "laws": []}
        while not self.is_kw("end"):
            tok = self.peek()
            if self.is_word("example"):
                self.next()
                d["examples"].append((self.expr(), tok[2]))
                self.nl()
            elif self.is_word("law"):
                self.next()
                title = self.string("the law's name in double quotes")
                self.word("forall")
                lps = []
                while True:
                    n = self.ident("a variable name")
                    self.op(":")
                    lps.append((n, self.typ()))
                    if not self.is_op(","):
                        break
                    self.next()
                self.word("holds")
                d["laws"].append((title, lps, self.expr(), tok[2]))
                self.nl()
            else:
                self.err("`example`, `law` or `end`", hint="after `return` only example/law lines may follow")
        self.end()
        return d

    def d_state(self, line):
        self.nl()
        truth, derived = [], []
        while not self.is_kw("end"):
            tok = self.peek()
            if not (self.is_word("truth") or self.is_word("derived")):
                self.err("`truth name: Type = expr` or `derived name: Type = expr`")
            which = self.next()[1]
            n = self.ident()
            self.op(":")
            t = self.typ()
            self.op("=")
            e = self.expr()
            self.nl()
            (truth if which == "truth" else derived).append((n, t, e, tok[2]))
        self.end()
        return {"kind": "state", "line": line, "truth": truth, "derived": derived}

    def d_command(self, line):
        name = self.ident()
        ps = self.params()
        self.op("->")
        ret = self.typ()
        errors = []
        if self.is_word("errors"):
            self.next()
            errors.append(self.ident("an error name"))
            while self.is_op(","):
                self.next()
                errors.append(self.ident("an error name"))
        self.nl()
        steps = []
        while not self.is_word("ok"):
            tok = self.peek()
            if self.is_kw("let"):
                self.next()
                n = self.ident()
                self.op("=")
                steps.append(("let", n, self.expr(), tok[2]))
            elif self.is_word("require"):
                self.next()
                c = self.expr()
                self.kw("else")
                steps.append(("require", c, self.ident("an error name"), tok[2]))
            elif self.is_word("set"):
                self.next()
                n = self.ident("a state variable")
                self.op("=")
                steps.append(("set", n, self.expr(), tok[2]))
            else:
                self.err("`let`, `require`, `set` or `ok`",
                         hint="a command is: let/require/set lines, then exactly one `ok expr` line, then `end`")
            self.nl()
        okline = self.next()[2]
        ok = self.expr()
        self.nl()
        self.end()
        return {"kind": "command", "line": line, "name": name, "params": ps, "ret": ret, "errors": errors,
                "steps": steps, "ok": ok, "okline": okline}

    def d_gene(self, line):
        name = self.ident()
        ps = self.params()
        self.op("->")
        ret = self.typ()
        self.nl()
        why = None
        if self.is_word("why"):
            self.next()
            why = self.string()
            self.nl()
        alleles = []
        while not self.is_kw("end"):
            tok = self.word("allele")
            an = self.ident("an allele name")
            safe = False
            if self.is_word("safe"):
                self.next()
                safe = True
            self.nl()
            alleles.append({"name": an, "safe": safe, "body": self.body(), "line": tok[2]})
        self.end()
        return {"kind": "gene", "line": line, "name": name, "params": ps, "ret": ret, "why": why, "alleles": alleles}

    def d_scenario(self, line):
        title = self.string("the scenario's title in double quotes")
        self.nl()
        steps = []
        while not self.is_kw("end"):
            tok = self.peek()
            call = self.expr()
            self.op("=>")
            if self.is_word("ok"):
                self.next()
                steps.append((call, "ok", self.expr(), tok[2]))
            elif self.is_word("err"):
                self.next()
                steps.append((call, "err", self.ident("an error name"), tok[2]))
            else:
                self.err("`ok <expr>` or `err <name>`")
            self.nl()
        self.end()
        return {"kind": "scenario", "line": line, "title": title, "steps": steps}

    def d_expires(self, line):
        date = self.string('a date like "2027-03-15"')
        ident = self.ident("an identifier")
        desc = self.string("a description in double quotes")
        self.nl()
        return {"kind": "expires", "line": line, "date": date, "id": ident, "desc": desc}

    # ------------------------------------------------------------ expressions
    def expr(self):
        a = self.p_and()
        while self.is_kw("or"):
            line = self.next()[2]
            a = ("bin", line, "or", a, self.p_and())
        return a

    def p_and(self):
        a = self.p_not()
        while self.is_kw("and"):
            line = self.next()[2]
            a = ("bin", line, "and", a, self.p_not())
        return a

    def p_not(self):
        if self.is_kw("not"):
            line = self.next()[2]
            return ("not", line, self.p_not())
        return self.p_cmp()

    def p_cmp(self):
        a = self.p_elvis()
        tok = self.peek()
        if tok[0] == "op" and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
            self.next()
            a = ("bin", tok[2], tok[1], a, self.p_elvis())
            t2 = self.peek()
            if t2[0] == "op" and t2[1] in ("==", "!=", "<", "<=", ">", ">="):
                raise Diag("E-SYNTAX", t2[2], "comparisons cannot be chained", hint="write `a < b and b < c`")
        return a

    def p_elvis(self):
        a = self.p_add()
        if self.is_op("?:"):
            line = self.next()[2]
            return ("bin", line, "?:", a, self.p_elvis())
        return a

    def p_add(self):
        a = self.p_mul()
        while self.is_op("+") or self.is_op("-") or self.is_op("++"):
            tok = self.next()
            a = ("bin", tok[2], tok[1], a, self.p_mul())
        return a

    def p_mul(self):
        a = self.p_unary()
        while self.is_op("*"):
            line = self.next()[2]
            a = ("bin", line, "*", a, self.p_unary())
        return a

    def p_unary(self):
        if self.is_op("-"):
            line = self.next()[2]
            return ("neg", line, self.p_unary())
        return self.p_postfix()

    def p_postfix(self):
        a = self.p_primary()
        while True:
            if self.is_op("."):
                line = self.next()[2]
                a = ("field", line, a, self.ident("a field name"))
            elif self.is_kw("with"):
                line = self.next()[2]
                self.op("{")
                a = ("with", line, a, self.fields())
                self.op("}")
            else:
                return a

    def fields(self):
        fs = []
        while not self.is_op("}"):
            n = self.ident("a field name")
            self.op(":")
            fs.append((n, self.expr()))
            if not self.is_op(","):
                break
            self.next()
        return fs

    def call_args(self):
        self.op("(")
        args = []
        while not self.is_op(")"):
            if args:
                self.op(",")
            args.append(self.expr())
        self.op(")")
        return args

    def p_primary(self):
        kind, text, line = self.peek()
        if kind == "int":
            self.next()
            return ("int", line, text)
        if kind == "str":
            self.next()
            return ("str", line, text)
        if kind == "kw":
            if text in ("true", "false"):
                self.next()
                return ("bool", line, text == "true")
            if text == "none":
                self.next()
                return ("none", line)
            if text == "if":
                self.next()
                c = self.expr()
                self.kw("then")
                a = self.expr()
                self.kw("else")
                return ("if", line, c, a, self.expr())
            if text == "when":
                self.next()
                e = self.expr()
                self.kw("is")
                x = self.ident()
                self.kw("then")
                a = self.expr()
                self.kw("else")
                return ("when", line, e, x, a, self.expr())
            if text == "for":
                self.next()
                x = self.ident()
                self.kw("in")
                xs = self.expr()
                cond = None
                if self.is_kw("where"):
                    self.next()
                    cond = self.expr()
                self.kw("yield")
                return ("for", line, x, xs, cond, self.expr())
            if text in ("any", "all", "count", "find"):
                self.next()
                x = self.ident()
                self.kw("in")
                xs = self.expr()
                self.kw("where")
                return ("quant", line, text, x, xs, self.expr())
            if text == "fold":
                self.next()
                acc = self.ident()
                self.op("=")
                init = self.expr()
                self.kw("for")
                x = self.ident()
                self.kw("in")
                xs = self.expr()
                self.kw("do")
                return ("fold", line, acc, init, x, xs, self.expr())
            if text == "sort":
                self.next()
                if self.is_op("("):
                    return ("call", line, "sort", self.call_args())
                x = self.ident()
                self.kw("in")
                xs = self.expr()
                self.kw("by")
                keys = [self.expr()]
                while self.is_op(","):
                    self.next()
                    keys.append(self.expr())
                return ("sort", line, x, xs, keys)
        if kind == "op" and text == "(":
            self.next()
            e = self.expr()
            self.op(")")
            return e
        if kind == "op" and text == "[":
            self.next()
            items = []
            while not self.is_op("]"):
                if items:
                    self.op(",")
                    if self.is_op("]"):
                        break
                items.append(self.expr())
            self.op("]")
            return ("list", line, items)
        if kind == "id":
            self.next()
            if self.is_op("("):
                return ("call", line, text, self.call_args())
            if self.is_op("{") or (self.is_op("@") and self.peek(1)[0] == "int"):
                ver = None
                if self.is_op("@"):
                    self.next()
                    ver = self.integer()
                self.op("{")
                fs = self.fields()
                self.op("}")
                return ("rec", line, text, ver, fs)
            return ("name", line, text)
        self.err("an expression")


# ====================================================================== types
def is_opt(t):
    return isinstance(t, list) and t[0] == "opt"


def show(t):
    if isinstance(t, str):
        return t
    if t[0] == "opt":
        return show(t[1]) + "?"
    if t[0] == "list":
        return "List[" + show(t[1]) + "]"
    if t[0] == "map":
        return "Map[" + show(t[1]) + "]"
    if t[0] == "rec":
        return t[1]
    return t[1] + "@" + str(t[2])


def merge(a, b):
    """Smallest type that both a and b fit into, or None."""
    if a == "Any":
        return b
    if b == "Any":
        return a
    if a == b:
        return a
    if is_opt(a) or is_opt(b):
        m = merge(a[1] if is_opt(a) else a, b[1] if is_opt(b) else b)
        return None if m is None else (m if is_opt(m) else ["opt", m])
    if isinstance(a, list) and isinstance(b, list) and a[0] == b[0] and a[0] in ("list", "map"):
        m = merge(a[1], b[1])
        return None if m is None else [a[0], m]
    return None


def compat(exp, act):
    """True when a value of type act may be used where exp is expected."""
    if act == "Any" or exp == "Any" or exp == act:
        return True
    if is_opt(exp):
        return compat(exp[1], act[1] if is_opt(act) else act)
    if isinstance(exp, list) and isinstance(act, list) and exp[0] == act[0] and exp[0] in ("list", "map"):
        return compat(exp[1], act[1])
    return False


def has_schema(t):
    return isinstance(t, list) and (t[0] == "schema" or (t[0] in ("opt", "list", "map") and has_schema(t[1])))


def unify(p, a, b):
    if p == "T":
        if "T" in b:
            m = merge(b["T"], a)
            if m is None:
                return False
            b["T"] = m
        else:
            b["T"] = a
        return True
    if a == "Any":
        return True
    if isinstance(p, str):
        return p == a
    if p[0] == "opt":
        return unify(p[1], a[1] if is_opt(a) else a, b)
    return isinstance(a, list) and a[0] == p[0] and unify(p[1], a[1], b)


def subst(t, b):
    if t == "T":
        return b.get("T", "Any")
    if isinstance(t, list):
        return [t[0], subst(t[1], b)]
    return t


T = "T"
S2B = [(["Str", "Str"], "Bool")]
S1S = [(["Str"], "Str")]
SIGS = {
    "len": [(["Str"], "Int"), ([["list", T]], "Int"), ([["map", T]], "Int")],
    "contains": [(["Str", "Str"], "Bool"), ([["list", T], T], "Bool")],
    "index_of": [(["Str", "Str"], ["opt", "Int"])], "slice": [(["Str", "Int", "Int"], "Str")],
    "starts_with": S2B, "ends_with": S2B, "to_str": [(["Int"], "Str")], "parse_int": [(["Str"], ["opt", "Int"])],
    "ascii_lower": S1S, "ascii_upper": S1S, "trim": S1S, "sha256": S1S, "nfc": S1S, "chars": [(["Str"], ["list", "Str"])],
    "code": [(["Str"], ["opt", "Int"])], "codes": [(["Str"], ["list", "Int"])], "from_code": [(["Int"], ["opt", "Str"])],
    "join": [([["list", "Str"], "Str"], "Str")], "split": [(["Str", "Str"], ["list", "Str"])], "cmp": [(["Int", "Int"], "Int"), (["Str", "Str"], "Int")],
    "div": [(["Int", "Int"], ["opt", "Int"])], "mod": [(["Int", "Int"], ["opt", "Int"])],
    "min": [(["Int", "Int"], "Int")], "max": [(["Int", "Int"], "Int")], "abs": [(["Int"], "Int")],
    "some": [([T], ["opt", T])], "is_some": [([["opt", T]], "Bool")], "is_none": [([["opt", T]], "Bool")],
    "append": [([["list", T], T], ["list", T])], "get": [([["list", T], "Int"], ["opt", T])],
    "first": [([["list", T]], ["opt", T])], "last": [([["list", T]], ["opt", T])],
    "take": [([["list", T], "Int"], ["list", T])], "drop": [([["list", T], "Int"], ["list", T])],
    "reverse": [([["list", T]], ["list", T])],
    "sort": [([["list", "Int"]], ["list", "Int"]), ([["list", "Str"]], ["list", "Str"])],
    "distinct": [([["list", T]], ["list", T])], "sum": [([["list", "Int"]], "Int")],
    "map_empty": [([], ["map", "Any"])], "map_get": [([["map", T], "Str"], ["opt", T])],
    "map_put": [([["map", T], "Str", T], ["map", T])], "map_del": [([["map", T], "Str"], ["map", T])],
    "map_has": [([["map", T], "Str"], "Bool")], "map_keys": [([["map", T]], ["list", "Str"])],
    "map_values": [([["map", T]], ["list", T])],
}
NEED_OPT = {"is_some", "is_none"}
ALIASES = {"size": "len", "length": "len", "count": "len (or `count x in xs where cond`)", "push": "append", "add": "append",
           "substr": "slice", "substring": "slice", "indexOf": "index_of", "find": "index_of (or `find x in xs where cond`)",
           "lower": "ascii_lower", "upper": "ascii_upper", "toLowerCase": "ascii_lower", "toUpperCase": "ascii_upper",
           "strip": "trim", "keys": "map_keys", "values": "map_values", "put": "map_put", "has": "map_has",
           "str": "to_str", "int": "parse_int", "concat": "the `++` operator", "filter": "`for x in xs where cond yield x`",
           "map": "`for x in xs yield f(x)`", "reduce": "`fold acc = init for x in xs do expr`", "head": "first",
           "tail": "drop(xs, 1)", "isEmpty": "len(x) == 0", "is_empty": "len(x) == 0", "startsWith": "starts_with",
           "endsWith": "ends_with", "includes": "contains", "in": "contains", "unique": "distinct", "ord": "code",
           "chr": "from_code", "replace": "split(s, a) then join(parts, b)", "format": "`++` with to_str(n)"}
CALL_RESERVED = set(SIGS) | {"up", "down", "migrate_up", "migrate_down"}
BINOPS = {"==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge", "+": "add", "-": "sub", "*": "mul"}


# ==================================================================== checker
class Checker:
    def __init__(self, name, decls, lax=False):
        self.name, self.decls, self.lax = name, decls, lax
        self.diags = []
        self.types, self.schemas, self.lenses, self.latest = {}, {}, {}, {}
        self.fns, self.genes, self.commands = {}, {}, {}
        self.truth, self.derived, self.statevars = [], [], {}
        self.have_state = False
        self.scenarios, self.expires, self.hashes = [], [], {}
        self.fn_examples, self.lens_examples, self.laws = [], [], []
        self.branches, self.next_id, self.cover, self.where = [], 0, False, ""
        self.lits, self.ints = [], []
        self.lens_lines = {}

    def fail(self, code, line, msg, hint=None, **extra):
        raise Diag(code, line, msg, hint, **extra)

    def add(self, code, line, msg, hint=None, **extra):
        self.diags.append(Diag(code, line, msg, hint, **extra).d)

    # ------------------------------------------------------------------ types
    def rt(self, t, line=0, allow_schema=True):
        if isinstance(t, str):
            return t
        if t[0] in ("opt", "list", "map"):
            inner = self.rt(t[1], line, allow_schema)
            if t[0] == "map" and is_opt(inner):
                self.fail("E-NESTED-OPT", line, "Map values cannot be optional (map_get already returns an optional)")
            return [t[0], inner]
        _, name, ver, tline = t
        if name in self.types:
            if ver is not None:
                self.fail("E-TYPE", tline, "`" + name + "` is a plain type and has no versions")
            return ["rec", name]
        if name in self.latest:
            v = self.latest[name] if ver is None else ver
            if v not in self.schemas.get(name, {}):
                self.fail("E-ORDER", tline, "schema " + name + " version " + str(v) + " is not declared before this line",
                          hint="declare every schema version before code that mentions it")
            if not allow_schema:
                self.fail("E-NESTED-SCHEMA", tline, "schema types cannot be used inside type or schema fields in v0")
            return ["schema", name, v]
        self.fail("E-NAME", tline, "unknown type `" + name + "`", candidates=close(name, set(self.types) | set(self.latest) | {"Int", "Str", "Bool", "List", "Map"}))

    def fields_of(self, t):
        if isinstance(t, list) and t[0] == "rec":
            return self.types[t[1]]
        if isinstance(t, list) and t[0] == "schema":
            return self.schemas[t[1]][t[2]]["fields"]
        return None

    def field_list(self, fields):
        out, seen = [], set()
        for n, t, line in fields:
            if n in seen:
                self.fail("E-DUP", line, "field `" + n + "` is declared twice")
            seen.add(n)
            out.append([n, self.rt(t, line, allow_schema=False)])
        if not out:
            self.fail("E-SYNTAX", 0, "a record needs at least one field")
        return out

    def branch(self, line, kind):
        self.next_id += 1
        if self.cover:
            self.branches.append({"id": self.next_id, "line": line, "kind": kind, "in": self.where})
        return self.next_id

    def need(self, exp, act, line, what):
        if not compat(exp, act):
            hint = None
            if is_opt(act) and not is_opt(exp):
                hint = "the value may be none: unwrap it with `x ?: default` or `when x is v then ... else ...`"
            self.fail("E-TYPE", line, what + ": expected " + show(exp) + ", found " + show(act), hint=hint)

    def bindable(self, name, env, line):
        if name in env:
            self.fail("E-SHADOW", line, "`" + name + "` is already defined here; names cannot be reused or shadowed",
                      hint="pick a different name")
        if name in CALL_RESERVED or name in self.fns or name in self.genes or name in self.commands:
            self.fail("E-SHADOW", line, "`" + name + "` is the name of a function; pick a different variable name")

    # ------------------------------------------------------------ expressions
    def tc(self, e, env):
        k, line = e[0], e[1]
        if k == "int":
            if int(e[2]).bit_length() > INT_BITS:
                self.fail("E-LIMIT", line, "integer literal too large")
            self.ints.append(int(e[2]))
            return ["int", str(int(e[2]))], "Int"
        if k == "str":
            self.lits.append(e[2])
            return ["str", e[2]], "Str"
        if k == "bool":
            return ["bool", e[2]], "Bool"
        if k == "none":
            return ["none"], ["opt", "Any"]
        if k == "name":
            if e[2] not in env:
                hint = None
                if e[2] in self.statevars:
                    hint = "state variables are visible only inside commands; pass the value as a parameter"
                elif e[2] in self.fns or e[2] in SIGS or e[2] in self.genes:
                    hint = "to call a function write `" + e[2] + "(...)`"
                self.fail("E-NAME", line, "unknown name `" + e[2] + "`", hint=hint, candidates=close(e[2], env))
            return ["var", e[2]], env[e[2]]
        if k == "field":
            c, t = self.tc(e[2], env)
            fs = self.fields_of(t)
            if fs is None:
                hint = "the value is optional: unwrap it first with `when x is v then v.field else ...`" if is_opt(t) else None
                self.fail("E-TYPE", line, "`." + e[3] + "` needs a record, found " + show(t), hint=hint)
            for n, ft in fs:
                if n == e[3]:
                    return ["field", c, n], ft
            self.fail("E-NAME", line, show(t) + " has no field `" + e[3] + "`", candidates=[n for n, _ in fs])
        if k == "rec":
            t = self.rt(["named", e[2], e[3], line], line)
            if isinstance(t, str):
                self.fail("E-TYPE", line, "`" + e[2] + "` is not a record type")
            fs = self.fields_of(t)
            given = dict()
            for n, fe in e[4]:
                if n in given:
                    self.fail("E-DUP", line, "field `" + n + "` given twice")
                given[n] = fe
            names = [n for n, _ in fs]
            missing = [n for n in names if n not in given]
            extra = [n for n in given if n not in names]
            if missing or extra:
                self.fail("E-TYPE", line, "record " + show(t) + " needs exactly the fields " + ", ".join(names),
                          missing=missing, unknown=extra)
            out = {}
            for n, ft in fs:
                c, at = self.tc(given[n], env)
                self.need(ft, at, line, "field `" + n + "` of " + show(t))
                out[n] = c
            return ["rec", t, out], t
        if k == "with":
            c, t = self.tc(e[2], env)
            fs = self.fields_of(t)
            if fs is None:
                self.fail("E-TYPE", line, "`with` needs a record, found " + show(t))
            ftypes, out = dict(fs), {}
            for n, fe in e[3]:
                if n not in ftypes:
                    self.fail("E-NAME", line, show(t) + " has no field `" + n + "`", candidates=list(ftypes))
                fc, at = self.tc(fe, env)
                self.need(ftypes[n], at, line, "field `" + n + "`")
                out[n] = fc
            return ["with", c, out], t
        if k == "list":
            cs, t = [], "Any"
            for x in e[2]:
                c, xt = self.tc(x, env)
                m = merge(t, xt)
                if m is None:
                    self.fail("E-TYPE", line, "list elements have different types: " + show(t) + " and " + show(xt))
                t = m
                cs.append(c)
            return ["list", cs], ["list", t]
        if k == "not":
            c, t = self.tc(e[2], env)
            self.need("Bool", t, line, "`not`")
            return ["not", c], "Bool"
        if k == "neg":
            c, t = self.tc(e[2], env)
            self.need("Int", t, line, "unary `-`")
            return ["neg", c], "Int"
        if k == "bin":
            return self.tc_bin(e, env)
        if k == "if":
            c, ct = self.tc(e[2], env)
            self.need("Bool", ct, line, "`if` condition")
            bid = self.branch(line, "if")
            a, at = self.tc(e[3], env)
            b, bt = self.tc(e[4], env)
            m = merge(at, bt)
            if m is None:
                self.fail("E-TYPE", line, "`if` branches have different types: " + show(at) + " and " + show(bt))
            return ["if", bid, c, a, b], m
        if k == "when":
            c, ct = self.tc(e[2], env)
            if not is_opt(ct) or ct[1] == "Any":
                self.fail("E-TYPE", line, "`when ... is` needs an optional value, found " + show(ct),
                          hint="use `when` only on values of type T?")
            self.bindable(e[3], env, line)
            bid = self.branch(line, "when")
            env2 = dict(env)
            env2[e[3]] = ct[1]
            a, at = self.tc(e[4], env2)
            b, bt = self.tc(e[5], env)
            m = merge(at, bt)
            if m is None:
                self.fail("E-TYPE", line, "`when` branches have different types: " + show(at) + " and " + show(bt))
            return ["when", bid, c, e[3], a, b], m
        if k in ("for", "quant", "sort"):
            x = e[2] if k != "quant" else e[3]
            xs = e[3] if k != "quant" else e[4]
            c, xt = self.tc(xs, env)
            if not (isinstance(xt, list) and xt[0] == "list"):
                self.fail("E-TYPE", line, "expected a List to iterate over, found " + show(xt),
                          hint="iterate map_keys(m) or map_values(m) for a Map; chars(s) for a Str")
            self.bindable(x, env, line)
            env2 = dict(env)
            env2[x] = xt[1]
            if k == "for":
                cond = None
                if e[4] is not None:
                    cond, cdt = self.tc(e[4], env2)
                    self.need("Bool", cdt, line, "`where` condition")
                y, yt = self.tc(e[5], env2)
                return ["for", x, c, cond, y], ["list", yt]
            if k == "quant":
                cond, cdt = self.tc(e[5], env2)
                self.need("Bool", cdt, line, "`where` condition")
                if e[2] == "find":
                    if is_opt(xt[1]):
                        self.fail("E-NESTED-OPT", line, "`find` over a list of optionals would give a nested optional")
                    return ["find", x, c, cond], ["opt", xt[1]]
                return [e[2], x, c, cond], ("Int" if e[2] == "count" else "Bool")
            keys = []
            for ke in e[4]:
                kc, kt = self.tc(ke, env2)
                if kt not in ("Int", "Str"):
                    self.fail("E-TYPE", line, "sort keys must be Int or Str, found " + show(kt),
                              hint="for optional keys write `x.field ?: \"\"`")
                keys.append(kc)
            return ["sort", x, c, keys], xt
        if k == "fold":
            _, _, acc, init, x, xs, body = e
            ic, it = self.tc(init, env)
            c, xt = self.tc(xs, env)
            if not (isinstance(xt, list) and xt[0] == "list"):
                self.fail("E-TYPE", line, "expected a List to fold over, found " + show(xt))
            self.bindable(acc, env, line)
            self.bindable(x, env, line)
            if acc == x:
                self.fail("E-SHADOW", line, "fold accumulator and element need different names")
            env2 = dict(env)
            env2[x] = xt[1]
            env2[acc] = it
            saved = (self.next_id, len(self.branches), len(self.lits), len(self.ints))
            _, bt = self.tc(body, env2)
            m = merge(it, bt)
            if m is None:
                self.fail("E-TYPE", line, "fold body has type " + show(bt) + " but the accumulator starts as " + show(it))
            self.next_id = saved[0]
            del self.branches[saved[1]:], self.lits[saved[2]:], self.ints[saved[3]:]
            env2[acc] = m
            bc, bt = self.tc(body, env2)
            self.need(m, bt, line, "fold body")
            return ["fold", acc, ic, x, c, bc], m
        if k == "call":
            return self.tc_call(e, env)
        raise AssertionError(k)

    def tc_bin(self, e, env):
        _, line, op, ea, eb = e
        a, at = self.tc(ea, env)
        if op == "?:":
            if not is_opt(at):
                self.fail("E-TYPE", line, "left side of `?:` is never none (type " + show(at) + ")",
                          hint="remove `?:`, it is only for optional values")
            bid = self.branch(line, "?:")
            b, bt = self.tc(eb, env)
            if is_opt(bt):
                self.fail("E-TYPE", line, "right side of `?:` must not be optional, found " + show(bt))
            m = merge(at[1], bt)
            if m is None:
                self.fail("E-TYPE", line, "`?:` default has type " + show(bt) + " but the value is " + show(at))
            return ["elvis", bid, a, b], m
        b, bt = self.tc(eb, env)
        if op in ("and", "or"):
            self.need("Bool", at, line, "left side of `" + op + "`")
            self.need("Bool", bt, line, "right side of `" + op + "`")
            return [op, a, b], "Bool"
        if op in ("==", "!="):
            if merge(at, bt) is None:
                self.fail("E-TYPE", line, "cannot compare " + show(at) + " with " + show(bt))
            return [BINOPS[op], a, b], "Bool"
        if op in ("<", "<=", ">", ">="):
            if not ((at == "Int" and bt == "Int") or (at == "Str" and bt == "Str")):
                self.fail("E-TYPE", line, "`" + op + "` needs two Int or two Str, found " + show(at) + " and " + show(bt))
            return [BINOPS[op], a, b], "Bool"
        if op in ("+", "-", "*"):
            hint = "use `++` to join strings or lists" if op == "+" and "Str" in (at, bt) else None
            if at != "Int" or bt != "Int":
                self.fail("E-TYPE", line, "`" + op + "` needs two Int, found " + show(at) + " and " + show(bt), hint=hint)
            return [BINOPS[op], a, b], "Int"
        if op == "++":
            m = merge(at, bt)
            if m is None or not (m == "Str" or (isinstance(m, list) and m[0] == "list")):
                self.fail("E-TYPE", line, "`++` joins two Str or two List, found " + show(at) + " and " + show(bt),
                          hint="to add one element use append(list, x); to join text and a number use to_str(n)")
            return ["cat", a, b], m
        raise AssertionError(op)

    def tc_call(self, e, env):
        _, line, name, args = e
        cargs = [self.tc(a, env) for a in args]
        cs, ts = [c for c, _ in cargs], [t for _, t in cargs]
        if name in self.fns or name in self.genes:
            sig = self.fns.get(name) or self.genes[name]
            if len(args) != len(sig["params"]):
                self.fail("E-ARITY", line, "`" + name + "` takes " + str(len(sig["params"])) + " argument(s), got " + str(len(args)))
            for (pn, pt), at in zip(sig["params"], ts):
                self.need(pt, at, line, "argument `" + pn + "` of " + name)
            return ["call" if name in self.fns else "gene", name, cs], sig["ret"]
        if name in ("migrate_up", "migrate_down"):
            want = 1 if name == "migrate_up" else 2
            if len(args) != want or not (isinstance(ts[0], list) and ts[0][0] == "schema"):
                self.fail("E-TYPE", line, name + " needs a schema record" + (" and a literal target version" if want == 2 else ""))
            S, v = ts[0][1], ts[0][2]
            if name == "migrate_up":
                to = self.latest[S]
                lo, hi = v, to
            else:
                if args[1][0] != "int":
                    self.fail("E-TYPE", line, "the target version of migrate_down must be an integer literal")
                to = int(args[1][2])
                if not 1 <= to <= v:
                    self.fail("E-TYPE", line, "cannot migrate " + show(ts[0]) + " down to version " + str(to))
                lo, hi = to, v
            for step in range(lo, hi):
                if step not in self.lenses.get(S, {}):
                    self.fail("E-ORDER", line, "lens " + S + " " + str(step) + " -> " + str(step + 1) + " must be declared before this line")
            return ["up" if name == "migrate_up" else "down", S, v, to, cs[0]], ["schema", S, to]
        if name in SIGS:
            for ps, ret in SIGS[name]:
                b = {}
                if len(ps) == len(ts) and all(unify(p, t, b) for p, t in zip(ps, ts)):
                    if name in NEED_OPT and not is_opt(ts[0]):
                        self.fail("E-TYPE", line, name + " needs an optional value, found " + show(ts[0]))
                    r = subst(ret, b)
                    if is_opt(r) and is_opt(r[1]):
                        self.fail("E-NESTED-OPT", line, name + " on " + show(ts[0]) + " would give a nested optional")
                    return ["builtin", name, cs], r
            forms = " or ".join(name + "(" + ", ".join(show(subst(p, {"T": "T"})) for p in ps) + ")" for ps, _ in SIGS[name])
            self.fail("E-TYPE", line, "wrong arguments for " + name + ": got (" + ", ".join(map(show, ts)) + ")", expected=forms)
        if name in self.commands:
            self.fail("E-NAME", line, "`" + name + "` is a command; commands can only be called from scenarios")
        if name in ("up", "down"):
            self.fail("E-NAME", line, "up/down can only be called in lens examples",
                      hint="in other code use migrate_up(record) or migrate_down(record, version)")
        hint = "functions must be declared before the line that calls them; recursion is not allowed"
        if name in ALIASES:
            hint = "Nawa has no `" + name + "`; use " + ALIASES[name]
        self.fail("E-NAME", line, "unknown function `" + name + "`", hint=hint,
                  candidates=close(name, set(self.fns) | set(self.genes) | set(SIGS)))

    def tc_body(self, body, env, ret, what):
        env = dict(env)
        lets = []
        for n, ex, line in body["lets"]:
            self.bindable(n, env, line)
            c, t = self.tc(ex, env)
            env[n] = t
            lets.append([n, c])
        c, t = self.tc(body["ret"], env)
        self.need(ret, t, body["line"], "return value of " + what)
        return {"lets": lets, "ret": c}

    def new_callable(self, name, line):
        if name in CALL_RESERVED:
            self.fail("E-DUP", line, "`" + name + "` is a built-in name")
        if name in self.fns or name in self.genes or name in self.commands:
            self.fail("E-DUP", line, "`" + name + "` is already defined")

    def example(self, ex, line, fname, env_type=None):
        if not (ex[0] == "bin" and ex[2] == "==" and ex[3][0] == "call" and ex[3][2] == fname):
            self.fail("E-SYNTAX", line, "an example must look like: example " + fname + "(args) == expected")
        return ex[3], ex[4]

    # ----------------------------------------------------------- declarations
    def run(self):
        for d in self.decls:
            if d["kind"] == "schema":
                self.latest[d["name"]] = max(self.latest.get(d["name"], 0), d["version"])
        for d in self.decls:
            try:
                self.cover, self.where = False, d["kind"] + " " + str(d.get("name", d.get("title", "")))
                getattr(self, "c_" + d["kind"])(d)
            except Diag as x:
                self.diags.append(x.d)
        try:
            self.finish()
        except Diag as x:
            self.diags.append(x.d)

    def c_type(self, d):
        if d["name"] in self.types or d["name"] in self.latest:
            self.fail("E-DUP", d["line"], "type `" + d["name"] + "` is already defined")
        self.types[d["name"]] = self.field_list(d["fields"])

    def c_schema(self, d):
        S, v, line = d["name"], d["version"], d["line"]
        if S in self.types:
            self.fail("E-DUP", line, "`" + S + "` is already a plain type")
        have = self.schemas.setdefault(S, {})
        if v != len(have) + 1:
            self.fail("E-LENS-CHAIN", line, "schema " + S + ": versions must be declared in order 1, 2, 3, ...; expected "
                      + str(len(have) + 1) + ", found " + str(v))
        fields = self.field_list(d["fields"])
        entry = {"fields": fields, "checks": [], "line": line}
        have[v] = entry
        env = {n: t for n, t in fields}
        for ce in d["checks"]:
            c, t = self.tc(ce, dict(env))
            self.need("Bool", t, ce[1], "check")
            entry["checks"].append(c)
        h = sha(canon({"checks": entry["checks"], "fields": fields}))[:12]
        self.hashes["schema " + S + " " + str(v)] = h
        if d["sealed"] is not None and d["sealed"] != h:
            self.fail("E-SEALED", line, "schema " + S + " " + str(v) + " was sealed as " + d["sealed"] + " but now hashes to " + h,
                      hint="a released schema version must never change; add a new version and a lens instead")

    def c_lens(self, d):
        S, a, b, line = d["name"], d["from"], d["to"], d["line"]
        if S not in self.schemas or a not in self.schemas[S] or b not in self.schemas[S]:
            self.fail("E-ORDER", line, "lens " + S + " " + str(a) + " -> " + str(b) + ": both schema versions must be declared first")
        if b != a + 1:
            self.fail("E-LENS-CHAIN", line, "a lens connects consecutive versions (N -> N+1)")
        if a in self.lenses.setdefault(S, {}):
            self.fail("E-DUP", line, "lens " + S + " " + str(a) + " -> " + str(b) + " is already defined")
        if not d["why"]:
            self.fail("E-LENS", line, "a lens needs a `why \"...\"` line that says why the schema changed")
        if d["up"] is None or d["down"] is None:
            self.fail("E-LENS", line, "a lens needs both directions: `up(old)` and `down(new)`, each ending with `return`",
                      hint="data must be able to travel back to the old shape (rollback); declare losses with `down forgets f`")
        told, tnew = ["schema", S, a], ["schema", S, b]
        out = {"why": d["why"], "on_invalid": d["on_invalid"]}
        for which, src, dst in (("up", told, tnew), ("down", tnew, told)):
            self.cover, self.where = True, "lens " + S + " " + str(a) + "->" + str(b) + " " + which
            p = d[which]["param"]
            self.bindable(p, {}, d[which]["line"])
            out[which] = {"param": p, "body": self.tc_body(d[which]["body"], {p: src}, dst, which + "()")}
            names = [n for n, _ in self.fields_of(src)]
            for f in d[which + "_forgets"]:
                if f not in names:
                    self.fail("E-NAME", line, which + " forgets `" + f + "`: " + show(src) + " has no such field", candidates=names)
            out[which + "_forgets"] = sorted(set(d[which + "_forgets"]))
        self.cover = False
        self.lenses[S][a] = out
        self.lens_lines[(S, a)] = line
        seen = set()
        for ex, eline in d["examples"]:
            ok = ex[0] == "bin" and ex[2] == "==" and ex[3][0] == "call" and ex[3][2] in ("up", "down") and len(ex[3][3]) == 1
            if not ok:
                self.fail("E-SYNTAX", eline, "a lens example must look like: example up(OLD) == NEW  or  example down(NEW) == OLD")
            which = ex[3][2]
            src, dst = (told, tnew) if which == "up" else (tnew, told)
            ac, at = self.tc(ex[3][3][0], {})
            self.need(src, at, eline, "argument of " + which)
            rc, rtp = self.tc(ex[4], {})
            self.need(dst, rtp, eline, "expected value of " + which)
            node = ["up", S, a, b, ac] if which == "up" else ["down", S, b, a, ac]
            self.lens_examples.append({"line": eline, "lhs": node, "rhs": rc, "what": which, "S": S, "src": src, "dst": dst})
            seen.add(which)
        if not self.lax and seen != {"up", "down"}:
            self.fail("E-EXAMPLE-MISSING", line, "lens " + S + " " + str(a) + " -> " + str(b) + " needs at least one `example up(...) == ...` and one `example down(...) == ...`")
        h = sha(canon(out))[:12]
        self.hashes["lens " + S + " " + str(a) + "->" + str(b)] = h
        if d["sealed"] is not None and d["sealed"] != h:
            self.fail("E-SEALED", line, "this lens was sealed as " + d["sealed"] + " but now hashes to " + h,
                      hint="a released lens must never change")

    def sig(self, d):
        ps, seen = [], set()
        for n, t in d["params"]:
            if n in seen:
                self.fail("E-DUP", d["line"], "parameter `" + n + "` appears twice")
            seen.add(n)
            self.bindable(n, {}, d["line"])
            ps.append([n, self.rt(t, d["line"])])
        return ps, self.rt(d["ret"], d["line"])

    def c_fn(self, d):
        name, line = d["name"], d["line"]
        self.new_callable(name, line)
        ps, ret = self.sig(d)
        entry = {"params": ps, "ret": ret, "body": None}
        try:
            self.cover = True
            entry["body"] = self.tc_body(d["body"], {n: t for n, t in ps}, ret, name)
            self.cover = False
        finally:
            self.fns[name] = entry
        for ex, eline in d["examples"]:
            lhs, rhs = self.example(ex, eline, name)
            lc, lt = self.tc(lhs, {})
            rc, rtp = self.tc(rhs, {})
            self.need(lt, rtp, eline, "expected value of the example")
            self.fn_examples.append({"line": eline, "lhs": lc, "rhs": rc, "fn": name})
        if not d["examples"] and not self.lax:
            self.fail("E-EXAMPLE-MISSING", line, "fn " + name + " has no example",
                      hint="add at least one line `example " + name + "(args) == expected` before `end`")
        for title, lps, ex, lline in d["laws"]:
            env = {}
            for n, t in lps:
                self.bindable(n, env, lline)
                env[n] = self.rt(t, lline)
            c, t = self.tc(ex, env)
            self.need("Bool", t, lline, "law")
            self.laws.append({"line": lline, "title": title, "params": list(env.items()), "expr": c})

    def c_gene(self, d):
        name, line = d["name"], d["line"]
        self.new_callable(name, line)
        ps, ret = self.sig(d)
        if not d["why"]:
            self.fail("E-GENE", line, "a gene needs a `why \"...\"` line that says why it has alternative alleles")
        entry = {"params": ps, "ret": ret, "alleles": []}
        try:
            names = set()
            for a in d["alleles"]:
                if a["name"] in names:
                    self.fail("E-DUP", a["line"], "allele `" + a["name"] + "` appears twice")
                names.add(a["name"])
                self.cover, self.where = True, "gene " + name + " allele " + a["name"]
                entry["alleles"].append({"name": a["name"], "safe": a["safe"],
                                         "body": self.tc_body(a["body"], {n: t for n, t in ps}, ret, "allele " + a["name"])})
            self.cover = False
            if len(entry["alleles"]) < 2 or sum(a["safe"] for a in entry["alleles"]) != 1:
                self.fail("E-GENE", line, "a gene needs at least two alleles and exactly one marked `safe`",
                          hint="the safe allele is the simplest implementation; the first allele listed is the preferred one")
        finally:
            if len(entry["alleles"]) >= 2 and sum(a["safe"] for a in entry["alleles"]) == 1:
                self.genes[name] = entry

    def c_state(self, d):
        if self.have_state:
            self.fail("E-DUP", d["line"], "only one state block is allowed")
        self.have_state = True
        for n, t, ex, line in d["truth"]:
            self.bindable(n, self.statevars, line)
            rt = self.rt(t, line)
            shape_ok = not has_schema(rt) or (rt[0] in ("list", "map") and isinstance(rt[1], list) and rt[1][0] == "schema")
            if not shape_ok:
                self.fail("E-STATE", line, "truth `" + n + "`: schema records may appear only as List[Schema] or Map[Schema]",
                          hint="this lets a single bad record be quarantined without losing the rest")
            if has_schema(rt) and rt[1][2] != self.latest[rt[1][1]]:
                self.fail("E-STATE", line, "truth must hold the latest schema version; write `" + rt[1][1] + "` without @version")
            c, at = self.tc(ex, {})
            self.need(rt, at, line, "initial value of " + n)
            self.truth.append({"name": n, "type": rt, "init": c})
            self.statevars[n] = rt
        tenv = dict(self.statevars)
        for n, t, ex, line in d["derived"]:
            self.bindable(n, self.statevars, line)
            rt = self.rt(t, line)
            c, at = self.tc(ex, dict(tenv))
            self.need(rt, at, line, "rebuild expression of " + n)
            self.derived.append({"name": n, "type": rt, "rebuild": c})
            self.statevars[n] = rt

    def c_command(self, d):
        name, line = d["name"], d["line"]
        self.new_callable(name, line)
        ps, ret = self.sig(d)
        for e_ in d["errors"]:
            if e_ in RESERVED_ERRORS:
                self.fail("E-ERRORS", line, "`" + e_ + "` is a built-in error and cannot be declared")
        env = dict(self.statevars)
        for n, t in ps:
            self.bindable(n, env, line)
            env[n] = t
        self.cover, self.where = True, "command " + name
        steps, used, truth_names = [], set(), {t["name"] for t in self.truth}
        entry = {"params": ps, "ret": ret, "errors": list(d["errors"]), "steps": steps, "ok": None}
        self.commands[name] = entry
        for st in d["steps"]:
            if st[0] == "let":
                self.bindable(st[1], env, st[3])
                c, t = self.tc(st[2], env)
                env[st[1]] = t
                steps.append(["let", st[1], c])
            elif st[0] == "require":
                c, t = self.tc(st[1], env)
                self.need("Bool", t, st[3], "`require` condition")
                if st[2] not in d["errors"]:
                    self.fail("E-ERRORS", st[3], "error `" + st[2] + "` is not declared by this command",
                              hint="add it to the command header: ... -> Type errors " + ", ".join(d["errors"] + [st[2]]))
                used.add(st[2])
                steps.append(["require", self.branch(st[3], "require"), c, st[2]])
            else:
                if st[1] not in self.statevars:
                    self.fail("E-NAME", st[3], "`set` needs a state variable; `" + st[1] + "` is not one", candidates=list(self.statevars))
                c, t = self.tc(st[2], env)
                self.need(self.statevars[st[1]], t, st[3], "new value of " + st[1])
                steps.append(["set", st[1], c])
        c, t = self.tc(d["ok"], env)
        self.need(ret, t, d["okline"], "result of command " + name)
        entry["ok"] = c
        self.cover = False
        unused = [x for x in d["errors"] if x not in used]
        if unused:
            self.fail("E-ERRORS", line, "declared error(s) never raised by a `require`: " + ", ".join(unused))

    def c_scenario(self, d):
        steps = []
        for call, kind, exp, line in d["steps"]:
            if call[0] != "call" or call[2] not in self.commands:
                self.fail("E-SCENARIO", line, "a scenario line must call a command: name(args) => ok value | err name",
                          candidates=list(self.commands))
            cmd = self.commands[call[2]]
            if len(call[3]) != len(cmd["params"]):
                self.fail("E-ARITY", line, "command `" + call[2] + "` takes " + str(len(cmd["params"])) + " argument(s)")
            args = []
            for (pn, pt), a in zip(cmd["params"], call[3]):
                c, t = self.tc(a, {})
                self.need(pt, t, line, "argument `" + pn + "`")
                args.append([pn, c])
            if kind == "ok":
                c, t = self.tc(exp, {})
                self.need(cmd["ret"], t, line, "expected result of " + call[2])
                steps.append({"line": line, "cmd": call[2], "args": args, "ok": c})
            else:
                if exp not in cmd["errors"] and exp not in ("invalid_input", "resource_limit"):
                    self.fail("E-ERRORS", line, "command `" + call[2] + "` cannot fail with `" + exp + "`",
                              candidates=cmd["errors"] + ["invalid_input"])
                steps.append({"line": line, "cmd": call[2], "args": args, "err": exp})
        self.scenarios.append({"title": d["title"], "line": d["line"], "steps": steps})

    def c_expires(self, d):
        try:
            parse_date(d["date"])
        except Reject:
            self.fail("E-EXPIRES", d["line"], "bad date " + json.dumps(d["date"]) + "; write YYYY-MM-DD")
        if any(x["id"] == d["id"] for x in self.expires):
            self.fail("E-DUP", d["line"], "expires id `" + d["id"] + "` is used twice")
        self.expires.append({"date": d["date"], "desc": d["desc"], "id": d["id"], "line": d["line"]})

    def finish(self):
        for S, k in self.latest.items():
            for v in range(1, k):
                if v not in self.lenses.get(S, {}) and v in self.schemas.get(S, {}) and v + 1 in self.schemas.get(S, {}):
                    self.add("E-LENS-CHAIN", self.schemas[S][v + 1]["line"], "schema " + S + " has versions " + str(v) + " and "
                             + str(v + 1) + " but no `lens " + S + " " + str(v) + " -> " + str(v + 1) + "`",
                             hint="every schema change needs a lens with up() and down()")
        if not self.lax:
            used = {st["cmd"] for sc in self.scenarios for st in sc["steps"]}
            for name in self.commands:
                if name not in used:
                    self.add("E-SCENARIO-MISSING", 0, "command `" + name + "` is not used in any scenario",
                             hint="add a scenario block with a line: " + name + "(...) => ok <expected>")

    def genome(self):
        g = {"nawa": 0, "name": self.name,
             "types": {n: {"fields": fs} for n, fs in self.types.items()},
             "schemas": {S: {"latest": self.latest[S],
                             "versions": {str(v): {"fields": e["fields"], "checks": e["checks"]} for v, e in vs.items()},
                             "lenses": {str(v): l for v, l in self.lenses.get(S, {}).items()}}
                         for S, vs in self.schemas.items()},
             "fns": self.fns, "genes": self.genes,
             "state": {"truth": self.truth, "derived": self.derived},
             "commands": self.commands,
             "expires": [{"date": x["date"], "desc": x["desc"], "id": x["id"]} for x in self.expires]}
        g["hash"] = sha(canon(g))
        g["debug"] = {"branches": self.branches}
        return g


# ================================================================== generator
def dedupe(xs):
    seen, out = set(), []
    for x in xs:
        k = canon(x)
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


class Gen:
    """Adversarial value generator: boundary values plus every string literal of the program, combined."""

    def __init__(self, ck, vm, seed):
        self.ck, self.vm, self.rnd = ck, vm, random.Random(seed)
        strs = ["", "a"]
        for lit in dedupe(ck.lits):
            if 0 < len(lit) <= 6:
                strs += [lit, "a" + lit, lit + "b", "a" + lit + "b", lit + lit, "a" + lit + "b" + lit + "c"]
        strs += ["b", "ab", " ", "A", "z", "هاني", "\U0001F600", "！", "é", "0", "7", "-1", "a b", "x" * 40]
        self.strs = dedupe(strs)
        ints = [0, 1, -1, 2, 3, 7, 10, -10, 100, 2 ** 31, -(2 ** 31), 2 ** 63, 10 ** 20]
        for n in ck.ints:
            ints += [n - 1, n, n + 1]
        self.ints = dedupe(ints)
        self.memo = {}
        self.seeds = {}           # (schema, version) -> records taken from the author's examples

    def pool(self, t):
        if t == "Int":
            return self.ints
        if t == "Str":
            return self.strs
        if t == "Bool":
            return [True, False]
        if t[0] == "opt":
            return [None] + self.pool(t[1])
        if t[0] == "list":
            el = self.pool(t[1])
            out = [[]] + [[x] for x in el[:24]]
            out += [[el[i % len(el)], el[(i * 7 + 3) % len(el)]] for i in range(12)] + [[el[0], el[0]], el[:3]]
            return dedupe(out)
        if t[0] == "map":
            el = self.pool(t[1])
            return dedupe([{}] + [{self.strs[i % 8]: el[i % len(el)]} for i in range(8)] + [{"a": el[0], "b": el[-1]}])
        return dedupe([self.rand(t) for _ in range(6)])

    def rand(self, t):
        r = self.rnd
        if t == "Int":
            return r.choice(self.ints)
        if t == "Str":
            return r.choice(self.strs)
        if t == "Bool":
            return r.random() < 0.5
        if t[0] == "opt":
            return None if r.random() < 0.3 else self.rand(t[1])
        if t[0] == "list":
            return [self.rand(t[1]) for _ in range(r.choice([0, 0, 1, 1, 2, 3]))]
        if t[0] == "map":
            return {r.choice(self.strs[:8]): self.rand(t[1]) for _ in range(r.choice([0, 1, 2]))}
        if t[0] == "rec":
            return {n: self.rand(ft) for n, ft in self.ck.types[t[1]]}
        rec = self.valid_record(t[1], t[2])
        return rec if rec is not None else self.raw_record(t[1], t[2])

    def raw_record(self, S, v):
        return {n: self.rand(ft) for n, ft in self.ck.schemas[S][v]["fields"]}

    def valid_record(self, S, v, tries=200):
        for _ in range(tries):
            rec = self.raw_record(S, v)
            if self.vm.valid(S, v, rec) is None:
                return rec
        seeds = self.seeds.get((S, v), [])
        return dict(self.rnd.choice(seeds)) if seeds else None

    def records(self, S, v, n_random=300):
        """Many valid records of S@v: random ones, single-field sweeps and two-field sweeps over the pools."""
        if (S, v, n_random) in self.memo:
            return self.memo[(S, v, n_random)]
        fields = self.ck.schemas[S][v]["fields"]
        out = {}

        def add(rec):
            if rec is not None and self.vm.valid(S, v, rec) is None:
                out.setdefault(canon(rec), rec)

        bases = [dict(x) for x in self.seeds.get((S, v), [])]
        bases += [x for x in (self.valid_record(S, v) for _ in range(8)) if x is not None]
        for b in bases:
            add(b)
        for b in bases[:5]:
            for n, ft in fields:
                for val in self.pool(ft):
                    add(dict(b, **{n: val}))
        if bases:
            for i, (n1, t1) in enumerate(fields):
                for n2, t2 in fields[i + 1:]:
                    for a in self.pool(t1)[:9]:
                        for b2 in self.pool(t2)[:9]:
                            add(dict(bases[0], **{n1: a, n2: b2}))
        for _ in range(n_random):
            add(self.valid_record(S, v, tries=20))
        self.memo[(S, v, n_random)] = list(out.values())
        return self.memo[(S, v, n_random)]


# ============================================================ dynamic evidence
class Evidence:
    def __init__(self, ck, genome, opts):
        self.ck, self.g, self.opts = ck, genome, opts
        self.diags, self.stats = [], {}
        self.vm = VM(genome, check_mode=True)
        self.vm.cov = set()
        self.gen = Gen(ck, self.vm, opts["seed"])

    def add(self, code, line, msg, hint=None, **extra):
        self.diags.append(Diag(code, line, msg, hint, **extra).d)

    def run(self):
        for step in (self.examples, self.scenarios, self.coverage, self.laws, self.lenses, self.sequences, self.expiry):
            try:
                step()
            except AlleleMismatch as x:
                self.allele(x, None)
            except ResourceLimit:
                self.add("E-INTERNAL", 0, "resource limit hit while " + step.__name__)
            except Exception as x:
                import traceback
                self.add("E-INTERNAL", 0, "toolchain error in " + step.__name__ + ": " + repr(x), trace=traceback.format_exc().splitlines()[-3:])

    def allele(self, x, trace):
        d = x.detail
        self.add("E-ALLELE", 0, "gene `" + x.gene + "`: allele `" + d["allele"] + "` disagrees with the safe allele",
                 hint="all alleles of a gene must return exactly the same value for the same arguments",
                 args=json.loads(canon(d["args"])), got=json.loads(canon(d["got"])), safe=json.loads(canon(d["safe"])), trace=trace)

    def collect_seeds(self, t, value):
        if isinstance(t, list) and t[0] == "schema" and isinstance(value, dict):
            self.gen.seeds.setdefault((t[1], t[2]), []).append(value)

    def examples(self):
        n = 0
        for ex in self.ck.fn_examples + self.ck.lens_examples:
            n += 1
            try:
                got, want = self.vm.ev(ex["lhs"], {}), self.vm.ev(ex["rhs"], {})
            except ResourceLimit:
                self.add("E-EXAMPLE", ex["line"], "example hit a resource limit")
                continue
            if "src" in ex:
                self.collect_seeds(ex["src"], self.vm.ev(ex["lhs"][4], {}))
                self.collect_seeds(ex["dst"], want)
            if canon(got) != canon(want):
                self.add("E-EXAMPLE", ex["line"], "example failed: the code returns a different value than the example states",
                         hint="either the code or the example is wrong; they must agree",
                         actual=json.loads(canon(got)), expected=json.loads(canon(want)))
        self.stats["examples"] = n

    def scenarios(self):
        n = 0
        for sc in self.ck.scenarios:
            self.vm.reset()
            for st in sc["steps"]:
                n += 1
                args = {pn: self.vm.ev(c, {}) for pn, c in st["args"]}
                for (pn, pt), val in zip(self.g["commands"][st["cmd"]]["params"], args.values()):
                    self.collect_seeds(pt, val)
                reply = self.vm.run(st["cmd"], json.loads(canon(args)))
                want = {"ok": True, "result": self.vm.ev(st["ok"], {})} if "ok" in st else {"ok": False, "error": st["err"]}
                if canon(reply) != canon(want):
                    self.add("E-SCENARIO", st["line"], "scenario \"" + sc["title"] + "\": command `" + st["cmd"] + "` replied differently",
                             actual=json.loads(canon(reply)), expected=json.loads(canon(want)))
                    break
        self.stats["scenario_steps"] = n
        self.vm.reset()

    def coverage(self):
        req = self.g["debug"]["branches"]
        missing = 0
        names = {"if": ("then", "else"), "when": ("then (value present)", "else (none)"),
                 "?:": ("value present", "default used"), "require": ("condition true", "condition false (error raised)")}
        for b in req:
            for side in (True, False):
                if (b["id"], side) not in self.vm.cov:
                    missing += 1
                    if not self.opts["lax"]:
                        self.add("E-COVERAGE", b["line"], "the `" + b["kind"] + "` in " + b["in"] + " never takes its `"
                                 + names[b["kind"]][0 if side else 1] + "` side in any example or scenario",
                                 hint="add an example or scenario that reaches it; if it cannot be reached, restructure the code so the dead branch disappears")
        self.stats["branches"] = {"required_sides": 2 * len(req), "covered_sides": 2 * len(req) - missing}
        self.vm.cov = None

    def laws(self):
        cases = 0
        for law in self.ck.laws:
            pools = [(n, t) for n, t in law["params"]]
            tried, bad = 0, None
            combos = []
            for n, t in pools:
                combos.append(self.gen.pool(t))
            total = 1
            for c in combos:
                total *= len(c)
            picks = []
            if total <= 3000:
                def rec(i, cur):
                    if i == len(combos):
                        picks.append(list(cur))
                        return
                    for val in combos[i]:
                        rec(i + 1, cur + [val])
                rec(0, [])
            else:
                picks = [[self.gen.rnd.choice(c) for c in combos] for _ in range(3000)]
            for vals in picks:
                env = {n: v for (n, _), v in zip(pools, vals)}
                tried += 1
                try:
                    ok = self.vm.ev(law["expr"], dict(env))
                except ResourceLimit:
                    continue
                if not ok and (bad is None or len(canon(env)) < len(canon(bad))):
                    bad = env
            cases += tried
            if bad is not None:
                self.add("E-LAW", law["line"], "law \"" + law["title"] + "\" is false", counterexample=json.loads(canon(bad)))
        self.stats["law_cases"] = cases

    def lenses(self):
        out = {}
        for S, vs in self.ck.schemas.items():
            for v in sorted(vs):
                if v + 1 not in vs or v not in self.ck.lenses.get(S, {}):
                    continue
                L = self.ck.lenses[S][v]
                key = S + " " + str(v) + "->" + str(v + 1)
                olds, news = self.gen.records(S, v), self.gen.records(S, v + 1)
                st = {"old_records": len(olds), "new_records": len(news), "quarantine_on_upgrade": 0, "skipped": 0}
                out[key] = st
                line = self.ck.lens_lines.get((S, v), vs[v + 1]["line"])
                if not olds or not news:
                    self.add("E-GEN", line, "could not generate valid records for " + key + "; the laws cannot be tested",
                             hint="add lens examples whose records satisfy the checks; they are used as seeds")
                    continue
                ofields = [n for n, _ in vs[v]["fields"]]
                nfields = [n for n, _ in vs[v + 1]["fields"]]
                bad1, bad2, inv_up, inv_down = [], [], [], []
                changed = {f: False for f in L["up_forgets"]}
                changed2 = {f: False for f in L["down_forgets"]}
                for o in olds:
                    try:
                        n = self.vm.lens_up(S, o, v, v + 1)
                        o2 = self.vm.lens_down(S, n, v + 1, v)
                    except ResourceLimit:
                        st["skipped"] += 1
                        continue
                    if self.vm.valid(S, v + 1, n) is not None:
                        st["quarantine_on_upgrade"] += 1
                        inv_up.append({"old": o, "up(old)": n, "failed_check": self.vm.valid(S, v + 1, n) + 1})
                        continue
                    diff = [f for f in ofields if canon(o[f]) != canon(o2[f])]
                    for f in diff:
                        if f in changed:
                            changed[f] = True
                    diff = [f for f in diff if f not in L["up_forgets"]]
                    if diff:
                        bad1.append({"old": o, "up(old)": n, "down(up(old))": o2, "differs_in": diff})
                for n in news:
                    try:
                        o = self.vm.lens_down(S, n, v + 1, v)
                        n2 = self.vm.lens_up(S, o, v, v + 1)
                    except ResourceLimit:
                        st["skipped"] += 1
                        continue
                    if self.vm.valid(S, v, o) is not None:
                        inv_down.append({"new": n, "down(new)": o, "failed_check": self.vm.valid(S, v, o) + 1})
                        continue
                    diff = [f for f in nfields if canon(n[f]) != canon(n2[f])]
                    for f in diff:
                        if f in changed2:
                            changed2[f] = True
                    diff = [f for f in diff if f not in L["down_forgets"]]
                    if diff:
                        bad2.append({"new": n, "down(new)": o, "up(down(new))": n2, "differs_in": diff})

                def smallest(xs):
                    """Up to three counterexamples: one per set of differing fields, then other offending values."""
                    xs = sorted(xs, key=lambda x: len(canon(x)))
                    picked, sets, vals = [], set(), set()

                    def val(x):
                        src = x.get("new", x.get("old"))
                        return canon(src[x["differs_in"][0]]) if "differs_in" in x else canon(src)

                    for x in xs:
                        k = canon(x.get("differs_in", []))
                        if k not in sets:
                            sets.add(k)
                            vals.add(val(x))
                            picked.append(x)
                    for x in xs:
                        if len(picked) >= 3:
                            break
                        if val(x) not in vals:
                            vals.add(val(x))
                            picked.append(x)
                    return json.loads(canon(picked[:3]))

                if bad1:
                    self.add("E-LENS-ROUNDTRIP-OLD", line, key + ": " + str(len(bad1)) + " of " + str(len(olds)) + " valid old records do not survive upgrade then rollback: down(up(old)) != old",
                             hint="fix up()/down(), or tighten a check, or declare the loss with `up forgets <field>` if it is intended",
                             counterexamples=smallest(bad1))
                if bad2:
                    self.add("E-LENS-ROUNDTRIP-NEW", line, key + ": " + str(len(bad2)) + " of " + str(len(news)) + " valid new records do not survive rollback then upgrade: up(down(new)) != new",
                             hint="usually the new schema allows a value the old shape cannot represent: add a `check` to the new schema that forbids it, or fix up()/down(), or declare `down forgets <field>` if the loss is intended",
                             counterexamples=smallest(bad2))
                if inv_up and L["on_invalid"] != "quarantine":
                    self.add("E-LENS-INVALID", line, key + ": " + str(len(inv_up)) + " of " + str(len(olds)) + " valid old records violate the new schema's checks after up()",
                             hint="fix up(), relax the check, or add the line `on_invalid quarantine` to the lens so such records are set aside (kept, not deleted) at upgrade",
                             counterexamples=smallest(inv_up))
                if inv_down:
                    self.add("E-LENS-DOWN-INVALID", line, key + ": " + str(len(inv_down)) + " of " + str(len(news)) + " valid new records become invalid old records after down()",
                             hint="down() must always produce a record the old version accepts", counterexamples=smallest(inv_down))
                if not self.opts["lax"]:
                    for which, ch in (("up", changed), ("down", changed2)):
                        for f, was in ch.items():
                            if not was and not (bad1 or bad2):
                                self.add("E-FORGETS-UNNEEDED", line, key + ": `" + which + " forgets " + f + "` is declared but no tested record loses that field",
                                         hint="remove the declaration so the round-trip law also protects this field")
        self.stats["lens"] = out

    def gen_snapshot(self, old):
        """A snapshot whose schema records are at older versions (old=True) with a few malformed records mixed in."""
        g, r = self.g, self.gen.rnd
        vers = {S: (r.randint(1, max(1, d["latest"] - 1)) if old else d["latest"]) for S, d in g["schemas"].items()}
        truth = {}
        for t in g["state"]["truth"]:
            shape = self.vm.truth_shape(t["type"])
            if shape is None:
                truth[t["name"]] = self.gen.rand(t["type"])
                continue
            kind, S = shape
            recs = self.gen.records(S, vers[S], n_random=0)
            picks = [r.choice(recs) for _ in range(r.randint(0, 6))] if recs else []
            if r.random() < 0.3:
                picks.insert(r.randint(0, len(picks)), {"junk": 1})
            truth[t["name"]] = picks if kind == "list" else {self.gen.strs[i % len(self.gen.strs)]: p for i, p in enumerate(picks)}
        return {"nawa": 0, "genome": g["name"], "hash": "older-build", "schemas": vers, "truth": truth, "quarantine": []}

    def sequences(self):
        g, r = self.g, self.gen.rnd
        st = {"count": 0, "commands": 0, "aged": 0, "aged_loaded": 0, "aged_quarantined": 0, "derived_checks": 0,
              "snapshot_roundtrips": 0, "rejected_inputs": 0}
        self.stats["sequences"] = st
        cmds = list(g["commands"])
        has_old = any(d["latest"] > 1 for d in g["schemas"].values())
        used = {}
        failed = set()
        full_strs, full_ints = self.gen.strs, self.gen.ints
        for s in range(self.opts["sequences"]):
            vm = VM(g, check_mode=True)
            trace = []
            local = {}
            st["count"] += 1
            self.gen.strs, self.gen.ints = full_strs, full_ints
            if s % 3 == 1:        # a "small world": very few distinct values, so equal keys and collisions are frequent
                self.gen.strs = r.sample(full_strs, min(3, len(full_strs)))
                self.gen.ints = r.sample(full_ints, min(3, len(full_ints)))
                st["small_world"] = st.get("small_world", 0) + 1
            if has_old and s % 3 == 2:
                snap = self.gen_snapshot(True)
                rep = vm.handle({"cmd": "@load", "args": {"snapshot": json.loads(canon(snap))}})
                if not rep["ok"]:
                    self.add("E-INTERNAL", 0, "generated old snapshot was rejected", reply=rep)
                    continue
                st["aged"] += 1
                st["aged_loaded"] += rep["result"]["loaded"]
                st["aged_quarantined"] += rep["result"]["quarantined"]
                trace.append({"cmd": "@load", "schemas": snap["schemas"]})
                for t in g["state"]["truth"]:
                    self.harvest(local, t["type"], vm.state[t["name"]])
            for _ in range(12 + s % 12 if s % 3 == 1 else 1 + s % 10):
                if not cmds:
                    break
                name = r.choice(cmds)
                args = {}
                for pn, pt in g["commands"][name]["params"]:
                    key = canon(pt)
                    loc, x = local.get(key), r.random()
                    if loc and x < 0.30:                       # a value already present in this sequence or in the loaded state
                        args[pn] = r.choice(loc)
                    elif loc and has_schema_t(pt) and x < 0.50:  # a near-duplicate: one field of an earlier record changed
                        base = dict(r.choice(loc))
                        fn_, ft_ = r.choice(self.ck.schemas[pt[1]][pt[2]]["fields"])
                        base[fn_] = self.gen.rand(ft_)
                        args[pn] = base
                    elif key in used and x < 0.62 and s % 3 != 1:
                        args[pn] = r.choice(used[key])
                    elif has_schema_t(pt) and x < 0.70:
                        args[pn] = self.gen.raw_record(pt[1], pt[2])
                    else:
                        args[pn] = self.gen.rand(pt)
                    used.setdefault(key, []).append(args[pn])
                    self.harvest(local, pt, args[pn])
                step = {"cmd": name, "args": json.loads(canon(args))}
                trace.append(step)
                try:
                    reply = vm.run(name, step["args"])
                except AlleleMismatch as x:
                    if ("allele", x.gene) not in failed:
                        failed.add(("allele", x.gene))
                        self.allele(x, trace[-6:])
                    break
                st["commands"] += 1
                if reply == {"ok": False, "error": "invalid_input"}:
                    st["rejected_inputs"] += 1
                env = vm.truth_env()
                for d in g["state"]["derived"]:
                    st["derived_checks"] += 1
                    fresh = vm.ev(d["rebuild"], dict(env))
                    if canon(fresh) != canon(vm.state[d["name"]]) and ("derived", d["name"]) not in failed:
                        failed.add(("derived", d["name"]))
                        self.add("E-DERIVED", 0, "derived `" + d["name"] + "` differs from its rebuild expression after command `" + name + "`",
                                 hint="a command that sets truth must keep every derived value it also sets equal to the rebuild expression; simplest fix: do not `set` the derived variable at all, it is then rebuilt automatically",
                                 trace=trace[-6:], stored=json.loads(canon(vm.state[d["name"]])), rebuilt=json.loads(canon(fresh)))
                for t in g["state"]["truth"]:
                    shape = vm.truth_shape(t["type"])
                    if shape is None:
                        continue
                    vals = vm.state[t["name"]] if shape[0] == "list" else list(vm.state[t["name"]].values())
                    for rec in vals:
                        bad = vm.valid(shape[1], vm.latest[shape[1]], rec)
                        if bad is not None and ("truth", name) not in failed:
                            failed.add(("truth", name))
                            self.add("E-TRUTH-INVALID", 0, "command `" + name + "` stored a " + shape[1] + " record that violates check " + str(bad + 1) + " of the schema",
                                     hint="commands must only store records that satisfy the schema checks; add a `require` or fix the construction",
                                     trace=trace[-6:], record=json.loads(canon(rec)))
            self.vm.gene_checks += vm.gene_checks
            snap = vm.snapshot()
            vm2 = VM(g)
            rep = vm2.handle({"cmd": "@load", "args": {"snapshot": json.loads(canon(snap))}})
            st["snapshot_roundtrips"] += 1
            if (not rep["ok"] or canon(vm2.snapshot()) != canon(snap)) and "snap" not in failed and not any(k[0] == "truth" for k in failed):
                failed.add("snap")
                self.add("E-SNAPSHOT", 0, "state does not survive save and reload", trace=trace[-6:], reply=rep)
        self.gen.strs, self.gen.ints = full_strs, full_ints
        st["gene_calls_compared"] = self.vm.gene_checks

    def harvest(self, local, t, v):
        """Remember a value and all its parts by type, so later commands can ask about things that exist."""
        bucket = local.setdefault(canon(t), [])
        if len(bucket) < 400:
            bucket.append(v)
        if v is None or isinstance(t, str):
            return
        if t[0] == "opt":
            self.harvest(local, t[1], v)
        elif t[0] == "list" and isinstance(v, list):
            for x in v[:50]:
                self.harvest(local, t[1], x)
        elif t[0] == "map" and isinstance(v, dict):
            for k in list(v)[:50]:
                self.harvest(local, "Str", k)
                self.harvest(local, t[1], v[k])
        elif t[0] in ("rec", "schema") and isinstance(v, dict):
            fields = self.ck.types[t[1]] if t[0] == "rec" else self.ck.schemas[t[1]][t[2]]["fields"]
            for n, ft in fields:
                if n in v:
                    self.harvest(local, ft, v[n])

    def expiry(self):
        today, horizon = self.opts["today"], self.opts["horizon"]
        if today is None:
            return
        t0 = parse_date(today)
        soon = []
        for x in self.ck.expires:
            days = parse_date(x["date"]) - t0
            soon.append({"id": x["id"], "date": x["date"], "days_left": days})
            if days < 0:
                self.add("E-EXPIRED", x["line"], "`" + x["id"] + "` expired " + str(-days) + " days ago (" + x["date"] + ")",
                         hint="renew it and update the date before building a release")
            elif days <= horizon:
                self.add("E-EXPIRES-SOON", x["line"], "`" + x["id"] + "` expires in " + str(days) + " days (" + x["date"] + "), inside the " + str(horizon) + "-day horizon",
                         hint="renew it and update the date before building a release")
        self.stats["expires"] = soon


def has_schema_t(t):
    return isinstance(t, list) and t[0] == "schema"


# ============================================================ pin analysis
# "Is every rule of this program defended by evidence?"  The toolchain makes small deliberate changes to the
# compiled program and re-runs all evidence. A change that nothing notices marks a rule that no evidence pins.
PIN_SHIFT = {"ge": "gt", "gt": "ge", "le": "lt", "lt": "le"}
PIN_SWAP = {"eq": "ne", "ne": "eq", "and": "or", "or": "and"}
PIN_UNWRAP = ("sort", "reverse", "distinct", "ascii_lower", "ascii_upper", "trim", "nfc")
PIN_CAP = ("take", "drop")      # v0.2: a hidden cap or skip, e.g. take(append(xs, x), 100)
PIN_SYM = {"ge": ">=", "gt": ">", "le": "<=", "lt": "<", "eq": "==", "ne": "!="}


def render(e, depth=0):
    """Short readable form of an expression tree, used in messages only."""
    if not isinstance(e, list) or not e or depth > 5:
        return "..."
    k, R = e[0], (lambda x: render(x, depth + 1))
    if k == "var":
        return e[1]
    if k == "int":
        return str(e[1])
    if k == "str":
        return json.dumps(e[1], ensure_ascii=False)
    if k == "bool":
        return "true" if e[1] else "false"
    if k == "none":
        return "none"
    if k == "field":
        return R(e[1]) + "." + e[2]
    if k in PIN_SYM:
        return R(e[1]) + " " + PIN_SYM[k] + " " + R(e[2])
    if k in ("and", "or"):
        return R(e[1]) + " " + k + " " + R(e[2])
    if k == "not":
        return "not " + R(e[1])
    if k in ("builtin", "call", "gene"):
        return e[1] + "(" + ", ".join(R(a) for a in e[2]) + ")"
    if k == "elvis":
        return R(e[2]) + " ?: " + R(e[3])
    if k == "sort":
        return "sort " + e[1] + " in " + R(e[2]) + " by " + ", ".join(R(x) for x in e[3])
    return k + "(...)"


def pin_roots(g):
    """(where, path) for every expression root of the compiled program."""
    for S, d in g["schemas"].items():
        for i in range(len(d["versions"][str(d["latest"])]["checks"])):
            yield "schema " + S + " check " + str(i + 1), ["schemas", S, "versions", str(d["latest"]), "checks", i]
        for v, l in d["lenses"].items():
            for way in ("up", "down"):
                yield "lens " + S + " " + v + "->" + str(int(v) + 1) + " " + way, ["schemas", S, "lenses", v, way, "body"]
    for n in g["fns"]:
        yield "fn " + n, ["fns", n, "body"]
    for n, d in g["genes"].items():
        for i, a in enumerate(d["alleles"]):
            yield "gene " + n + " allele " + a["name"], ["genes", n, "alleles", i, "body"]
    for i, d in enumerate(g["state"]["derived"]):
        yield "derived " + d["name"], ["state", "derived", i, "rebuild"]
    for n, c in g["commands"].items():
        for i in range(len(c["steps"])):
            yield "command " + n, ["commands", n, "steps", i, 2]
        yield "command " + n, ["commands", n, "ok"]


def pin_get(g, path):
    for k in path:
        g = g[k]
    return g


def pin_sites(node, path):
    """Yield (path, new_node, change, hint) for every small change we know how to make inside `node`."""
    if isinstance(node, dict):
        for k in node:
            yield from pin_sites(node[k], path + [k])
        return
    if not isinstance(node, list):
        return
    k = node[0] if node and isinstance(node[0], str) else None
    two = len(node) == 3 and isinstance(node[1], list) and isinstance(node[2], list)
    if k in PIN_SHIFT and two:
        yield (path, [PIN_SHIFT[k], node[1], node[2]], "`" + render(node) + "` changed to `" + render([PIN_SHIFT[k], node[1], node[2]]) + "`",
               "add an example or scenario exactly at this boundary")
    if k in PIN_SWAP and two:
        yield (path, [PIN_SWAP[k], node[1], node[2]], "`" + render(node) + "` changed to `" + render([PIN_SWAP[k], node[1], node[2]]) + "`",
               "add an example or scenario in which the two readings give different results")
    if k == "not" and len(node) == 2 and isinstance(node[1], list):
        yield (path, node[1], "`not` removed from `" + render(node) + "`", "add an example or scenario in which this condition matters")
    if k == "sort" and len(node) == 4 and isinstance(node[3], list) and len(node[3]) > 1:
        for i in range(len(node[3])):
            yield (path, ["sort", node[1], node[2], node[3][:i] + node[3][i + 1:]], "sort key `" + render(node[3][i]) + "` dropped",
                   "add a scenario with two items that are equal on the other keys and differ on this one")
    if k == "builtin" and len(node) == 3 and node[1] in PIN_CAP and isinstance(node[2], list) and len(node[2]) == 2:
        yield (path, node[2][0], "`" + node[1] + "(..., " + render(node[2][1]) + ")` removed around `" + render(node[2][0]) + "`",
               "add a scenario that reaches the limit, so the cap or skip is shown")
    if k == "builtin" and len(node) == 3 and node[1] in PIN_UNWRAP and isinstance(node[2], list) and len(node[2]) == 1:
        yield (path, node[2][0], "`" + node[1] + "(...)` removed around `" + render(node[2][0]) + "`",
               "add evidence whose input is not already in that form (unsorted, repeated, upper case or padded)")
    for i, child in enumerate(node):
        if isinstance(child, (list, dict)):
            yield from pin_sites(child, path + [i])


def pin_branch_ids(node, out):
    if isinstance(node, dict):
        for v in node.values():
            pin_branch_ids(v, out)
    elif isinstance(node, list):
        if len(node) > 2 and node[0] in ("if", "when", "elvis") and isinstance(node[1], int):
            out.add(node[1])
        for v in node:
            pin_branch_ids(v, out)
    return out


def pin_analysis(ck, genome, opts):
    import copy
    variants = []
    for where, path in pin_roots(genome):
        if where.startswith("schema "):
            S, i = path[1], path[-1]
            variants.append((where, path[:-1], None, i, "check `" + render(pin_get(genome, path)) + "` removed",
                             "add a scenario in which a record that breaks this check is refused (`=> err invalid_input`)"))
        for p, new, change, hint in pin_sites(pin_get(genome, path), path):
            variants.append((where, p, new, None, change, hint))
    for n, c in genome["commands"].items():
        t, okp = c["ret"], ["commands", n, "ok"]
        if isinstance(t, list) and t[0] == "list":
            variants.append(("command " + n, okp, ["builtin", "reverse", [c["ok"]]], None, "result list reversed",
                             "add a scenario whose expected result has two or more items, so their order is shown"))
        elif t == "Int":
            variants.append(("command " + n, okp, ["add", c["ok"], ["int", "1"]], None, "result increased by 1", "add a scenario that states the result of this command"))
        elif t == "Bool":
            variants.append(("command " + n, okp, ["not", c["ok"]], None, "result negated", "add a scenario that states the result of this command"))
        elif t == "Str":
            variants.append(("command " + n, okp, ["cat", c["ok"], ["str", "x"]], None, "result text extended", "add a scenario that states the result of this command"))
    unpinned, noticed, by = [], 0, {}
    for where, path, new, drop, change, hint in variants:
        g2 = copy.deepcopy(genome)
        parent = pin_get(g2, path[:-1]) if drop is None else pin_get(g2, path)
        if drop is None:
            gone = pin_branch_ids(parent[path[-1]], set()) - pin_branch_ids(new, set())
            parent[path[-1]] = new
        else:
            gone = pin_branch_ids(parent[drop], set())
            del parent[drop]
        if gone:       # code that was removed cannot be asked for coverage, exactly as if the author had deleted it
            g2["debug"]["branches"] = [b for b in g2["debug"]["branches"] if b["id"] not in gone]
        ev = Evidence(ck, g2, dict(opts, today=None))
        ev.run()
        if ev.diags:
            noticed += 1
            for c in dedupe([d["code"] for d in ev.diags]):
                by[c] = by.get(c, 0) + 1
        else:
            unpinned.append({"code": "W-UNPINNED", "in": where, "change": change, "msg": "no evidence notices this change in " + where + ": " + change, "hint": hint})
    return {"variants": len(variants), "noticed": noticed, "noticed_by": by, "unpinned": unpinned}


# ======================================================================== CLI
def check_source(src, opts):
    report = {"ok": False, "diagnostics": [], "stats": {}, "hashes": {}}
    try:
        toks = lex(src)
    except Diag as d:
        report["diagnostics"].append(d.d)
        return report, None
    p = Parser(toks)
    name, decls = p.program()
    report["diagnostics"] += p.errors
    ck = Checker(name, decls, lax=opts["lax"])
    ck.run()
    report["diagnostics"] += ck.diags
    report["hashes"] = dict(ck.hashes)
    if report["diagnostics"]:
        return report, None
    genome = ck.genome()
    report["hashes"]["genome"] = genome["hash"]
    ev = Evidence(ck, genome, opts)
    ev.run()
    report["diagnostics"] += ev.diags
    report["stats"] = ev.stats
    report["ok"] = not report["diagnostics"]
    if report["ok"] and opts.get("pin"):
        report["pin"] = pin_analysis(ck, genome, opts)
    return report, genome


def main(argv):
    if len(argv) >= 3 and argv[1] == "run":          # nawa.py run genome.json [options]: start the executor
        import ribosome
        return ribosome.main(argv[1:])
    if len(argv) < 3 or argv[1] != "check":
        sys.exit(__doc__)
    opts = {"out": None, "today": None, "horizon": 365, "lax": False, "seed": 20261201, "sequences": 150}
    i = 3
    while i < len(argv):
        a = argv[i]
        if a == "--lax":
            opts["lax"] = True
            i += 1
        elif a == "--pin":
            opts["pin"] = True
            i += 1
        elif a in ("--out", "--today") and i + 1 < len(argv):
            opts[a[2:]] = argv[i + 1]
            i += 2
        elif a in ("--horizon", "--seed", "--sequences") and i + 1 < len(argv):
            opts[a[2:]] = int(argv[i + 1])
            i += 2
        else:
            sys.exit("unknown option " + a)
    try:
        src = open(argv[2], encoding="utf-8").read()
    except UnicodeDecodeError:
        print(json.dumps({"ok": False, "diagnostics": [{"code": "E-SYNTAX", "line": 0, "msg": "file is not valid UTF-8"}]}))
        sys.exit(1)
    report, genome = check_source(src, opts)
    if genome is not None and report["ok"] and opts["out"]:
        with open(opts["out"], "w", encoding="utf-8") as f:
            f.write(canon(genome))
    print(json.dumps(report, ensure_ascii=False, indent=1))
    sys.exit(0 if report["ok"] else 1)


if __name__ == "__main__":
    main(sys.argv)
