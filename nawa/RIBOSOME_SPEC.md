# Nawa ribosome v0: implementation specification

A *ribosome* is the small interpreter that executes a compiled Nawa genome on one platform.
Porting an app to a new platform means writing this interpreter once; every genome then runs
unchanged. This document is the complete contract. Two ribosomes that follow it must produce
byte-identical output for the same genome and the same input lines.

## 1. Command line and I/O

    <ribosome> GENOME.json [--shadow N] [--drift utf16_sort]

Read stdin as raw bytes, line by line (lines end with LF). For each line write exactly one reply
line to stdout (UTF-8, LF) and flush, except: a line that contains only the bytes 0x20, 0x09, 0x0A, 0x0B, 0x0C,
0x0D (or nothing) produces no reply. A lone CR (0x0D) is NOT a line break. `--shadow` defaults to 1. Both options are described in section 9.

## 2. Values and fixed limits

| Type in genome | Run-time value |
| --- | --- |
| `"Int"` | integer of arbitrary size, kept exact |
| `"Str"` | sequence of Unicode scalar values (code points; never lone surrogates). All lengths, indexes and ordering are by code point, never UTF-16 units or bytes |
| `"Bool"` | true / false |
| `["opt", T]` | a T value or none (JSON null) |
| `["list", T]` | ordered list |
| `["map", T]` | map from Str keys to T; has no order of its own |
| `["rec", Name]` | record with the fields of `genome.types[Name].fields` |
| `["schema", S, v]` | record with the fields of `genome.schemas[S].versions[str(v)].fields` |

Limits. `ResourceLimit` is raised when: an Int result has magnitude >= 2^4096; a Str would
exceed 1,000,000 code points; a List would exceed 1,000,000 elements; a Map would exceed
1,000,000 keys. The places that must check are named below. `ResourceLimit` aborts the current
command (section 8).

Equality of two values is deep: equal iff their canonical JSON texts (section 3) are equal.

## 3. Canonical JSON (all output)

No whitespace. `null`, `true`, `false`. Int as decimal digits with optional leading `-`, no
exponent, exact for any size. Str in double quotes with exactly these escapes: `\"` `\\` `\b` `\f`
`\n` `\r` `\t`, other code points below U+0020 as `\u00xx` (lowercase hex), everything else as raw
UTF-8. List `[a,b]`. Map and record `{"k":v,...}` with keys sorted ascending by code point.

## 4. Genome file

Canonical JSON object. Ignore the key `debug`. Other keys:

- `name` (Str), `hash` (Str), `nawa` (0).
- `types`: `{Name: {"fields": [[fieldName, Type], ...]}}`.
- `schemas`: `{S: {"latest": k, "versions": {"1": {"fields": [...], "checks": [Expr, ...]}, ...},
  "lenses": {"1": Lens, ...}}}`. `lenses["v"]` connects version v and v+1:
  `{"up": {"param": name, "body": Body}, "down": {"param": name, "body": Body}, ...}` (ignore the
  other lens keys).
- `fns`: `{name: {"params": [[name, Type], ...], "ret": Type, "body": Body}}`.
- `genes`: `{name: {"params": [...], "ret": Type, "alleles": [{"name": n, "safe": bool, "body": Body}, ...]}}`.
- `state`: `{"truth": [{"name": n, "type": Type, "init": Expr}, ...], "derived": [{"name": n, "type": Type, "rebuild": Expr}, ...]}`.
- `commands`: `{name: {"params": [...], "ret": Type, "errors": [...], "steps": [Step, ...], "ok": Expr}}`.
- `expires`: `[{"date": "YYYY-MM-DD", "desc": Str, "id": Str}, ...]`.

`Body` = `{"lets": [[name, Expr], ...], "ret": Expr}`: evaluate each let in order, binding the name
in the environment, then the value of `ret`.

`Step` = `["let", name, Expr]` | `["set", stateVar, Expr]` | `["require", id, Expr, errorName]`.

## 5. Expressions

An Expr is a JSON array; element 0 is the node kind. Evaluation is eager, left to right, in an
environment (name -> value). `id` fields are for tooling; ignore them.

| Node | Meaning |
| --- | --- |
| `["int", "123"]` | Int literal (decimal text, may start with `-`) |
| `["str", s]`, `["bool", b]`, `["none"]` | literals |
| `["var", name]` | value bound to name |
| `["field", e, f]` | field f of record e |
| `["rec", Type, {f: Expr, ...}]` | new record |
| `["with", e, {f: Expr, ...}]` | copy of record e with those fields replaced |
| `["list", [Expr, ...]]` | new list |
| `["if", id, c, a, b]` | a if c else b (only the chosen branch is evaluated) |
| `["when", id, e, name, a, b]` | if e is not none: a with name bound to e's value; else b |
| `["elvis", id, a, b]` | a if it is not none, else b (b evaluated only then) |
| `["and", a, b]`, `["or", a, b]` | short-circuit; `["not", a]` |
| `["eq", a, b]`, `["ne", a, b]` | deep equality |
| `["lt"|"le"|"gt"|"ge", a, b]` | two Int (numeric) or two Str (code point order) |
| `["add"|"sub"|"mul", a, b]` | Int arithmetic; ResourceLimit on overflow. `["neg", a]` |
| `["cat", a, b]` | concatenation of two Str or two List; ResourceLimit if the result is too long |
| `["for", x, xs, cond, y]` | list of y for each element x of xs for which cond is true (`cond` may be JSON null = always) |
| `["any"|"all"|"count"|"find", x, xs, cond]` | any: true if some element satisfies cond; all: true if every element does; count: Int; find: first satisfying element or none |
| `["fold", acc, init, x, xs, body]` | a = init; for each element: bind x and acc (= a), a = body; result a |
| `["sort", x, xs, [key, ...]]` | stable sort of xs ascending by the list of keys (each key Int or Str, compared in order) |
| `["call", fn, [args]]` | user function: evaluate args, run its Body in a NEW environment holding only its parameters |
| `["gene", name, [args]]` | gene call (section 9) |
| `["builtin", name, [args]]` | section 6 |
| `["up", S, from, to, e]` | apply lenses `from`, `from+1`, ..., `to-1` in the up direction to record e (none if from = to). Applying one direction: run its Body with `param` bound to the record |
| `["down", S, from, to, e]` | apply lenses `from-1`, `from-2`, ..., `to` in the down direction |

Names bound by `when`, `for`, quantifiers, `fold` and `sort` are visible only inside that node.

## 6. Built-ins

Str (positions are code points): `len(s)`; `contains(s, sub)` (true for empty sub);
`index_of(s, sub)`: index of the first occurrence or none (0 for empty sub);
`slice(s, i, j)`: clamp i and j into [0, len], result is the code points i..j-1 (empty if i >= j);
`starts_with(s, p)`; `ends_with(s, p)`;
`split(s, sep)`: if sep is empty the result is `[s]`; otherwise split at every non-overlapping
occurrence scanning left to right (`split("", ",")` = `[""]`, `split("a,,b", ",")` = `["a","","b"]`);
ResourceLimit if the result exceeds the List limit;
`join(xs, sep)`: ResourceLimit if the result would exceed the Str limit;
`trim(s)`: remove leading and trailing U+0020, U+0009, U+000A, U+000D only;
`ascii_lower(s)` / `ascii_upper(s)`: change only A-Z / a-z, leave every other code point alone;
`chars(s)`: list of one-code-point strings; `codes(s)`: list of code point numbers;
`code(s)`: first code point number or none; `from_code(n)`: one-code-point string, or none unless
0 <= n <= 0x10FFFF and n is not in 0xD800..0xDFFF; `to_str(n)`: decimal text;
`parse_int(s)`: the integer if s has at most 1200 code points and matches `-?[0-9]+` (ASCII digits
only; leading zeros allowed; no `+`, spaces or underscores), else none;
`cmp(a, b)`: -1, 0 or 1 for two Int or two Str.

Int: `div(a, b)`: floor(a / b), none if b = 0; `mod(a, b)`: a - b * floor(a / b), none if b = 0
(so `div(-7, 2)` = -4 and `mod(-7, 2)` = 1); `min`, `max`, `abs`; `sum(xs)`: the exact total; ResourceLimit only when the total itself is out of range (partial sums are not results).

Optional: `some(x)` = x; `is_some(x)`; `is_none(x)`.

List: `len`; `append(xs, x)` (ResourceLimit if too long); `get(xs, i)`: element or none when i is
out of range or negative; `first`, `last` (none when empty); `take(xs, n)`: first clamp(n, 0, len)
elements; `drop(xs, n)`: the rest; `reverse`; `sort(xs)`: ascending, Int numeric or Str by code
point, stable; `distinct(xs)`: keep first occurrences (deep equality); `contains(xs, x)` (deep).
`len` and `contains` dispatch on the run-time value (Str, List or Map).

Map: `map_empty()`; `map_get(m, k)`: value or none; `map_put(m, k, v)`: new map (ResourceLimit if
too many keys); `map_del(m, k)`: new map (no change if absent); `map_has(m, k)`; `map_keys(m)`:
keys ascending by code point; `map_values(m)`: values in that key order; `len(m)`.

All values are immutable: operations return new values.

## 7. Messages

A line is a valid message when ALL of this holds, otherwise the reply is
`{"error":"invalid_message","ok":false}`:
1. it is valid UTF-8 and strict JSON (no NaN/Infinity, no byte-order mark);
2. every number token matches `-?(0|[1-9][0-9]*)` (no fraction, no exponent); integers of any
   size are valid here and must be kept exact;
3. no string or object key contains a lone surrogate (e.g. from `"\ud800"`);
4. no value is nested deeper than 64 (the top-level value has depth 0; elements of an array and
   members of an object are one deeper than their container);
5. the top-level value is an object with a string `cmd`, optionally `args` which must be an object
   (absent = `{}`), and no other keys.
6. no object, at any depth, has the same key twice (v0.1; in v0 the last one won, which let two parsers
   read one text differently).

Typed decoding `decode(Type, json)` (used for arguments and snapshots) fails unless: Int is a JSON
integer with magnitude < 2^4096; Str is a string of at most 1,000,000 code points; Bool is a
boolean; opt is null or a valid inner value; list is an array (<= 1,000,000 elements) of valid
elements; map is an object (<= 1,000,000 keys) of valid values; rec/schema is an object with
EXACTLY the declared field names, each valid. For a schema record, unless stated otherwise, all
`checks` of that version must then evaluate to true with the record's fields as the environment
(a check that raises ResourceLimit counts as false).

## 8. Commands

State = one value per truth and derived variable. Initial state: each truth variable = its `init`
evaluated in an empty environment; then each derived variable = its `rebuild` evaluated in an
environment holding the truth variables only.

If `cmd` starts with `@` see section 10. Otherwise:
1. Unknown command name: `{"error":"unknown_command","ok":false}`.
2. `args` must have exactly the parameter names; decode each by its type. Any failure:
   `{"error":"invalid_input","ok":false}`.
3. Environment = all state variables + parameters. Run the steps in order:
   - let: bind.
   - set: evaluate, bind the new value, remember it as pending. If the variable is a truth variable:
     immediately re-evaluate the `rebuild` of every derived variable that this command has not
     itself `set` earlier (environment = current truth values only), bind and remember those too.
   - require: if the expression is false, reply `{"error":"<errorName>","ok":false}` and discard
     everything pending.
4. Evaluate `ok`. Commit the pending values to the state. Reply `{"ok":true,"result":<value>}`.
5. If ResourceLimit is raised anywhere in steps 3-4: reply `{"error":"resource_limit","ok":false}`
   and commit nothing.

## 9. Genes

Per gene the ribosome keeps: the active allele (initially the FIRST allele listed), a call counter
(initially 0) and it appends to a global event list. `safe` = the allele with `"safe": true`.
On each call: counter += 1. Run the active allele's Body in a new environment of the parameters.
If active != safe, N = `--shadow` value, N > 0 and counter mod N = 0: also run the safe allele; if
the two results differ (deep equality): append the event
`{"call": counter, "from": active, "gene": name, "kind": "allele_switch", "reason": "mismatch", "to": safe}`,
make safe the active allele from now on, and return the SAFE result. Otherwise return the active
allele's result. Gene state is not rolled back when a command fails.

`--drift utf16_sort` simulates a platform whose sort changed: the built-in `sort` on strings and
the Str keys of a `sort` node compare by UTF-16 code units instead of code points. Nothing else changes.

## 10. Host commands

Arguments must be exactly as listed, otherwise `invalid_input`. Unknown `@name`: `unknown_command`.

- `@reset` `{}`: afterwards the executor is indistinguishable from a freshly started one: quarantine = [],
  events = [], every gene back to its first allele with counter 0, and THEN the initial state is evaluated
  again exactly as at start-up (gene calls made by that evaluation count, and may switch an allele and leave
  an event). Result null.
- `@snapshot` `{}`: result
  `{"expression": {gene: activeAllele}, "genome": name, "hash": hash, "nawa": 0, "quarantine": [...], "schemas": {S: latest}, "truth": {var: value}}`.
- `@status` `{"today": "YYYY-MM-DD"}`: the date must match `[0-9]{4}-[0-9]{2}-[0-9]{2}` and be a real
  calendar date with year 0001..9999. Result
  `{"events": [...], "expires": [{"date", "days", "id"} sorted by date then id], "expression": {...}, "genome": name, "hash": hash, "next_expiry_days": smallest days or null, "quarantined": count, "schemas": {S: latest}}`
  where days = (entry date - today) in days of the proleptic Gregorian calendar (may be negative).
- `@verify` `{}`: for each derived variable in declaration order, evaluate `rebuild` over the
  current truth; if it differs from the stored value: store the fresh value and append the event
  `{"kind": "derived_healed", "name": var}`. Result `{"healed": [names in declaration order]}`.
- `@corrupt_derived` `{"name": derivedVar, "value": json}`: test hook. Decode value by the
  variable's type and overwrite the stored derived value. Result null.
- `@load` `{"snapshot": X}`: replace the state with saved data, migrating old schema versions.
  Checks, in this order; the first failure decides the reply and nothing changes:
  1. X is an object, `X.nawa` is the integer 0, `X.genome` equals the genome name; `X.schemas` and
     `X.truth` are objects; `X.quarantine` is a list (absent = []). Else `invalid_input`.
     Other keys of X are ignored, except `hash` and `expression` (step 6).
  2. For every schema S of the genome, ascending by name: V[S] = `X.schemas[S]` if present, else
     latest. Not an integer or < 1: `invalid_input`. Greater than latest:
     `{"error":"snapshot_from_future","ok":false}`.
  3. The keys of `X.truth` must be exactly the truth variable names, else `invalid_input`.
  4. For each truth variable in declaration order:
     - type `["list", ["schema", S, _]]`: the value must be an array of at most 1,000,000 elements (else `invalid_input`); migrate
       each element in order. type `["map", ["schema", S, _]]`: must be an object; migrate each
       value, keys ascending by code point. Any other type: `decode` it, failure = `invalid_input`.
     - Migrating one raw element at version V[S]: (a) decode it as `["schema", S, V[S]]` WITHOUT
       running checks; failure -> quarantine with reason `"malformed"`. (b) apply `up` from V[S] to
       latest; ResourceLimit -> reason `"resource"`. (c) run the latest version's checks; any false
       -> reason `"check"`. Otherwise the migrated record is kept (list: appended in order; map:
       under its key).
     - A quarantine entry is
       `{"key": mapKey or null, "reason": r, "record": <the raw element unchanged>, "schema": S, "var": truthVar, "version": V[S]}`.
  5. Then every entry of `X.quarantine`, in order, is retried. An entry must be an object with exactly
     the keys key, reason, record, schema, var, version, where var is a truth variable holding
     records of that schema, version is an integer in 1..latest, key is a string or null and reason
     a string; otherwise `invalid_input`. Migrate `record` from `version` as in step 4. If it now
     succeeds: for a list variable append it to the end; for a map variable insert it under `key`
     unless key is null or already present, in which case the entry is kept with reason
     `"conflict"`. If it still fails the entry is kept unchanged. New quarantine = entries created
     in step 4 followed by the kept old entries.
  6. Derived variables are rebuilt. Events = []. All gene counters = 0. Active alleles: if
     `X.hash` equals the genome hash and `X.expression` is an object, each gene uses
     `X.expression[gene]` when that is the name of one of its alleles; in every other case the first allele.
  Result `{"loaded": number of records kept in step 4, "quarantined": size of the new quarantine, "restored": number re-admitted in step 5}`.
  ResourceLimit during steps 5-6: `resource_limit`.

## 11. Conformance suite

Each suite is three files: `NAME.genome.json`, `NAME.in.jsonl`, `NAME.out.jsonl`, optionally
`NAME.flags` (extra command-line options on one line). Run the ribosome on the genome with those
flags, feed `NAME.in.jsonl` to stdin: stdout must equal `NAME.out.jsonl` byte for byte.
`./run_conformance.sh "<command that starts your ribosome>"` does this for every suite and prints
the first differing line of each failing suite.

## 13. Decisions added in v0.1 (every point below was listed as unsettled by the first independent port)

The first independent port (JavaScript, written from v0 of this file) passed the public suite on its first
logged run, and its author listed 33 places where the text did not decide. A probe of those places found two
real differences from the reference; both are now decided above (rule 6, `sum`). The rest:

- Rules 2 to 4 and 6 of section 7 apply to the whole text of the line.
- Depth counts scalars too: a number at depth 65 is `invalid_message`; at depth 64 it is fine.
- Bytes 0x0B and 0x0C count as blank only when the whole line is blank. Next to a message they make it
  `invalid_message`, because strict JSON allows only 0x20, 0x09, 0x0A, 0x0D around a value.
- Bytes after the last LF form one more line.
- Record fields (`rec`, `with`) are evaluated in the order of the keys in the genome file (code point order).
- `@load` retries quarantine entries one by one in order; the first failure decides the reply.
- A quarantine entry for a list variable must have `key` null, and one for a map variable must have a string
  `key`; otherwise `invalid_input`.
- Wherever a small integer is expected (envelope number, schema version, quarantine version) any JSON integer
  below 2^4096 in magnitude is read exactly and then compared; larger ones are `invalid_message` by rule 2.
- The two text patterns (`-?[0-9]+` for `parse_int`, `YYYY-MM-DD` for dates) must match the whole string, with
  ASCII digits only; a trailing line feed or any other digit script does not match.
- `any` stops at the first true condition, `all` at the first false one, `find` at the first match; `count`
  and `for` visit every element; `and` and `or` do not evaluate their right side when the left side decides.
  This is observable (a later element may raise ResourceLimit or call a gene), so it is part of the contract.
- `fold` evaluates its initial value, then its list. `sort ... by` evaluates the keys once per element, elements
  in list order, keys left to right.
- A ResourceLimit raised inside any allele, active or shadow, aborts the command. The call counter stays
  incremented, no switch happens and no event is recorded.
- The number of a gene call is the counter value right after its own increment, also when the body calls
  genes again. Arguments are evaluated before the increment.
- Gene calls made while computing initial or derived state count like any other call. `@reset` clears gene
  state, events and quarantine first and then evaluates the initial state. `@load` follows the order of the
  steps in section 10 literally; gene effects of a failed `@load` are not rolled back.
- Precondition: the executor runs genomes produced by the checker. Such genomes are well typed, never shadow
  a name, have exactly one safe allele per gene, valid dates and Int literals in range. Behaviour on any other
  genome is undefined; an executor should refuse to start when it notices one.

## 14. Built-ins added in v0.2

- `sha256(s)`: SHA-256 of the UTF-8 encoding of `s`, as 64 lower-case hex digits.
- `nfc(s)`: Unicode Normalization Form C of `s`; ResourceLimit when the result is longer than 1,000,000 code
  points. The Unicode version is the host's; an executor must state it in its documentation.

