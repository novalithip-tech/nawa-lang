# Nawa v0: language reference for AI authors

Nawa is a small language for the *core logic* of an app: its data, how the data changes between
versions, and its commands. It is written by an AI model and checked by a machine. You have never
seen this language in training, so this file is the whole truth. If something is not written here,
it does not exist.

Work loop: write `app.nawa`, run `python3 tools/nawa.pyz check app.nawa`, read the JSON report, fix
every diagnostic, repeat until `"ok": true`. The checker reports all problems it can find in one pass.
Each diagnostic has `code`, `line`, `msg` and often `hint`, `candidates` or a `counterexample`.

## 1. What makes Nawa different (read this first)

1. **Total and pure.** No loops, no recursion, no null, no exceptions, no clock, no randomness, no
   I/O. Every expression finishes and has a value. Iteration exists only over finite lists.
2. **Closed world.** Only the names in this file exist. Anything else is `E-NAME`.
3. **Two strands.** Every `fn` needs at least one `example`. Every command must appear in a
   `scenario`. Every branch (`if`, `when`, `?:`, `require`) inside fn, gene, lens and command bodies
   must be taken on both sides by some example or scenario (`E-COVERAGE`). Dead branches are errors:
   restructure the code so they disappear.
4. **Data never goes through a one-way door.** A `schema` has numbered versions. Every pair of
   consecutive versions needs a `lens` with `up` (old to new) and `down` (new to old). The checker
   generates thousands of adversarial records and verifies both round trips. Any loss of
   information must be declared with `forgets`.
5. **State is either truth or derived.** Truth is saved. Derived state is rebuilt from truth and is
   never trusted from disk.
6. **Inputs are checked at the door.** Command arguments are validated against their types and the
   schema `check`s before the command body runs. A bad argument gives the built-in error
   `invalid_input`; you never write that validation yourself.

## 2. Lexical rules

- A file starts with `genome <name>`. Then declarations, each starting on its own line with one of:
  `type schema lens fn state command gene scenario expires`.
- Everything must be declared **before** the line that uses it. Recursion is impossible.
- One statement per line. An expression may continue on following lines **only inside `( )`, `[ ]`
  or `{ }`**. Wrap a long expression in parentheses to split it.
- Comments start with `#`. Strings use double quotes; escapes: `\"` `\\` `\n` `\t` `\u{1F600}`.
- Names: letters, digits, `_`. A name can be bound only once in a scope: no shadowing, no reuse.
- Reserved words (never usable as names of variables or fields): `let return if then else when is
  for in where yield any all count find fold do sort by with and or not true false none end`.

## 3. Types

`Int` (unbounded integer), `Str` (text; all positions and lengths are in Unicode code points),
`Bool`, `List[T]`, `Map[T]` (keys are always `Str`), `T?` (optional: a value or `none`), record
types declared with `type`, and schema records. `Book` means the latest version of schema Book;
`Book@1` means version 1. `T??` does not exist. Map values cannot be optional.
A plain `T` is accepted wherever `T?` is expected. The reverse needs unwrapping (see `?:`, `when`).

## 4. Expressions

Operators, loosest first: `or`, `and`, `not`, comparison (`== != < <= > >=`, not chainable),
`?:`, `+ - ++`, `*`, unary `-`, then `.field` and `with`.
- `==` `!=` compare any two values of the same type (deep). `<` etc. work on two Int or two Str
  (Str order is by code point). `+ - *` are Int only. `++` joins two Str or two List.
- `x ?: d` : x if it is not none, else d. Left side must be optional; d must not be.
- `if c then a else b`
- `when x is v then a else b` : if optional x has a value, bind it to the new name v and give a; else b.
- `Name{f1: e1, f2: e2}` builds a record (all fields required). `Book@1{...}` builds an old version.
- `r.field` reads a field. `r with {f: e}` copies r with some fields replaced.
- `[a, b, c]` list literal. `[]` empty list. `map_empty()` empty map.
- `for x in xs where cond yield e`  (the `where` part is optional) gives a List.
- `any x in xs where cond`, `all x in xs where cond` give Bool. `count x in xs where cond` gives Int.
  `find x in xs where cond` gives the first match as `T?`.
- `fold acc = init for x in xs do e` : start with init; for each x, acc becomes e; result is acc.
- `sort x in xs by key1, key2` : stable sort by Int or Str keys (unwrap optional keys with `?:`).
- `if`, `when`, `for`, `any`, `all`, `count`, `find`, `fold` and `sort ... by` take everything to
  their right. **Put them in parentheses when they are part of a larger expression.**

Built-in functions (all total; nothing else exists):

| Group | Functions |
| --- | --- |
| Str | `len(s)` `contains(s, sub)` `index_of(s, sub) -> Int?` `slice(s, from, to)` (clamped) `starts_with(s, p)` `ends_with(s, p)` `split(s, sep) -> List[Str]` (`split("", ",")` is `[""]`; empty sep gives `[s]`) `join(list, sep)` `trim(s)` (space, tab, newline, CR only) `ascii_lower(s)` `ascii_upper(s)` `chars(s) -> List[Str]` `codes(s) -> List[Int]` `code(s) -> Int?` `from_code(n) -> Str?` `to_str(n)` `parse_int(s) -> Int?` (only `-?[0-9]+`) `cmp(a, b) -> Int` (-1, 0, 1; two Str or two Int) `sha256(s) -> Str` (lower-case hex of the UTF-8 bytes, v0.2) `nfc(s) -> Str` (Unicode NFC, v0.2) |
| Int | `div(a, b) -> Int?` and `mod(a, b) -> Int?` (floor; none when b is 0) `min(a, b)` `max(a, b)` `abs(a)` `sum(list)` |
| Optional | `some(x)` `is_some(x)` `is_none(x)` |
| List | `len(xs)` `append(xs, x)` `get(xs, i) -> T?` `first(xs) -> T?` `last(xs) -> T?` `take(xs, n)` `drop(xs, n)` `reverse(xs)` `sort(xs)` (List[Int] or List[Str]) `distinct(xs)` `contains(xs, x)` |
| Map | `map_empty()` `map_get(m, k) -> T?` `map_put(m, k, v)` `map_del(m, k)` `map_has(m, k)` `map_keys(m)` (sorted) `map_values(m)` (in key order) `len(m)` |
| Schema | `migrate_up(rec)` (to the latest version) `migrate_down(rec, N)` (to version N, a literal) |

All values are immutable: `append`, `map_put`, `with` return new values.

## 5. Declarations

### type
```
type Parts
  user: Str?
  domain: Str?
end
```

### schema (versioned record that is stored)
```
schema Contact 2
  full_name: Str
  user: Str?
  check len(full_name) >= 1          # field names are variables inside checks
  check not contains(user ?: "", "@")
end
```
Versions are declared in order 1, 2, 3. A `check` is a Bool expression; a record is valid when all
checks hold. Released versions never change: add a new version and a lens instead.

### lens (mandatory between consecutive versions)
```
lens Contact 1 -> 2
  why "version 2 splits email into user and domain"
  up(o)                               # o: Contact@1, must return Contact@2
    let p = split_email(o.email)
    return Contact@2{full_name: o.name, user: p.user, domain: p.domain}
  down(n)                             # n: Contact@2, must return Contact@1
    return Contact@1{name: n.full_name, email: join_email(n.user, n.domain), legacy_flag: false}
  up forgets legacy_flag              # optional: old fields that do not survive up then down
  down forgets created                # optional: new fields that do not survive down then up
  on_invalid quarantine               # optional: see below
  example up(Contact@1{...}) == Contact@2{...}
  example down(Contact@2{...}) == Contact@1{...}
end
```
The checker generates many **valid** records of both versions (boundary strings, every string
literal of your program glued into other strings, Arabic, emoji, big numbers) and requires:
- `E-LENS-ROUNDTRIP-OLD`: for a valid old record o whose `up(o)` is valid: `down(up(o)) == o` on
  every field not listed in `up forgets`.
- `E-LENS-ROUNDTRIP-NEW`: for a valid new record n: `up(down(n)) == n` on every field not listed
  in `down forgets`. A typical cause of failure is that the new schema accepts a value the old
  shape cannot express. The usual fix is a `check` in the new schema that forbids that value.
- `E-LENS-INVALID`: some valid old record becomes an invalid new record. Fix `up`, or relax the
  check, or write `on_invalid quarantine`: such records are then set aside at upgrade (kept, counted,
  not stored, never deleted) instead of blocking the build.
- `E-LENS-DOWN-INVALID`: `down` must always produce a valid old record.
- `E-FORGETS-UNNEEDED`: a `forgets` that no tested record needs must be removed.
Both directions need at least one `example`.

### fn
```
fn split_email(email: Str?) -> Parts
  let x = ...                         # zero or more let lines
  return ...                          # exactly one return line, last
  example split_email("a@b") == Parts{user: "a", domain: "b"}
  law "no text, no user" forall e: Str? holds is_none(e) == is_none(split_email(e).user)
end
```
Functions see only their parameters (not the state). `example` lines are mandatory (at least one);
`law` lines are optional properties tested on generated values. A law may call its own function and
anything declared earlier, never something declared later.

### state
```
state
  truth contacts: List[Contact] = []
  derived by_domain: Map[List[Str]] = index_by_domain(contacts)
end
```
At most one `state` block. Schema records may appear in truth only as `List[Schema]` or
`Map[Schema]` (latest version). A `derived` value is defined by an expression over truth. It is
recomputed automatically whenever a command changes truth, so normally you never `set` it.

### command
```
command add(record: Contact) -> Int errors duplicate
  let n = len(contacts)
  require not (any c in contacts where c.full_name == record.full_name) else duplicate
  set contacts = append(contacts, record)
  ok len(contacts)
end
```
Body lines: `let name = expr`, `require cond else error_name`, `set state_var = expr`; then exactly
one `ok expr` line (the result), then `end`. Commands see state variables and parameters. A command is
atomic: if a `require` fails, nothing is changed and the reply is that error. Errors must be listed
after `errors` in the header and each must be raised somewhere. After `set`, the variable has its new
value in later lines. Commands cannot call commands. A command with no parameters is `name()`.
Records stored in truth must satisfy their schema checks (`E-TRUTH-INVALID` otherwise).

### gene (optional: alternative implementations of one function)
```
gene names_in_domain(cs: List[Contact], index: Map[List[Str]], d: Str) -> List[Str]
  why "indexed is fast; scan is the simple one"
  allele indexed
    return sort(map_get(index, d) ?: [])
  allele scan safe
    return sort(for c in cs where c.domain == d yield c.full_name)
end
```
At least two alleles, exactly one marked `safe` (the simplest). The first allele listed is the
preferred one. Call a gene like a function. All alleles must return identical values on every
generated state (`E-ALLELE`). At run time the executor compares the preferred allele with the safe
one and switches to the safe one if they ever disagree.

### scenario (mandatory evidence for commands)
```
scenario "add then find"
  add(Contact{full_name: "Sara", user: "sara", domain: "ex.com"}) => ok 1
  find_domain("ex.com") => ok ["Sara"]
  add(Contact{full_name: "", user: none, domain: none}) => err invalid_input
end
```
Each scenario starts from the initial state. Arguments are positional, in parameter order.

### expires
```
expires "2027-03-15" sync_cert "TLS certificate of the sync server"
```
Declares a date after which something outside the code stops working. With
`--today YYYY-MM-DD` the checker fails when a date is closer than the horizon (default 365 days).

## 6. Other diagnostics you may meet

`E-SYNTAX` (the message says what was expected), `E-NAME` (unknown name; see `candidates`),
`E-TYPE` (expected and found types), `E-ARITY`, `E-DUP`, `E-ORDER` (used before its declaration),
`E-SHADOW` (name reused), `E-NESTED-OPT`, `E-EXAMPLE-MISSING`, `E-SCENARIO-MISSING`, `E-EXAMPLE`
and `E-SCENARIO` (your code and your stated expectation disagree: one of them is wrong), `E-LAW`
(a counterexample is given), `E-ERRORS` (declared and raised errors do not match), `E-STATE`,
`E-DERIVED` (you `set` a derived value that differs from its definition), `E-GEN` (the checker could
not build valid records; add lens examples with valid records, they are used as seeds).

## 7. What runs the program

A compiled genome is executed by a small interpreter (a "ribosome"). It reads one JSON object per
line, `{"cmd": "add", "args": {"record": {...}}}`, and answers `{"ok": true, "result": ...}` or
`{"ok": false, "error": "duplicate"}`. `args` keys are the parameter names. Records are JSON objects
with exactly their fields, optionals are `null`, Int is a JSON integer. Built-in commands of the
ribosome (you do not write them): `@reset`, `@snapshot`, `@load` (loads saved data of any older
schema version, runs the lenses, quarantines records that are malformed or invalid), `@status`.

## 8. A complete program

```
genome contacts

type Parts
  user: Str?
  domain: Str?
end

schema Contact 1
  name: Str
  email: Str?
  legacy_flag: Bool
end

schema Contact 2
  full_name: Str
  created: Str
  user: Str?
  domain: Str?
  check len(full_name) >= 1
  check not contains(user ?: "", "@")
  check is_none(domain) or is_some(user)
end

fn split_email(email: Str?) -> Parts
  return (when email is e
    then (when index_of(e, "@") is i
      then Parts{user: slice(e, 0, i), domain: slice(e, i + 1, len(e))}
      else Parts{user: e, domain: none})
    else Parts{user: none, domain: none})
  example split_email("a@b") == Parts{user: "a", domain: "b"}
  example split_email("ab") == Parts{user: "ab", domain: none}
  example split_email(none) == Parts{user: none, domain: none}
end

fn join_email(user: Str?, domain: Str?) -> Str?
  return (when user is u
    then (when domain is d then some(u ++ "@" ++ d) else some(u))
    else none)
  example join_email("a", "b") == "a@b"
  example join_email("a", none) == "a"
  example join_email(none, none) == none
end

lens Contact 1 -> 2
  why "version 2 splits email into user and domain and records a creation date"
  up(o)
    let p = split_email(o.email)
    return Contact@2{full_name: o.name, created: "1970-01-01", user: p.user, domain: p.domain}
  down(n)
    return Contact@1{name: n.full_name, email: join_email(n.user, n.domain), legacy_flag: false}
  up forgets legacy_flag
  down forgets created
  on_invalid quarantine
  example up(Contact@1{name: "Sara", email: "sara@ex.com", legacy_flag: true}) == Contact@2{full_name: "Sara", created: "1970-01-01", user: "sara", domain: "ex.com"}
  example down(Contact@2{full_name: "Sara", created: "2026-01-01", user: "sara", domain: "ex.com"}) == Contact@1{name: "Sara", email: "sara@ex.com", legacy_flag: false}
end

state
  truth contacts: List[Contact] = []
end

command add(record: Contact) -> Int errors duplicate
  require not (any c in contacts where c.full_name == record.full_name) else duplicate
  set contacts = append(contacts, record)
  ok len(contacts)
end

command find_domain(d: Str) -> List[Str]
  ok sort(for c in contacts where c.domain == d yield c.full_name)
end

command export_old() -> List[Contact@1]
  ok (for c in contacts yield migrate_down(c, 1))
end

scenario "add, find, export"
  add(Contact{full_name: "Sara", created: "2026-01-01", user: "sara", domain: "ex.com"}) => ok 1
  add(Contact{full_name: "Sara", created: "2026-01-02", user: none, domain: none}) => err duplicate
  find_domain("ex.com") => ok ["Sara"]
  export_old() => ok [Contact@1{name: "Sara", email: "sara@ex.com", legacy_flag: false}]
  add(Contact{full_name: "", created: "2026-01-01", user: none, domain: none}) => err invalid_input
end

expires "2028-01-10" signing_key "rotation date of the token signing key"
```

## 9. Clarifications (added after three independent AI authors used this file and listed what it left unsaid)

- Full-line comments are allowed. A `check` may call any `fn` declared before the schema.
- `[]` takes its element type from where it stands: the other branch of an `if`, a parameter, a declared
  result, or the expected value of a scenario step.
- Coverage (`E-COVERAGE`) counts every `if`, `when`, `?:` and `require` inside fn, gene, lens and command
  bodies, including those inside `where` filters. Branches inside schema `check`s are not counted.
- `sort(xs)` on text and every `<` on text use Unicode code point order.
- `join([], sep)` is `""`. `split("a,", ",")` is `["a", ""]`: a trailing separator gives a trailing empty piece.
- `why "..."` is mandatory in every `lens` and every `gene`.
- `E-STATE`: a truth variable may hold schema records only as `List[Schema]` or `Map[Schema]`, and only the
  latest version (write `Book`, not `Book@2`).
- `E-EXPIRED` means the date of an `expires` entry is already in the past; `E-EXPIRES-SOON` means it falls
  inside the build horizon (365 days unless `--horizon N` is given). Both need `--today YYYY-MM-DD`.
- Compile: `python3 tools/nawa.pyz check app.nawa --out app.genome.json`. Run: `python3 tools/nawa.pyz run
  app.genome.json`, then send one JSON object per line: `{"cmd": "add", "args": {...}}`. Host commands:
  `@reset`, `@snapshot`, `@load {"snapshot": S}`, `@status {"today": "YYYY-MM-DD"}`, `@verify`.
  A snapshot of old data has the shape `{"nawa": 0, "genome": NAME, "schemas": {"Book": 1}, "truth": {...}}`.
- Sequences generated by the checker reuse values that are already in the state and also run in "small
  worlds" with very few distinct values, so that equal keys and repeated names really occur.

## 10. Is every rule defended? (`--pin`)

`python3 tools/nawa.pyz check app.nawa --pin` adds a `pin` section to the report. The checker makes small
deliberate changes to your compiled program, one at a time (remove a schema check, move a boundary from
`>=` to `>`, swap `and`/`or` or `==`/`!=`, drop a `not`, drop one sort key, remove `sort`, `reverse`,
`distinct`, `trim`, `ascii_lower` or `ascii_upper`, reverse or alter a command result) and re-runs all your
evidence. Every change that nothing notices is listed as `W-UNPINNED` with a hint: it marks a rule that no
example, scenario, law, lens test or allele comparison defends. Add the missing evidence until the list is
empty. These are warnings: they do not change `"ok"`.

## 11. Changes in v0.2

- New built-ins `sha256(s)` and `nfc(s)`. `nfc` uses the Unicode tables of the executor's host: two executors
  can disagree on characters assigned after the older table's version (tested: Python 15.1 and Node 17.0 agreed
  on 3001 strings of combining, Hangul, Arabic and compatibility characters). Pin your own tables when it matters.
- `--pin` also removes `take(xs, n)` and `drop(xs, n)`, so a hidden cap such as `take(append(xs, x), 100)` with no
  scenario that reaches it is reported as `W-UNPINNED`.

