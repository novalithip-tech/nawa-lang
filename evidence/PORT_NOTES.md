# NOTES: ribosome.mjs written from RIBOSOME_SPEC.md

Scope of these notes: every place where I had to decide something the specification does not
decide (ambiguous or incomplete), plus the places where the conformance output confirmed a reading.

Facts about the process (from runs.log, not estimates):

- The first logged run of `./run_conformance.sh "node ribosome.mjs"` already passed 5 of 5 suites.
  So no entry below was discovered through a failing conformance run, and I found no place where
  the expected outputs contradict the specification.
- The later logged runs re-check the suite after changes that the suite cannot tell apart: a speed-up
  for measuring long strings, tolerance for a null condition in quantifiers (entry 25), a stdin
  error handler, and two changes of the assumption of entry 18 (start-up / `@reset` and gene calls).
  Every logged run passed 5 of 5.
- Every entry marked "not settled" is a decision the conformance suite cannot confirm or refute.
  For those the implementation does what the entry says under "Assumed" (normally the most literal
  reading of the text); whether the reference agrees is unknown to me.

Legend for each entry: **Spec** = what the text says, **Assumed** = what ribosome.mjs does,
**Suite** = whether the conformance output settles it.

## A. Unsettled ambiguities that can be reached with the two suite genomes

1. **`sum(xs)` and partial overflow (section 6, section 2).**
   Spec: "`sum(xs)`: ResourceLimit on overflow"; section 2: "an Int result has magnitude >= 2^4096".
   It does not say whether intermediate partial sums count, e.g. `[2^4096-1, 1, -1]` (final total in
   range, partial sum out of range).
   Assumed: only the final total is checked (a partial sum is not "a result").
   Suite: not settled. The only overflowing sum (`int_list [2^4095, 2^4095]`) overflows under both readings.

2. **Rules 2-4 of section 7 versus "duplicate keys: the last one wins".**
   Spec: rule 2 speaks of "every number token" (text level); rule 3 says "no string or object key
   contains a lone surrogate", rule 4 "no value is nested deeper than 64"; then "Duplicate object
   keys: the last one wins". It is not stated whether rules 3 and 4 apply to the text or to the value
   that remains after duplicates are resolved, e.g. `{"cmd":"str_info","args":{"s":"\ud800","s":"b"}}`.
   Assumed: all of rules 2, 3 and 4 apply to everything in the text, including a member that a later
   duplicate overrides (the example is `invalid_message`).
   Suite: not settled. It has a duplicate-key case (line 959) and lone-surrogate cases, never combined.

3. **Depth of scalars (section 7 rule 4).**
   Spec: "no value is nested deeper than 64 (top-level value has depth 0; elements and members are
   one deeper than their container)".
   Assumed: scalars count like containers, so a number at depth 65 inside an array at depth 64 is
   `invalid_message`.
   Suite: settled for containers only (empty array at depth 64 is a valid message, at depth 65 it is
   not; lines 979-982). No case has a scalar at depth 65.

4. **Bytes 0x0B / 0x0C next to a real message (sections 1 and 7).**
   Spec: a line made only of 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D gets no reply; a message must be
   "strict JSON". Strict JSON whitespace is only 0x20, 0x09, 0x0A, 0x0D. The text does not say what
   happens to `\x0B{"cmd":"get_state"}` or `{"cmd":"get_state"}\x0C` (if the reference strips the
   whole line with the same byte set before parsing, these would be valid there).
   Assumed: not blank and not strict JSON, so `invalid_message`.
   Suite: not settled. Blank lines in the suite contain only spaces or a tab; padding around messages
   is only space and CR, which strict JSON accepts (lines 966-968, settled: accepted).

5. **Last line without LF (section 1).**
   Spec: "lines end with LF".
   Assumed: bytes after the last LF, if any, are processed as one more line at end of input.
   Suite: not settled (every input file ends with LF).

6. **Order of evaluation inside `rec` / `with` (section 5).**
   Spec: "evaluation is eager, left to right", but the fields are a JSON object, which has no order.
   It is observable when one field calls a gene (counter, events) and another raises ResourceLimit
   (kitchen `lists`: `genesort` versus `joined`).
   Assumed: the order of the keys in the genome file (code point order, since the genome is canonical).
   Suite: not settled (no `lists` case raises ResourceLimit).

7. **`@load` step 5: validate-then-retry per entry, or validate all entries first.**
   Spec: "every entry of X.quarantine, in order, is retried. An entry must be ... otherwise
   invalid_input" and "ResourceLimit during steps 5-6: resource_limit".
   Only observable when an earlier entry hits a ResourceLimit (list already at 1,000,000 records)
   and a later entry is malformed, so it needs a very large snapshot.
   Assumed: interleaved, entry by entry, first failure decides.
   Suite: not settled.

8. **`@load` step 5: list variable entry with a non-null `key`.**
   Spec: "for a list variable append it to the end"; `key` may be "a string or null".
   Assumed: the key is ignored for list variables; a kept entry keeps its key as given.
   Suite: not settled (all list entries in the suite have `key: null`).

9. **`@load` step 4: no size limit stated for a map variable.**
   Spec: list case "an array of at most 1,000,000 elements (else invalid_input)"; map case only
   "must be an object".
   Assumed: literally no limit in the map case.
   Suite: not settled.

10. **Integers of any size where a small integer is expected (section 7 rule 2, section 10).**
    Spec: "integers of any size are valid here and must be kept exact".
    Assumed: they are ordinary integers everywhere: `X.schemas[S] = 10^5000` is "greater than latest"
    (`snapshot_from_future`), a quarantine `version` of that size is `invalid_input`, and such a
    number inside a quarantined `record` is echoed digit for digit by `@snapshot`.
    Suite: partly settled (a 5000-digit Int argument is `invalid_input`, not `invalid_message`,
    line 975; a 1234-digit number inside a quarantined record is echoed exactly, line 1035).

11. **Full match for the two patterns (sections 6 and 10).**
    Spec: `parse_int`: "matches `-?[0-9]+`"; `@status`: "must match `[0-9]{4}-[0-9]{2}-[0-9]{2}`".
    Assumed: the whole string must match; `"12\n"` parses to none, `"2026-12-01\n"` is `invalid_input`.
    Suite: not settled for a trailing newline (it settles `+5`, ` 5`, `5_0`, non-ASCII digits, `2026-2-3`).

## B. Unsettled ambiguities that need a genome other than the two in the suite

12. **`@verify` and ResourceLimit.**
    Spec: silent about a rebuild that raises ResourceLimit during `@verify`.
    Assumed: reply `resource_limit`; variables healed before the failure stay healed.
    Suite: not settled. (With the suite genomes it cannot happen: `@verify` repeats over unchanged
    truth an evaluation that already succeeded.)

13. **`any` / `all` / `find`: do they stop early?**
    Spec: only the result is defined. Observable through gene counters or a ResourceLimit in a later element.
    Assumed: `any` stops at the first true, `all` at the first false, `find` at the first match;
    `count` and `for` visit every element.
    Suite: not settled (conditions in the suite have no side effects).

14. **`fold` and `sort` node evaluation order.**
    Spec: not stated whether `init` or `xs` is evaluated first, nor when sort keys are evaluated.
    Assumed: node order (`init`, then `xs`); sort keys once per element, elements in list order,
    keys left to right.
    Suite: not settled.

15. **Genes and ResourceLimit.**
    Spec: section 9 does not say what happens when the shadow run of the safe allele raises
    ResourceLimit while the active allele succeeded (or the reverse).
    Assumed: every ResourceLimit propagates and aborts the command; the counter stays incremented,
    no switch, no event.
    Suite: not settled.

16. **Gene call number with nested calls, and argument order.**
    Spec: "On each call: counter += 1 ... counter mod N ... `"call": counter`".
    Assumed: arguments are evaluated before the increment; the number of a call is the counter value
    right after its own increment, even if the body calls the same gene again.
    Suite: not settled (no nested gene calls).

17. **Zero or several alleles with `"safe": true`.**
    Spec: "`safe` = the allele with `"safe": true`".
    Assumed: exactly one; with none there is no shadowing; with several the first one is used.
    Suite: not settled.

18. **Gene calls inside `init` / `rebuild`: start-up, `@reset`, `@load`.**
    Spec: section 9: counter "initially 0", "On each call: counter += 1" (no exception for calls made
    while the initial state is computed); section 10: `@reset` = "state = initial state,
    quarantine = [], events = [], every gene back to its first allele with counter 0" (no order, and
    it does not say whether the initial state is evaluated again).
    Assumed (final state of ribosome.mjs):
    - start-up: gene calls made while the initial state is computed COUNT like any other call
      (the counter keeps them; a shadow mismatch switches the allele and leaves its event);
    - `@reset`: the state becomes the same initial state value that was computed at start-up (it is
      not evaluated again, so no gene is called), quarantine and events are emptied, every gene goes
      back to its first allele with counter 0. So after `@reset` the gene counters can differ from
      those right after a fresh start;
    - `@load`: derived variables are rebuilt with the old gene state, then events are emptied and
      counters zeroed (order of the text of step 6); gene effects of a failed `@load` stay;
    - rebuilds inside commands and `@verify` count like any other call.
    History, for honesty. This assumption changed twice, never because of an output:
    (a) logged runs 1-3: start-up and `@reset` shared one routine (gene state cleared, then the initial
        state evaluated), so such calls counted at start-up and also after `@reset`;
    (b) logged run 4: gene state and events were cleared again after the evaluation, so such calls
        did not count at start-up nor after `@reset`;
    (c) logged run 5 (final): as described above. I went back to counting at start-up after
        re-reading sections 8-10 when the coordinator of the experiment asked what the
        implementation does here; the question carried no information about the reference.
        Reason: (b) added a clearing step at start-up that the text does not have, and (a)
        contradicted "counter 0" after `@reset`.
    Suite: not settled. No gene is called from `init` or `rebuild` in the suite genomes, so all
    three variants produce identical output there.

19. **`set` on a derived variable.**
    Spec: implied by "every derived variable that this command has not itself `set` earlier".
    Assumed: the value is stored as given and committed, later truth `set`s in the same command do
    not re-derive it, and `@verify` can heal it afterwards.
    Suite: not settled (no command sets a derived variable).

20. **Name clashes in a command environment.**
    Spec: "Environment = all state variables + parameters"; rebuild uses "current truth values only".
    Assumed: a parameter or `let` with the name of a state variable shadows it in the environment;
    rebuilds always read the real (pending or committed) truth values, never a shadowing binding.
    Suite: not settled.

21. **"decode ... WITHOUT running checks" and nested schema records (section 10 step 4a).**
    Spec: does not say whether checks of schema-typed fields nested inside the record are skipped too.
    Assumed: skipped at every depth in step (a).
    Suite: not settled (no nested schema fields).

22. **Length limit for map keys in typed decoding (section 7).**
    Spec: limits Str values, list lengths and the number of map keys; silent about the length of a key
    although keys are Str.
    Assumed: keys are not length-checked.
    Suite: not settled.

23. **`contains(m, k)` on a Map.**
    Spec: "`len` and `contains` dispatch on the run-time value (Str, List or Map)" but only the Str and
    List meanings are defined.
    Assumed: key membership (same as `map_has`).
    Suite: not settled.

24. **Signatures and operand types of `min`, `max`, `abs`, `sort`.**
    Spec: listed without signatures; `sort` only for Int or Str.
    Assumed: `min(a, b)`, `max(a, b)`, `abs(a)` (this matches the kitchen genome); `min`/`max` also
    accept two Str (code point order); behaviour of sorting other element types is undefined.
    Suite: settled for the Int forms only.

25. **Null condition outside `for`.**
    Spec: "`cond` may be JSON null = always" is said for `for` only.
    Assumed: a null condition in `any`/`all`/`count`/`find` also means always true.
    Suite: not settled.

26. **Int literals and the 2^4096 limit.**
    Spec: literals are not among "the places that must check".
    Assumed: `["int", text]` is never checked; `neg`, `abs`, `min`, `max`, `div`, `mod` cannot leave the range.
    Suite: not settled.

27. **Ill-typed or malformed genome at run time.**
    Spec: no behaviour defined for an unbound variable, an unknown node or built-in, a wrong operand
    type or unbounded recursion.
    Assumed: genomes are well typed. If such an error happens anyway, ribosome.mjs writes the stack
    to stderr, replies `{"error":"internal_error","ok":false}` (an error name that is NOT in the
    spec), commits nothing and keeps serving.
    Suite: not settled.

28. **Invalid dates in `genome.expires`, ties in the `@status` order.**
    Spec: silent.
    Assumed: genome dates are valid; entries are ordered by date string, then by id in code point
    order, equal pairs keep genome order.
    Suite: settled only for valid dates and distinct ids.

29. **Command line details (section 1).**
    Spec: `<ribosome> GENOME.json [--shadow N] [--drift utf16_sort]`; nothing about flag order,
    negative N or bad values.
    Assumed: flags in any position, also `--shadow=N` / `--drift=utf16_sort`; any integer N, N <= 0
    means no shadowing; a bad flag ends the process with exit code 2 and a message on stderr.
    Suite: settled only for `--shadow 0`, `--shadow 3` and the flag order used by the runner.

## C. Wording that could be misread, settled by the suite

30. **"(none if from = to)" in the `up` row of section 5.**
    Can be read as "the result is none". Read as "no lens is applied, the record is returned as it is".
    Suite: settled through `@load` with `schemas: {"Item": 2}` (records are kept, e.g. line 1030).

31. **Derived values rebuilt after a truth `set` are committed.**
    Section 8 says "bind and remember those too"; confirmed by lines 1017-1022 (a corrupted `total`
    is repaired by the next `note` command, so the following `@verify` heals nothing).

32. **"If it still fails the entry is kept unchanged".**
    Read as: also the old `reason` stays, even if the failure is now of another kind.
    Suite: settled (line 1040-1041: reason `"still"` survives although the failure is a check).

33. **Bool is not Int.**
    "Int is a JSON integer", "X.nawa is the integer 0", "Not an integer": `true`/`false` are rejected.
    Suite: settled (lines 857, 1045, 1048).

34. **`@corrupt_derived` with a name that is not a derived variable.**
    The text only says "arguments must be exactly as listed". Read as: an unknown name and the name
    of a truth variable are both `invalid_input`.
    Suite: settled (lines 1024 and 1026).

## D. Where I expected trouble and the specification was sufficient

All of these passed on the first run, with nothing but the text to go on:

- floor semantics of `div` / `mod` for negative operands; clamping of `slice`, `take`, `drop`, `get`
  with indexes far beyond 2^63;
- code point order versus UTF-16 order (U+E000..U+FFFF against astral code points), also for the
  keys of canonical JSON, and the exact effect of `--drift utf16_sort`;
- canonical escapes (`\u00xx` lowercase, DEL and U+2028 raw), `-0` as 0, the 2^4096 boundary on input
  (`invalid_input`) versus on results (`resource_limit`), `parse_int` at 1200 / 1201 characters;
- message validation: BOM, invalid UTF-8, lone and paired surrogate escapes, number grammar,
  `args: null`, extra keys, duplicate keys, CR as whitespace;
- the whole `@load` procedure: order of the checks, order of new quarantine entries (lists in order,
  map keys ascending by code point), `conflict`, counts in the result, `hash` / `expression` handling;
- `@status` day arithmetic for years 0001 and 9999 and leap days;
- the shadow / allele-switch protocol including the `call` number and `--shadow 0`.

## E. Not verified

- Every "not settled" entry above: I have no evidence about what the reference does.
- Events of kind `derived_healed`, quarantine reason `"resource"`, `up`/`down` across more than one
  lens, ResourceLimit of `split` / `join` / `append` / list `cat`: no expected output in the suite
  contains them. I tested them only against results I derived by hand from the spec with a
  hand-written genome (selftest/lab.genome.json, selftest/run_lab.mjs).
- The 1,000,000 limits of typed decoding (list, map, Str) and of `map_put` were executed
  (selftest/limits.mjs), again only against expectations I derived myself from the spec.
- Other own checks, none of them evidence about the reference: a parser/canonical-writer fuzz against
  Node's JSON.parse (selftest/fuzz_json.mjs), a randomised comparison of the pure kitchen commands
  with a second model that works on code point arrays (selftest/model_kitchen.mjs), and a crash fuzz
  with ill-typed messages (selftest/crash_fuzz.mjs).
- I/O: replies were checked to arrive one by one in a request/response session, with a line split
  across chunks and with a last line without LF (selftest/interactive.mjs). A run with stdin and
  stdout on one shared socket and a slow reader delivered all output (selftest/shared_socket.mjs);
  whether the EAGAIN retry path was actually taken there is not known. A closed stdout (EPIPE) was
  not exercised.
- The folder selftest/ holds only these own experiments; ribosome.mjs does not use it.
