# Results (all numbers come from executed runs; sources in `evidence/`)

## Positive
1. Three fresh AI agents wrote a Nawa program from `REFERENCE.md` alone; each was accepted by the checker on its first
   attempt and scored 47 of 47 on a hidden judge (the reference contained an example close to the task).
2. An independent agent wrote a second executor (JavaScript, 1728 lines) from the written contract only. As delivered
   it passed 30 of 30 conformance suites of contract v0 (10,720 input lines). Its list of 34 unsettled points led to
   contract v0.1; after three decisions both executors pass 66 of 66 v0.1 suites (14,685 input lines).
3. Mutation test of the checker on one program: 42 of 44 planted faults rejected (in-sample; see negatives).
4. A deliberately unsorted fast allele is caught in 99 of 100 seeds; the correct program is accepted in 100 of 100.
5. ISNAD bridge, quote rule M0.3: on 6,432 cases (704 real quote/evidence pairs from a private ISNAD ledger plus
   5,728 generated variants), the Nawa rule matched both original ISNAD verifiers in 6,432 of 6,432 on both Nawa
   executors (after adding the `nfc` built-in in v0.2; before it, 6,431, the difference being one non-NFC input).
6. ISNAD bridge, chain check: on the real 700-event ledger and 37 tampered copies, the Nawa chain check, its two
   executors and the ISNAD verifier agreed in 38 of 38 cases.
7. `lenscheck` (no new language) finds the data-loss flaw that an earlier hand-written test missed (`created` lost on
   rollback, `@` inside `user`), and accepts the corrected lens.

## Negative and limits
1. No quality advantage was shown. The hidden judge was at its ceiling for both groups (a 34-line program also scores
   47). On loads that mix one good and one malformed record in valid JSON, all three Nawa apps on both executors refuse
   the whole load (6 of 6 in each of 4 classes), while all three Python apps keep the good record and quarantine the
   bad one (3 of 3). This is a defect of the executor design and is still open.
2. An independent reviewer planted 6 faults; the checker accepted 3 silently. One of them (a hidden cap
   `take(append(xs, x), 100)`) is now reported by `--pin` in v0.2 as a warning; the other two remain open.
3. The mutation test is in-sample: one author wrote the mutants, the checker and the pin operators. 16 of the 44
   mutants are not behavioural faults.
4. The cost difference (Nawa authors used about 54% of the tokens of Python authors) is confounded: the Nawa authors
   were given a runtime, a checker and a close example; the Python authors also wrote 1,089 to 1,181 lines of tests.
5. Speed: the quote rule in Nawa ran 316 times slower than the ISNAD Python verifier on the Python executor and
   12 times slower than the ISNAD JavaScript verifier on the JavaScript executor.
6. The chain check cannot detect a forged event appended with a valid hash, nor a rewritten history that recomputes
   every later hash (both pass in Nawa and in ISNAD alike); only a signature or an external anchor detects them.
7. `nfc` depends on the host's Unicode tables (Python 15.1, Node 17.0 in the tests; they agreed on 3,001 strings).
8. All "independent" authors are AI agents of one model family; isolation was by instruction, not by sandbox; n = 3
   per group on one small task.
9. Nawa has no user interface, network, clock or step limit; it is a language for the core logic only.
10. Prior work exists: other languages designed for LLM authors (for example Synapse, ll-lang, Universalis). The
    combination here (mandatory lenses with generated round-trip tests, alleles compared at build and run time,
    expiry dates, a portable genome) was not found in a limited search; that is not proof of novelty.
