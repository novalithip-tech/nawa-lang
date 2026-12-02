ISNAD verifier v0.7 and ledger writer v0.3 (research prototype)
================================================================

Author: I. A. E. Hani, Novalith Holdings OU. License: Apache-2.0 (keep NOTICE). Released 2026-12-02.

ISNAD keeps the shared memory of AI conversations as an append-only, hash-chained event log plus an evidence vault,
and recomputes the status of every claim deterministically, without any language model.

Files
- isnad_verify.py   reference verifier (rules isnad-rules/0.7, format isnad-handoff/0.4); Python standard library only,
                    except the optional Ed25519 signature check (package `cryptography`). Exit code 0 = PASS, 1 = anything else.
                    Usage: python3 isnad_verify.py HANDOFF.md --anchor TRUST_ANCHOR.md   (see the docstring at the top)
- isnad_verify.js   second verifier, JavaScript.
- isnad_ledger.py   ledger writer, persistent store, signing and handoff builder (imports isnad_verify).

Not included
- No ledger and no vault: real ledgers hold private conversation text.
- SPEC_AR.md, which the docstring names as the normative text of the rules, is not part of this release.

What was measured (in the Nawa release on the same page, from executed runs on a private ledger)
- Quote rule M0.3: the Nawa rewrite matched both verifiers in 6,432 of 6,432 cases.
- Chain check: on a real 700-event ledger and 37 tampered copies, Nawa and the ISNAD verifier agreed in 38 of 38.
- Limit: a forged event appended with a valid hash, or a history rewritten with every later hash recomputed, passes the
  chain check; only a signature or an external anchor detects them.
On this release the platform operator checked only that both files load (Python import, Node syntax check); it did not
run them end to end, since no public ledger exists.
