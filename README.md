# Nawa, ISNAD bridge and survival tools (research prototype, v0.2.1)

Status: research prototype. Everything here was built and measured between 2026-11-30 and 2026-12-02.
Negative results are part of the release; read `RESULTS.md` before using any of it.

## What is in this package

| Folder | What it is | Runs on |
|---|---|---|
| `nawa/` | **Nawa**, a small total and pure language for the data and command core of an app, written for AI authors. `nawa.py` is the checker (types, mandatory examples and scenarios, branch coverage, generated data for every data migration ("lens"), generated command sequences on old data, `--pin` evidence-strength analysis). `ribosome.py` is the reference executor; `ribosome_port.mjs` is a second executor written independently from `RIBOSOME_SPEC.md`. | Python 3.11+, Node 20+ |
| `isnad_bridge/` | Two rules of the ISNAD verifier (isnad-rules/0.7) rewritten in Nawa: the word-boundary quote rule (M0.3) and the hash-chain check. Differential scripts compare them with the original Python and JavaScript ISNAD verifiers. | needs the ISNAD kernel, not included here |
| `tools/` | Language-neutral tools that need no new language: `lenscheck` (tests data-migration functions in any Python code base against round-trip laws) and `run_conformance.sh` (runs any executor against a conformance suite byte for byte). | Python 3, POSIX sh |
| `evidence/` | Claims with their sources, the regenerated evidence file, the independent review, the port author's notes, the programs written by independent AI authors, and the hidden judge. | |

## Quick start

```sh
python3 nawa/nawa.py check nawa/examples/contacts.nawa --today 2026-12-02 --pin --out contacts.genome.json
echo '{"cmd":"export","args":{}}' | python3 nawa/ribosome.py contacts.genome.json
echo '{"cmd":"export","args":{}}' | node nawa/ribosome_port.mjs contacts.genome.json
sh tools/conformance/run_conformance.sh "python3 nawa/ribosome.py" nawa/conformance
python3 tools/lenscheck/lenscheck.py tools/lenscheck/examples/contacts_d1_flawed.py   # fails, as it should
```

Language reference for AI authors: `nawa/REFERENCE.md`. Executor contract: `nawa/RIBOSOME_SPEC.md`.

## Authors

I. A. E. Hani (concept, direction, review). Code, experiments and text were produced with Claude (Anthropic)
models acting as research assistant, under the author's direction. See `CITATION.cff`.

## License

Apache License 2.0 (`LICENSE`). Keep `NOTICE` with any copy or derived work (section 4(d)).
v0.2.1 differs from v0.2 only by the license files and the release metadata; the code and evidence are unchanged.
