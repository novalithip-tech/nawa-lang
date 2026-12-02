# lenscheck

Tests a data migration (`up`) and its rollback (`down`) in plain Python against round-trip laws on generated
records, including the module's own string literals glued to boundary strings. No new language needed.
Usage: `python3 lenscheck.py MODULE.py [--n 2000] [--seed 1]`; the module format is in the file header.
`examples/contacts_d1_flawed.py` fails (data lost on rollback); `examples/contacts_fixed.py` passes.
