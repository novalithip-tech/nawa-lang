#!/bin/sh
# Usage: ./run_conformance.sh "<command that starts the ribosome>" [suite dir]
# Runs every suite; appends one line to runs.log; exit code 0 only when all suites pass.
CMD="$1"; DIR="${2:-conformance}"; pass=0; fail=0
for g in "$DIR"/*.genome.json; do
  base="${g%.genome.json}"; flags=""
  [ -f "$base.flags" ] && flags="$(cat "$base.flags")"
  $CMD "$g" $flags < "$base.in.jsonl" > /tmp/conf_out.$$ 2>/tmp/conf_err.$$
  if cmp -s /tmp/conf_out.$$ "$base.out.jsonl"; then pass=$((pass+1)); echo "PASS $(basename "$base")"
  else
    fail=$((fail+1)); n=$(cmp /tmp/conf_out.$$ "$base.out.jsonl" 2>/dev/null | sed 's/.*line //')
    echo "FAIL $(basename "$base") at output line ${n:-?} (got $(wc -l < /tmp/conf_out.$$) lines, expected $(wc -l < "$base.out.jsonl"))"
    if [ -n "$n" ]; then echo "  expected: $(sed -n "${n}p" "$base.out.jsonl" | cut -c1-600)"; echo "  got:      $(sed -n "${n}p" /tmp/conf_out.$$ | cut -c1-600)"; fi
    head -c 400 /tmp/conf_err.$$
  fi
done
echo "$(date -u +%H:%M:%S) pass=$pass fail=$fail" >> runs.log
rm -f /tmp/conf_out.$$ /tmp/conf_err.$$
[ "$fail" -eq 0 ]
