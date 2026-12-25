#!/bin/sh
set -eu

# Keep both the Nix invocation and the solver within bounded address space.
ulimit -v 1048576
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

if ! timeout 120 nix shell nixpkgs#z3 --command sh -c \
  'ulimit -v 524288; exec z3 -smt2 model/crass_model.smt2' >"$tmp/output" 2>&1; then
  cat "$tmp/output"
  exit 1
fi
cat "$tmp/output"

count=$(grep -c '^unsat$' "$tmp/output" || true)
if [ "$count" -ne 16 ] || grep -Eq '^(sat|unknown)$|error' "$tmp/output"; then
  echo "expected 16 unsat results and no sat/unknown/error result" >&2
  exit 1
fi
