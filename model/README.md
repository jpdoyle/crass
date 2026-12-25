# Formal model of crass

`crass_model.smt2` is a small inductive model of the committed-store
protocol. It uses finite abstract IDs, names, values, and process IDs. Z3
checks an initial-state query and separate inductive queries for stuttering,
lock transitions, commits, and GC. There are 16 queries in total. Each query
is expected to return `unsat` (no counterexample); splitting the queries keeps
the solver within the memory and time limits.

## Properties checked

- `reachablePresent`: the current head and every blob referenced by an entry
  are present.
- `payloadsPresent`: every live payload is present in the blob set.
- `payloadConsistent`: every entry reference has a live payload with the
  committed abstract digest.
- `snapshotConsistent`: the stored snapshot root is the root of the current
  entry map.
- `historyConsistent`: the stored history root is the recomputed chain root.
- `historyBounded`: the bounded model stays within its history limit.

The transition relation includes stuttering, lock acquire/release, insert or
replace with fresh blob IDs, and GC. Commits and GC require the corresponding
process to own the abstract lock. GC retains exactly the head and entry
references reachable from the current head.

## Assumptions and limits

- Scromble provides authenticated encryption and decryption. The model does
  not prove the scromble construction itself.
- BLAKE2b collision resistance is abstracted by uninterpreted `snapshotHash`
  and `chainHash` functions. The model proves protocol consistency, not hash
  collision resistance.
- The abstract lock provides mutual exclusion. It does not prove that Rust's
  `flock` call or directory-inode choice is correct.
- The head-pointer rename is atomic. Post-commit GC and completion-index
  maintenance are represented by the separate GC transition; index contents
  are outside this model.
- The model starts after initialization and does not model rollback, editor
  behavior, filesystem failures, or adversarial writes outside the transition
  relation.
- Five IDs, two names, two values, two processes, and a history limit of three
  keep the proof small. These bounds limit coverage; they are not claims about
  the implementation's unbounded store.

## Run

From the repository root:

    ulimit -v 1048576
    timeout 120 nix shell nixpkgs#z3 --command sh -c \
      'ulimit -v 524288; exec z3 -smt2 model/crass_model.smt2'

The outer cap limits the Nix invocation to 1 GiB of address space. The inner
cap limits Z3 itself to 512 MiB. The timeout prevents an unbounded solver run.

Verified with `./model/run.sh`: all 16 queries returned `unsat`.

## Independent correspondence review

See `independent-review.md` for the independent agent's model/code/security
correspondence analysis, source citations, and explicit reviewer-timeout provenance.
