# Independent model/code/security correspondence review

## Review provenance

An independent Pi agent (task `ba27b8537`, `onion-llm/glm53-flash`) inspected
`model/crass_model.smt2`, `model/README.md`, `src/store.rs`, `src/commands.rs`,
`src/scromble.rs`, and `README.md`. Its detailed correspondence analysis is in
`.pi/tasks/01a2a746-3f11-76a6-9bf2-86b4cf885cf1-3746224/ba27b8537.output`.
The agent timed out after 600 seconds before writing a report. Later independent
attempts `b61aa72d2`, `b841d7e61`, `bad87d6c7`, and `d633fc73f41072fd566324a51c2a171fb`
also timed out without a report. This file records the independent agent's analysis;
the parent re-checked the cited source locations. No completed independent-agent
report is claimed.

## What the SMT queries prove

`./model/run.sh` exited 0 and produced exactly 16 `unsat` results (task `b77c5986b`).
The queries at `model/crass_model.smt2:202-300` check the initial state and one-step
preservation for stutter, lock acquire/release, commit, and GC. The six properties are
defined at `model/crass_model.smt2:62-101`: reachable blobs are present, live payloads
are present, entry payloads match their abstract digests, snapshot roots match the
entry map, history roots match the chain, and history stays within the model bound.
These are proofs about the finite abstract transition system, not proofs about every
Rust execution.

## Correspondence and assumptions

- Directory locking: the model requires lock ownership for commit and GC
  (`model/crass_model.smt2:131-186`). Rust locks the stable store directory with
  `flock` (`src/store.rs:430-443`) and holds it across commit (`src/store.rs:211-218`).
  The model assumes mutual exclusion; it does not prove the `flock` call, directory
  inode choice, or initialization race behavior.
- Atomic head commit: the model changes `headNext` in one commit transition
  (`model/crass_model.smt2:139-157`). Rust writes a new encrypted head blob and then
  renames the pointer (`src/store.rs:235-278`). Atomic rename is an assumption, not a
  proved property. The implementation has no fsync/durability proof; post-commit GC
  failures are warnings (`src/store.rs:247-253`).
- GC reachability: the model retains the head and entry references
  (`model/crass_model.smt2:57-60,159-183`). Rust builds the same referenced set and
  deletes unreferenced or noncanonical numeric paths (`src/store.rs:281-310,448-456`).
  The model does not represent filenames, partial writes, or GC failure.
- Payload digests: the model keeps payload presence and value/digest consistency
  (`model/crass_model.smt2:66-72`). Rust computes digests on insertion
  (`src/commands.rs:42-75`) and checks them when reading and verifying
  (`src/store.rs:352-370,388-405`). The store layer does not enforce digest consistency
  during every commit; scromble authentication is outside the model.
- Snapshot and history roots: the model uses uninterpreted hash functions and abstract
  chain roots (`model/crass_model.smt2:38-42,74-77`). Rust recomputes the Merkle root
  and history chain (`src/store.rs:459-512`) and checks them on load
  (`src/store.rs:180-205`). The model does not prove BLAKE2b collision resistance or
  exact encoding equality. In particular, the model's genesis chain uses
  `chainHash(value0, root)`, while Rust uses `blake2b(root)` at `src/store.rs:474-489`.
  The model also hashes the whole abstract `entryRef` array, whereas Rust hashes only
  the present `BTreeMap` entries.
- Stale-edit rejection: Rust compares the current entry digest with the digest from
  before the editor ran and rejects a changed entry (`src/commands.rs:127-193`, especially
  `src/commands.rs:169-180`). There is no edit transition in the SMT model, so this
  property is not formally proved. The CLI regression is at
  `tests/integration.rs:556`.

## Unmodeled behavior

Initialization, removal, copy, move, edit, completion-index updates, filesystem
failures, crash durability, and scromble itself are outside the model. The history
bound is a model restriction; Rust appends history without that bound. These limits
are also documented at `model/README.md:27-45`.

## Conclusion

The SMT model provides useful machine-checked protocol invariants for its bounded
abstract commit/GC system. It does not establish complete correspondence with the
Rust implementation. The independent agent's analysis identified the same major
assumptions and additionally flagged the absence of fsync/durability modeling and
the unmodeled non-insert transitions.
