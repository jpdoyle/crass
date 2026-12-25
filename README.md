NOTE!!! this is AI-generated and not yet properly reviewed. Use at your own risk.
=================================================================================

# crass

![the idea](https://img.shields.io/badge/pass-but-reasonable-informational)

`crass`, the **Cr**yptographically **R**easonable p**ass**word manager.

`pass` stores passwords as pgp-encrypted files addressed to your key,
which means you have no real authenticity guarantees: anyone who can
write to the store can move ciphertexts around, mix files from different
parts of the tree, or replay old versions, and `pass` will happily
decrypt whatever lands in a file. `crass` is the same idea -- a unix-y
password store -- with the missing parts filled in:

- Every byte on disk is **scromble** ciphertext (authenticated,
  randomized, indistinguishable from noise), including all metadata. No
  plaintext ever touches the filesystem; decrypted payloads are
  materialized in `memfd_create` memory only, exposed to scromble
  through their `/proc/<pid>/fd/<n>` path.
- Chaffing is inherited from scromble's random padding, so even the
  size of a store file says almost nothing.
- The store is a **committed tree** (git-style), not a loose pile of
  files: nothing is "committed" except by the top-level entry, and the
  top-level entry carries a commitment to the whole tree and to the
  history.
- A gpg-style passphrase prompt (echo off, repeat-on-init).

## Threat model

Same as `pass` for secrets: anyone with the store and your passphrase
can decrypt and forge. The extra claims are about an adversary with
**write access to disk but no passphrase**:

1. Such an adversary cannot forge a commit (scromble HMAC bombs), and
   cannot assemble an incoherent state out of mixed parts: every read
   verifies
   - the history chain commitment (a cropped, reordered, or replayed
     list fails), and
   - the snapshot commitment (the index does not hash to the
     committed root without the matching entries), and
   - per-entry payload digests on read.
2. Rolling back to an older but *valid* snapshot is out of scope, which
   is consistent with the design: old snapshots are deleted by gc, so
   there is nothing valid to roll back to. `crass gc` on after every
   mutation is part of the rollback story -- if you run with stale
   blobs lying around you lose that property.

## Store layout

    <store>/
      head               fixed path; scromble-encrypted JSON {head: n}
      blobs/00000001..   counter-named, immutable scromble blobs
      tmp/               temp ciphertext; atomic renames only
      index              untrusted plaintext completion index (optional)

`head` points at exactly one *head blob*; every mutation commits a new
head blob and gc-deletes everything nobody reachable points at (the old
head blob, old payloads, partial writes). Nothing is committed except
by providing the top-level entry. All operations flock the store directory
itself: locking `head` would not work because each commit replaces that file
by rename. The pointer rename is the commit point; automatic GC and completion
index maintenance happen afterward and report failures as warnings.

The head blob is JSON, encrypted with scromble like everything else:

    { "version": 1,
      "settings": { "completion_index": bool },
      "entries":  { "<path>": { "id": 41, "digest": "<hex>" }, ... },
      "history":  [ { "snapshot_root": "...", "history_root": "..." }, ... ] }

- `snapshot_root` is the tree commitment: blake2b over the sorted list
  of length-prefixed `(path, blob id, digest)` leaf encodings -- an
  n-ary merkle-style root over the whole tree, sort-and-hash rather
  than a deep tree (equivalent for a commitment; simpler).
- `history_root` chains the snapshots: `H_0 = blake2b(root_0)`,
  `H_i = blake2b(H_{i-1} || root_i)`. The whole list is stored, so that
  a fresh recomputation is well defined and any mixing-up of the list
  fails loudly.

## Usage

Building (same style as scromble -- it and its build dir provide the
toolchain):

    nix develop --command cargo build --release
    # executables in ./target/release/crass

The `scromble` binary is detected in this order: `$SCROMBLE`, `PATH`,
then a `~/scromble/target/{release,debug}` checkout build.

Unless `-s/--store` is given, the store is `$CRASS_STORE` or
`~/.crass-store`. Every command prompts once for the store passphrase
(on the terminal, echo off); `crass init` prompts twice and aborts on a
mismatch.

    crass init                 # create a store
    crass insert foo           # add: value from argv or stdin
    echo -n secret | crass insert foo
    crass ls [prefix]          # list names
    crass show foo             # print to stdout, raw bytes
    crass edit foo             # $EDITOR over a memfd (never disk)
    crass cp foo bar           # same blob, no re-encryption
    crass mv foo bar
    crass rm foo               # recommit; old payload gc-deleted
    crass verify               # all commitments + payload digests
    crass gc                   # delete unreachable blobs
    crass completion [--track on|off]

Deeper notes:

- `crass insert` reads the passphrase as the **first line of stdin**
  when stdin is not a terminal; everything after that line is the
  value. With a value argument, stdin's first line is still the
  passphrase. Scripts should say `printf 'pw\nsecret' | crass insert foo`.
- `crass edit` decrypts into an anonymous in-memory file and runs
  `$EDITOR` on `/proc/<pid>/fd/<n>`. Editors that write in place
  (vim, vi, most) are fine; editors that rewrite via
  write-temp-then-rename fail on a `/proc` path and leave the store
  unmodified rather than corrupting it.
- `crass completion` regenerates the plaintext index (names only, no
  secrets) for shell tab-completion. Whether *new* names are added to
  it automatically on mutations is the `completion_index` setting,
  which is stored encrypted in the head blob; the index file itself is
  untrusted by design and may lag the store.
- The history list grows by one entry (about 150 bytes) per mutation,
  forever. That is a deliberate tradeoff: it buys an always-verifiable
  provenance chain out of only the current head blob.
- `crass edit` rejects the final commit if another process changed the entry
  while the editor was open, rather than silently overwriting that update.

## What this is

A pass-like store where every guarantee comes from scromble's
committing authenticity plus a couple of hashes, with the
impossible-but-nice bits (ORAM, two-way anchors) left out on purpose.
No independent audit, no warranty; see LICENSE.
