## crass: scratchpad

(pass-inspired, scromble-backed password manager)

Facts established:
- scromble binary: ~/scromble builds with `nix develop --command cargo build --release`.
  A debug build exists at ~/scromble/target/debug/scromble (version 2.1.3).
- scromble CLI (from src/main.rs, verified against the debug binary):
  - `scromble encrypt [--max-pad-factor F] FILE [OUTFILE]` : password read via rpassword
    (tty normally, stdin when redirected; VERIFIED: `printf mypw | scromble encrypt m.txt out.enc`
    works, and `printf mypw | scromble decrypt out.enc` works).
  - `scromble decrypt FILE [OUTFILE]` : whole-file MAC check first; VERIFIED: wrong pw ->
    "Error: Ciphertext has an invalid HMAC", no partial output written.
  - `scromble decrypt-concat FILES -o OUT` : MAC over the concatenation of parts.
  - algorithms: argon2 pbkdf, xchacha20 stream, blake2b kdf+hmac. Random padding.
- scromble flake uses patched nix/import-cargo-lock.nix (copied into crass/nix/).
- toolchain: `nix develop --command cargo ...` in ~/crass works (cargo 1.91.0).

Design decisions (crass):
- Store layout (everything on disk is scromble ciphertext; filenames are monotonic counters):
    <store>/
      head           fixed path, scromble-encrypted JSON {head: <u64 blob id>}
      blobs/NNNNNNNN immutable scromble blobs (entry payloads + head blobs)
      tmp/           temp dir for atomic renames (ciphertext only)
- head points at ONE head blob; head blob JSON:
    { version: 1,
      entries: { path -> { id: u64, digest: hex(blake2b of decrypted payload) } },
      history: [ { snapshot_root, history_root } ... ] }
  - snapshot_root = blake2b over sorted (path, id_be, digest) leaf encodings
    (merkle-style commitment to the whole tree; sort-and-hash, equivalent for
    commitment purposes, chosen over a deep tree for simplicity).
  - history_root_i = chain: blake2b(history_root_{i-1} || root_{i-1}...) --
    concrete: H_0 = blake2b(snapshot_root_0); H_i = blake2b(H_{i-1} || snapshot_root_i).
    Recomputed from the stored list on every load; a cropped/mixed-up list fails.
- ROLLBACK SCOPE (user decision): protection is against INCOHERENT/PARTIAL rollback --
  states glued from mixed parts of different snapshots. Rolling back to an older
  *valid* snapshot is OUT OF SCOPE (gc deletes old head blobs anyway; a full
  rollback to a remembered-valid state is indistinguishable from a legitimate
  restore). Coherence comes from: snapshot_root must match the index, blob ids must
  exist, entry payload digests must match on read (scromble MAC + blake2b digest).
  Nothing is committed except by the top-level entry (head ptr -> head blob); a
  forged state requires the password (scromble HMAC) -- same threat model as pass.
- Plaintext never touches disk: payloads materialize in memfd_create fds exposed to
  scromble as /proc/<pid>/fd/<fd>; decrypt output read back via stdout pipe.
- Passwords prompted gpg-style (rpassword); confirmed twice on init.
- scromble invoked as subprocess; detected via $SCROMBLE env, PATH, else
  ~/scromble/target/release/scromble then /debug.
- Mutations hold flock on the head file; go through tmp file + rename (atomic).
- gc runs automatically after every head rewrite: deletes blobs not reachable from
  the current head (old head blobs, old entry payloads, partial writes).
- CLI: init, ls, show, insert, rm, cp, mv, edit, verify, gc. Store dir:
  $CRASS_STORE or ~/.crass-store, overridable with -s/--store.

Status:
- scaffold+design committed (91b6ef7)
- TODO: src implementation (main/scromble/store/commands), tests
- note: scromble release build running in bg (b38c37690) for perf later; debug build used for tests
