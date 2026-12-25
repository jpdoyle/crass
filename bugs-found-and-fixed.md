# Bugs found and fixed

## Store locking and concurrent mutations

- **The lock did not survive `head` replacement.** `Store::lock` flocked the
  `head` inode, but every commit replaces `head` with `rename`. A process that
  opened the new inode could lock it while another process still held the old
  inode's lock. This allowed lost updates and could let GC remove a blob that
  another process had just committed.
  - `src/store.rs` now flocks the stable store directory inode instead.
  - Initialization takes that lock and checks for an existing head again after
    waiting, so concurrent `crass init` commands have one winner.
  - Completion-index updates now hold the lock across setting changes, name
    reads, and index replacement.
- **A stale edit could overwrite a concurrent update.** `crass edit` released
  the lock while the editor was running, then unconditionally committed its
  result. The final commit in `src/commands.rs` now checks the entry digest
  against the value that was edited. If another process changed or removed the
  entry, the edit fails with `changed while editing` instead of silently
  discarding the newer value.

## Scromble subprocess handling

- **A noisy child could deadlock decryption.** `decrypt_stdout` read stdout to
  EOF before reading the piped stderr. A child that filled the stderr pipe
  while stdout remained open could block both processes.
  - `src/scromble.rs` now uses `wait_with_output`, which drains stdout and
    stderr concurrently and then checks the exit status.

## Garbage collection and blob enumeration

- **GC reconstructed the wrong path for numeric aliases.** It parsed a directory
  entry name as an integer and then called `remove_file` on the canonical path
  formed from that integer. For example, an entry named `99` caused removal of
  `00000099`, leaving `99` behind.
  - `src/store.rs` now removes the actual `DirEntry` path.
  - Reachability requires the canonical blob name as well as a referenced ID,
    so an alias cannot keep an unrelated directory entry alive.
- **GC ignored removal failures.** The standalone `gc` path used `is_ok()` and
  could report success without deleting anything. Both GC paths now share one
  implementation that propagates directory iteration and removal errors and
  returns the actual removal count.
- **GC loaded the head twice.** The standalone path read the pointer and then
  loaded the head separately. It now uses the `(head blob, head id)` pair from
  one locked load.
- **Verification and ID allocation hid directory errors.** `verify` treated an
  unreadable blob directory as zero stale blobs, and `max_id` treated a read
  failure as an empty directory. Both now return errors.

## Commit and allocation behavior

- **Post-commit maintenance failures produced misleading errors.** GC and the
  automatic completion-index write occur after the head pointer rename. A
  failure there could make a command report failure even though its mutation
  had committed.
  - The pointer rename is now documented in `src/store.rs` as the commit point.
  - Automatic GC and index maintenance failures emit warnings and leave the
    committed mutation intact. Explicit `crass gc` and `crass completion`
    operations still return their own errors.
- **Blob IDs could overflow.** `highest + 1` could panic in debug builds and
  wrap in release builds. Allocation now uses `checked_add` and returns
  `blob id space exhausted` instead.
- **Temporary-directory creation errors were ignored.** Blob, pointer, and
  index writes now propagate failures from `create_dir_all` instead of letting
  a later subprocess or file operation fail with a less useful error.

## Plaintext memory handling

- **Decrypted payloads escaped zeroization.** `PlainBytes::into_vec` returned an
  ordinary `Vec<u8>`, and command buffers were ordinary vectors too. The
  decrypted value could therefore remain in memory after its owner dropped it.
  - `src/scromble.rs`, `src/store.rs`, and `src/commands.rs` now use
    `zeroize::Zeroizing` for owned plaintext buffers, including insert and edit
    buffers.

## Regression coverage

Added CLI tests in `tests/integration.rs` for:

- concurrent initialization and concurrent inserts;
- numeric-alias GC, canonical reachability, and removal errors;
- a scromble wrapper that fills stderr before producing stdout;
- an editor that triggers a concurrent update of the same entry;
- a post-commit GC failure and blob ID counter overflow.

## Intentional limitations retained

- The history list is still unbounded; this is the documented provenance
  tradeoff, not a new regression.
- Rollback to an older valid snapshot remains outside the threat model, as
  described in `README.md`.
- Editors that replace the `/proc` memfd path by rename remain unsupported.
- `insert`, `cp`, and `mv` retain their existing overwrite semantics.
- Filesystem operations use atomic renames but do not fsync file and directory
  contents, so power-loss durability is not claimed.
- Integration tests retain their existing skip behavior when scromble is not
  installed.
- Blob IDs are allocated from the files currently in `blobs/`. If GC removes
  the highest unreferenced ID after a failed write, a later allocation can
  reuse that ID; live references are still protected by the lock and canonical
  reachability checks.

## Verification

- `nix develop --command cargo fmt -- --check` -- passed on the final tree.
- `nix develop --command cargo test` -- passed: 7 unit tests and 11 integration
  tests.
- `nix develop --command cargo clippy --all-targets -- -D warnings` -- passed.
