## crass: scratchpad

(pass-inspired, scromble-backed password manager)

Facts established:
- scromble binary: ~/scromble builds with `nix develop --command cargo build --release`.
  A debug build exists at ~/scromble/target/debug/scromble (version 2.1.3).
- scromble CLI (from src/main.rs):
  - `scromble encrypt [--max-pad-factor F] FILE [OUTFILE]` : password read via rpassword
    (tty, or stdin when piped; README examples rely on `echo pw | scromble ...`),
    plaintext from FILE arg, ciphertext to OUTFILE stdout.
  - `scromble decrypt FILE [OUTFILE]` : MAC check first; destination written only
    after the whole input verifies. Wrong password -> nonzero exit, no output.
  - `scromble decrypt-concat FILES -o OUT` : MAC over the concatenation of parts.
  - algorithms: argon2 pbkdf, xchacha20 stream, blake2b kdf+hmac. Random padding.
- scromble flake uses patched nix/import-cargo-lock.nix (copied into crass/nix/).

Design decisions (crass):
- Store layout (everything on disk is scromble ciphertext):
    <store>/
      head            fixed path, scromble-encrypted JSON {index_id: N}
      blobs/NNNNNNNN  counter-named immutable scromble blobs (entries + index revs)
      tmp/            temp dir for atomic renames (ciphertext only)
- head points at one index blob; index blob is JSON {entries: map path->{id: N}};
  branch names for text become... TODO: see below
- Plaintext never touches disk: entries are materialized in memfd_create fds,
  exposed to scromble as /proc/<pid>/fd/N; decrypt output read back via pipe or memfd.
- Passwords prompted gpg-style (rpassword); confirmed twice on init.
- scromble invoked as subprocess; detected via $SCROMBLE env, PATH, else
  ~/scromble/target/release/scromble, ~/scromble/target/debug/scromble.
- CLI: crass init, ls, show, insert, rm, edit, gc, cp, mv. -p/--password? no: prompt.

Status:
- scaffold done (flake.nix, Cargo.toml, nix/import-cargo-lock.nix copy, .gitignore)
- pending: src implementation, tests, toolchain via nix develop
