//! End-to-end tests: run the built `crass` binary against a temporary
//! store, driving it the way a user would (passphrase over stdin, flag
//! for the store dir). Skips itself if the scromble binary is not found.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_crass");

type Env = Vec<(String, String)>;

fn find_scromble() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SCROMBLE") {
        let path = PathBuf::from(p);
        return path.is_file().then_some(path);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("scromble");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        for subdir in ["target/release", "target/debug"] {
            let candidate = PathBuf::from(&home)
                .join("scromble")
                .join(subdir)
                .join("scromble");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn temp_store(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("crass-it-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sets up a store with the given passphrase. Returns the store dir, the
/// environment to pass every child command, and an initializer that has
/// already run `crass init` (which prompts twice).
fn setup(tag: &str, pw: &[u8]) -> Option<(PathBuf, Env)> {
    let Some(scromble) = find_scromble() else {
        eprintln!("skipping: scromble binary not found");
        return None;
    };
    let store = temp_store(tag);
    // SCROMBLE always names the located binary; harmless when it is the
    // same one PATH would reach.
    let env: Env = vec![(
        "SCROMBLE".to_string(),
        scromble.to_string_lossy().into_owned(),
    )];
    // init prompts for the passphrase twice.
    let stdin = {
        let mut s = pw.to_vec();
        s.extend_from_slice(pw);
        s
    };
    crass_ok(&["init"], &stdin, &store, &env);
    Some((store, env))
}

fn crass(args: &[&str], stdin: &[u8], store: &PathBuf, env: &Env) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args).arg("--store").arg(store);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn crass");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin)
        .expect("write stdin");
    child.wait_with_output().expect("wait crass")
}

fn crass_ok(args: &[&str], stdin: &[u8], store: &PathBuf, env: &Env) -> Vec<u8> {
    let out = crass(args, stdin, store, env);
    assert!(
        out.status.success(),
        "crass {args:?} failed: stderr={} stdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    out.stdout
}

fn blobs(store: &Path) -> Vec<String> {
    std::fs::read_dir(store.join("blobs"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.parse::<u64>().is_ok())
        .collect()
}

fn cleanup(store: &PathBuf) {
    let _ = std::fs::remove_dir_all(store);
}

#[test]
fn end_to_end_flow() {
    let pw = b"correct-horse\n";
    let Some((store, env)) = setup("flow", pw) else {
        return;
    };

    // Re-init fails: the store already has a head.
    assert!(!crass(&["init"], pw, &store, &env).status.success());

    // insert: from a value arg (stdin's first line is the passphrase);
    // and from stdin (passphrase line first, then the value bytes).
    crass_ok(&["insert", "first", "v1"], pw, &store, &env);
    crass_ok(
        &["insert", "nested/path"],
        &b"correct-horse\nmulti\nline\nvalue\n"[..],
        &store,
        &env,
    );

    // show round-trips the raw bytes (no trailing newline is added).
    assert_eq!(crass_ok(&["show", "first"], pw, &store, &env), b"v1");
    assert_eq!(
        crass_ok(&["show", "nested/path"], pw, &store, &env),
        b"multi\nline\nvalue\n"
    );

    // ls lists entries.
    crass_ok(&["ls"], pw, &store, &env);

    // mv: old name gone, new name works; blob ids untouched (same blob,
    // no re-encryption).
    let ids_before = blobs(&store);
    crass_ok(&["mv", "first", "moved/first"], pw, &store, &env);
    assert!(!crass(&["show", "first"], pw, &store, &env).status.success());
    assert_eq!(crass_ok(&["show", "moved/first"], pw, &store, &env), b"v1");
    let ids_after = blobs(&store);
    // mv re-commits (a new head blob, same entry payload); the previous
    // head blob is gone in the automatic gc. Net: same blob count.
    assert_eq!(ids_after.len(), ids_before.len());
    assert_eq!(
        ids_before.iter().filter(|i| !ids_after.contains(i)).count(),
        1,
        "exactly the previous head blob is replaced"
    );

    // cp: both names work off the same blob.
    crass_ok(&["cp", "moved/first", "copy/first"], pw, &store, &env);
    assert_eq!(crass_ok(&["show", "copy/first"], pw, &store, &env), b"v1");

    // verify: all commitments hold.
    let out = String::from_utf8_lossy(&crass_ok(&["verify"], pw, &store, &env)).into_owned();
    assert!(out.contains("OK:"), "verify output: {out}");
    assert!(out.contains("3 entries"), "verify output: {out}");

    // rm of one of two names pointing at the same blob: the payload is
    // still reachable, so only the old head blob is replaced (net: same
    // count).
    let n_before = blobs(&store).len();
    crass_ok(&["rm", "copy/first"], pw, &store, &env);
    assert!(!crass(&["show", "copy/first"], pw, &store, &env)
        .status
        .success());
    let n_after = blobs(&store).len();
    assert_eq!(n_after, n_before, "shared payload stays reachable");

    // rm of the last name for that payload: the payload and the old
    // head blob go away in the commit's automatic gc. By design nothing
    // is committed except by the top-level head pointer, so anything
    // not reachable is deleted.
    crass_ok(&["rm", "moved/first"], pw, &store, &env);
    assert!(!crass(&["show", "moved/first"], pw, &store, &env)
        .status
        .success());
    let n_last = blobs(&store).len();
    assert_eq!(n_last, n_before - 1, "unreachable payload is deleted");

    // A wrong passphrase fails every read.
    assert!(!crass(&["show", "moved/first"], b"wrong\n", &store, &env)
        .status
        .success());
    assert!(!crass(&["ls"], b"wrong\n", &store, &env).status.success());

    cleanup(&store);
}

#[test]
fn edit_via_memfd_and_editor() {
    let pw = b"editing-pw\n";
    let Some((store, env)) = setup("edit", pw) else {
        return;
    };
    let dir = temp_store("edit-helpers");

    // An editor that overwrites the fd file: the payload changes.
    let editor = dir.join("fake-editor.sh");
    std::fs::write(&editor, "#!/bin/sh\nprintf 'edited-value' > \"$1\"\n").unwrap();
    let mut perms = std::fs::metadata(&editor).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o755);
    std::fs::set_permissions(&editor, perms).unwrap();

    crass_ok(&["insert", "ed", "old-value\n"], pw, &store, &env);
    let edit_env: Env = vec![("EDITOR".to_string(), editor.to_string_lossy().into_owned())];
    let out = crass(&["edit", "ed"], pw, &store, &edit_env);
    assert!(
        out.status.success(),
        "edit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(crass_ok(&["show", "ed"], pw, &store, &env), b"edited-value");

    // An editor that exits without writing: no new commit.
    let no_op = dir.join("no-op-editor.sh");
    std::fs::write(&no_op, "#!/bin/sh\nexit 0\n").unwrap();
    let mut perms = std::fs::metadata(&no_op).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&no_op, perms).unwrap();
    let before = blobs(&store).len();
    let noop_env: Env = vec![("EDITOR".to_string(), no_op.to_string_lossy().into_owned())];
    let out = crass(&["edit", "ed"], pw, &store, &noop_env);
    assert!(
        out.status.success(),
        "no-op edit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        blobs(&store).len(),
        before,
        "no-change edit must not commit"
    );

    // A failing editor: the store is not modified.
    let fail = dir.join("fail-editor.sh");
    std::fs::write(&fail, "#!/bin/sh\nexit 3\n").unwrap();
    let mut perms = std::fs::metadata(&fail).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fail, perms).unwrap();
    let fail_env: Env = vec![("EDITOR".to_string(), fail.to_string_lossy().into_owned())];
    let out = crass(&["edit", "ed"], pw, &store, &fail_env);
    assert!(!out.status.success());

    cleanup(&dir);
    cleanup(&store);
}

#[test]
fn completion_index_setting() {
    let pw = b"completion-pw\n";
    let Some((store, env)) = setup("completion", pw) else {
        return;
    };

    // Tracking off by default (the setting itself is encrypted): no
    // plaintext index is written on mutations.
    crass_ok(&["insert", "one", "1"], pw, &store, &env);
    assert!(!store.join("index").exists());

    // Turn tracking on.
    crass_ok(&["completion", "--track", "on"], pw, &store, &env);
    let names = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    assert!(names.contains("one"), "index: {names}");

    // New names are added while tracking is on; rm removes them.
    crass_ok(&["insert", "two", "2"], pw, &store, &env);
    let names = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    assert!(
        names.contains("one") && names.contains("two"),
        "index: {names}"
    );
    crass_ok(&["rm", "one"], pw, &store, &env);
    let names = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    assert!(
        names.contains("two") && !names.contains("one"),
        "index: {names}"
    );

    // Turn tracking off: no plaintext updates on mutations afterwards.
    crass_ok(&["completion", "--track", "off"], pw, &store, &env);
    let before = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    crass_ok(&["insert", "three", "3"], pw, &store, &env);
    let after = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    assert_eq!(before, after, "tracking off: index unchanged");

    // One-shot regeneration without tracking.
    crass_ok(&["completion"], pw, &store, &env);
    let names = String::from_utf8_lossy(&std::fs::read(store.join("index")).unwrap()).into_owned();
    assert!(
        names.contains("three") && names.contains("two"),
        "index: {names}"
    );

    cleanup(&store);
}

#[test]
fn tampering_fails_loudly() {
    let pw = b"tamper-pw\n";
    let Some((store, env)) = setup("tamper", pw) else {
        return;
    };
    crass_ok(&["insert", "keepme", "data"], pw, &store, &env);
    crass_ok(&["verify"], pw, &store, &env);
    crass_ok(&["verify"], pw, &store, &env);

    // Flipping a byte in any blob fails loudly (scromble MAC), never
    // silently: show and verify both fail.
    let blob_path = store.join("blobs").join(blobs(&store)[0].clone());
    let orig = std::fs::read(&blob_path).unwrap();
    let mut tampered = orig.clone();
    tampered[10] ^= 0xff;
    std::fs::write(&blob_path, &tampered).unwrap();
    assert!(!crass(&["show", "keepme"], pw, &store, &env)
        .status
        .success());
    assert!(!crass(&["verify"], pw, &store, &env).status.success());

    // Restored, everything verifies again.
    std::fs::write(&blob_path, &orig).unwrap();
    crass_ok(&["verify"], pw, &store, &env);

    // A truncated head pointer fails too.
    std::fs::write(store.join("head"), b"").unwrap();
    assert!(!crass(&["ls"], pw, &store, &env).status.success());

    cleanup(&store);
}

#[test]
fn entry_name_rules() {
    let pw = b"names-pw\n";
    let Some((store, env)) = setup("names", pw) else {
        return;
    };
    for bad in ["", "a//b", "/abs", "trailing/", "a/./b", "a/../b", "."] {
        if bad.is_empty() {
            // insert with an empty name: clap still takes it; the store
            // must refuse it.
            assert!(!crass(&["insert", bad], b"x", &store, &env).status.success());
            continue;
        }
        assert!(
            !crass(&["insert", bad], b"x", &store, &env).status.success(),
            "insert {bad:?} must be refused"
        );
    }
    // show with an invalid name also fails.
    assert!(!crass(&["show", "/abs"], pw, &store, &env).status.success());
    cleanup(&store);
}
