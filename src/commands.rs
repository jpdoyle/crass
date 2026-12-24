use blake2b_simd::blake2b;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::Command;

use crate::scromble::Passphrase;
use crate::store::{self, EntryRef, HeadBlob, Store};

pub fn init(root: PathBuf, password: &Passphrase) -> Result<(), String> {
    store::Store::create(root, password)?;
    println!("Store initialized.");
    Ok(())
}

pub fn ls(store: &Store, password: &Passphrase, prefix: Option<&str>) -> Result<(), String> {
    for name in store.names(password)? {
        let show = match prefix {
            Some(p) => name.starts_with(p),
            None => true,
        };
        if show {
            println!("{name}");
        }
    }
    Ok(())
}

pub fn show(store: &Store, password: &Passphrase, name: &str) -> Result<(), String> {
    let payload = match store.entry(password, name)? {
        Some(p) => p,
        None => return Err(format!("no entry {name:?}")),
    };
    let mut stdout = std::io::stdout();
    stdout
        .write_all(&payload)
        .map_err(|e| format!("writing to stdout failed: {e}"))?;
    Ok(())
}

pub fn insert(
    store: &Store,
    password: &Passphrase,
    name: &str,
    value: Option<String>,
) -> Result<(), String> {
    store::validate_entry_name(name)?;
    let data = match value {
        Some(v) => v.into_bytes(),
        None => {
            let mut stdin = std::io::stdin();
            let mut buf = Vec::new();
            stdin
                .read_to_end(&mut buf)
                .map_err(|e| format!("reading stdin failed: {e}"))?;
            buf
        }
    };
    let name = name.to_string();
    let display = name.clone();
    store.commit(password, move |blob| {
        let id = store.put_blob(password, &data)?;
        blob.entries.insert(
            name,
            EntryRef {
                id,
                digest: blake2b(&data).to_hex().to_string(),
            },
        );
        Ok(true)
    })?;
    println!("Inserted {display:?}.");
    Ok(())
}

pub fn remove(store: &Store, password: &Passphrase, name: &str) -> Result<(), String> {
    store::validate_entry_name(name)?;
    let name = name.to_string();
    let display = name.clone();
    let removed = store.commit(password, move |blob| {
        Ok(blob.entries.remove(&name).is_some())
    })?;
    if !removed {
        return Err(format!("no entry {display:?}"));
    }
    println!("Removed {display:?}.");
    Ok(())
}

pub fn copy(store: &Store, password: &Passphrase, from: &str, to: &str) -> Result<(), String> {
    store::validate_entry_name(from)?;
    store::validate_entry_name(to)?;
    let (from, to) = (from.to_string(), to.to_string());
    let (df, dt) = (from.clone(), to.clone());
    store.commit(password, move |blob| match blob.entries.get(&from) {
        None => Err(format!("no entry {from:?}")),
        Some(reference) => {
            blob.entries.insert(to, reference.clone());
            Ok(true)
        }
    })?;
    println!("Copied {df:?} to {dt:?}.");
    Ok(())
}

pub fn mv(store: &Store, password: &Passphrase, from: &str, to: &str) -> Result<(), String> {
    store::validate_entry_name(from)?;
    store::validate_entry_name(to)?;
    let (from, to) = (from.to_string(), to.to_string());
    let (df, dt) = (from.clone(), to.clone());
    store.commit(password, move |blob| match blob.entries.remove(&from) {
        None => Err(format!("no entry {from:?}")),
        Some(reference) => {
            blob.entries.insert(to, reference);
            Ok(true)
        }
    })?;
    println!("Moved {df:?} to {dt:?}.");
    Ok(())
}

/// Gpg-style edit flow: decrypt the entry into an anonymous in-memory fd
/// (never disk), open it in $EDITOR via its /proc path, then, if the
/// editor changed it, recommit through scromble.
pub fn edit(store: &Store, password: &Passphrase, name: &str) -> Result<(), String> {
    let old = match store.entry(password, name)? {
        Some(p) => p,
        None => return Err(format!("no entry {name:?}")),
    };

    let memfd = memfd::MemfdOptions::new()
        .create("crass-entry")
        .map_err(|e| format!("memfd_create failed: {e}"))?;
    memfd
        .as_file()
        .write_all(&old)
        .map_err(|e| format!("writing entry to memfd failed: {e}"))?;
    let fd = memfd.as_file().as_raw_fd();
    let pt_path = format!("/proc/{}/fd/{}", std::process::id(), fd);

    let status = Command::new("/bin/sh")
        .arg("-c")
        // $EDITOR word-splits, so "editor --flags" works; the path has no
        // spaces (it is a /proc fd path). Defaults to vi.
        .arg(format!("exec ${{EDITOR:-vi}} {pt_path}"))
        .status()
        .map_err(|e| format!("running editor failed: {e}"))?;
    if !status.success() {
        return Err(format!("editor exited with {status}; store not modified"));
    }

    // The editor wrote through its own file description of the same
    // memfd inode; read our fd back from the start.
    let mut f = memfd.as_file();
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seeking memfd failed: {e}"))?;
    let mut new = Vec::new();
    f.read_to_end(&mut new)
        .map_err(|e| format!("reading memfd back failed: {e}"))?;

    if new == old {
        println!("No changes.");
        return Ok(());
    }

    let name = name.to_string();
    let display = name.clone();
    store.commit(password, move |blob| {
        let id = store.put_blob(password, &new)?;
        blob.entries.insert(
            name,
            EntryRef {
                id,
                digest: blake2b(&new).to_hex().to_string(),
            },
        );
        Ok(true)
    })?;
    println!("Updated {display:?}.");
    Ok(())
}

pub fn gc(store: &Store, password: &Passphrase) -> Result<(), String> {
    let removed = store.gc(password)?;
    println!("Removed {removed} unreferenced blobs.");
    Ok(())
}

pub fn verify(store: &Store, password: &Passphrase) -> Result<(), String> {
    let report = store.verify(password)?;
    println!("OK: {} entries checked.", report.entries);
    if report.stale > 0 {
        println!(
            "{} stale blobs (run `crass gc` to delete them).",
            report.stale
        );
    }
    Ok(())
}

/// Regenerate the untrusted plaintext completion index from the db; with
/// --track on|off, also update the (encrypted) setting that controls
/// whether new names are added to it on every mutation.
pub fn completion(
    store: &Store,
    password: &Passphrase,
    track: Option<String>,
) -> Result<(), String> {
    if let Some(t) = track {
        let on = match t.as_str() {
            "on" => true,
            "off" => false,
            other => return Err(format!("--track must be on or off (got {other:?})")),
        };
        store.commit(password, move |blob: &mut HeadBlob| {
            blob.settings.completion_index = on;
            Ok(true)
        })?;
    }

    // The index itself is written by the commit above when the setting is
    // on; regenerating here means an explicit `crass completion` writes one
    // snapshot regardless of the setting.
    let tracked = store.settings(password)?.completion_index;
    println!(
        "completion index tracking: {}.",
        if tracked { "on" } else { "off" }
    );

    let names = store.names(password)?;
    let names: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    store.write_index(&names)?;
    println!("Wrote {} names to the completion index.", names.len());
    Ok(())
}
