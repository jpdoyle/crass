use blake2b_simd::blake2b;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::scromble::{decrypt_stdout, encrypt_to_file, Passphrase};

pub const HEAD: &str = "head";
pub const BLOBS: &str = "blobs";
pub const TMP: &str = "tmp";
pub const INDEX: &str = "index";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntryRef {
    pub id: u64,
    pub digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HistEntry {
    pub snapshot_root: String,
    pub history_root: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
    /// Whether new entry names are added to the untrusted plaintext
    /// completion index (`index`) on every mutation.
    pub completion_index: bool,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct HeadBlob {
    pub version: u32,
    pub settings: Settings,
    pub entries: BTreeMap<String, EntryRef>,
    pub history: Vec<HistEntry>,
}

#[derive(Serialize, Deserialize)]
struct HeadPtr {
    head: u64,
}

pub struct Store {
    root: PathBuf,
}

pub struct VerifyReport {
    pub entries: usize,
    pub stale: usize,
}

pub fn default_store_path() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("CRASS_STORE") {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set")?;
    Ok(Path::new(&home).join(".crass-store"))
}

pub fn validate_entry_name(name: &str) -> Result<(), String> {
    for part in name.split('/') {
        if matches!(part, "" | "." | "..") {
            return Err(format!(
                "invalid entry name {name:?}: empty, '.', or '..' components \
                 are not allowed"
            ));
        }
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(format!(
            "invalid entry name {name:?}: no leading or trailing '/'"
        ));
    }
    Ok(())
}

impl Store {
    pub fn open(root: PathBuf) -> Result<Store, String> {
        for must_exist in [HEAD, BLOBS, TMP] {
            if !root.join(must_exist).exists() {
                return Err(format!(
                    "{} is not a crass store (missing {})",
                    root.display(),
                    must_exist
                ));
            }
        }
        Ok(Store { root })
    }

    /// Create a fresh store at `root` with an empty index and one head
    /// blob committed as the genesis history entry.
    pub fn create(root: PathBuf, password: &Passphrase) -> Result<Store, String> {
        if root.join(HEAD).exists() {
            return Err(format!("{} is already initialized", root.display()));
        }
        for dir in [BLOBS, TMP] {
            fs::create_dir_all(root.join(dir))
                .map_err(|e| format!("creating {} failed: {e}", root.join(dir).display()))?;
        }

        let blob = HeadBlob {
            version: VERSION,
            settings: Settings {
                completion_index: false,
            },
            entries: BTreeMap::new(),
            history: Vec::new(),
        };
        let store = Store { root };
        let _guard = store.lock()?;
        // Another initializer may have won while this one waited for the
        // directory lock. The first head check above is only a fast path.
        if store.root.join(HEAD).exists() {
            return Err(format!("{} is already initialized", store.root.display()));
        }
        store.recommit(password, blob)?;
        Ok(store)
    }

    fn blob_path(&self, id: u64) -> PathBuf {
        self.root.join(BLOBS).join(format!("{id:08}"))
    }

    /// Largest counter currently present in the blob directory. Partial
    /// writes and unreferenced blobs count, so ids are not reused while those
    /// files exist. GC can remove the highest unreferenced id after a failed
    /// write, so this is not a permanent global sequence.
    fn max_id(&self) -> Result<u64, String> {
        let read = fs::read_dir(self.root.join(BLOBS))
            .map_err(|e| format!("listing blobs failed: {e}"))?;
        let mut max = 0;
        for entry in read {
            let entry = entry.map_err(|e| format!("listing blobs failed: {e}"))?;
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(id) = name.parse::<u64>() {
                    max = max.max(id);
                }
            }
        }
        Ok(max)
    }

    /// Encrypt `bytes` through scromble (plaintext via memfd) into a
    /// counter-named blob. The blob is unreferenced on disk until a head
    /// rewrite points at it; gc removes it if we never get there.
    pub(crate) fn put_blob(&self, password: &Passphrase, bytes: &[u8]) -> Result<u64, String> {
        fs::create_dir_all(self.root.join(TMP))
            .map_err(|e| format!("creating {} failed: {e}", self.root.join(TMP).display()))?;

        let mut highest = self.max_id()?;
        loop {
            let candidate = highest
                .checked_add(1)
                .ok_or_else(|| "blob id space exhausted".to_string())?;
            let path = self.blob_path(candidate);
            let reserved = match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    highest = candidate;
                    continue;
                }
                Err(e) => return Err(format!("reserving {} failed: {e}", path.display())),
            };
            drop(reserved);

            // Overwrite the reserved empty file atomically via the tmp dir.
            scromble_encrypt_tmp(password, bytes, &self.root.join(TMP), &path)?;
            return Ok(candidate);
        }
    }

    fn load_unlocked(&self, password: &Passphrase) -> Result<(HeadBlob, u64), String> {
        let ptr_bytes = decrypt_stdout(password, &self.root.join(HEAD))?;
        let ptr: HeadPtr = serde_json::from_slice(ptr_bytes.expose())
            .map_err(|e| format!("head pointer is not valid JSON: {e}"))?;

        let blob_bytes = decrypt_stdout(password, &self.blob_path(ptr.head))?;
        let blob: HeadBlob = serde_json::from_slice(blob_bytes.expose())
            .map_err(|e| format!("head blob {:#010} is not valid JSON: {e}", ptr.head))?;
        if blob.version != VERSION {
            return Err(format!(
                "unsupported head blob version {} (expected {VERSION})",
                blob.version
            ));
        }
        check_history(&blob.history)?;

        let root = merkle_root(&blob.entries);
        if blob.history.last().map(|h| h.snapshot_root.as_str()) != Some(root.as_str()) {
            return Err(
                "snapshot commitment mismatch: the entries do not hash to the \
                 committed tree root"
                    .to_string(),
            );
        }
        Ok((blob, ptr.head))
    }

    /// Mutate the store: load the head blob, let `mutate` change it,
    /// recommit (new head blob, roots, history entry, head pointer),
    /// then gc and update the plaintext index per settings. Returns
    /// whether anything changed.
    pub fn commit(
        &self,
        password: &Passphrase,
        mutate: impl FnOnce(&mut HeadBlob) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let _guard = self.lock()?;
        self.commit_unlocked(password, mutate)
    }

    fn commit_unlocked(
        &self,
        password: &Passphrase,
        mutate: impl FnOnce(&mut HeadBlob) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let (mut blob, _) = self.load_unlocked(password)?;
        if !mutate(&mut blob)? {
            return Ok(false);
        }
        self.recommit(password, blob)?;
        Ok(true)
    }

    /// Commit a (possibly built-from-scratch) head blob: roots, history
    /// entry, new blob, head pointer, gc, plaintext index.
    fn recommit(&self, password: &Passphrase, mut blob: HeadBlob) -> Result<(), String> {
        let (snapshot_root, history_root) = next_roots(&blob);
        blob.history.push(HistEntry {
            snapshot_root,
            history_root,
        });
        check_history(&blob.history).map_err(|e| format!("internal: {e}"))?;

        let serialized =
            serde_json::to_vec(&blob).map_err(|e| format!("serializing head blob failed: {e}"))?;
        let new_head = self.put_blob(password, &serialized)?;
        self.write_ptr(password, new_head)?;
        // The pointer rename is the commit point. Once it succeeds, a
        // maintenance failure must not make the caller report that the
        // mutation was rolled back when it was actually committed.
        if let Err(e) = self.gc_unlocked(new_head, &blob) {
            eprintln!("warning: automatic garbage collection failed: {e}");
        }
        if blob.settings.completion_index {
            let names: Vec<&str> = blob.entries.keys().map(|s| s.as_str()).collect();
            if let Err(e) = self.write_index(&names) {
                eprintln!("warning: writing completion index failed: {e}");
            }
        }
        Ok(())
    }

    /// Write the (scromble-encrypted) head pointer atomically: encrypt
    /// via scromble to a tmp name, then rename over `head`.
    fn write_ptr(&self, password: &Passphrase, id: u64) -> Result<(), String> {
        fs::create_dir_all(self.root.join(TMP))
            .map_err(|e| format!("creating {} failed: {e}", self.root.join(TMP).display()))?;
        let json = serde_json::to_vec(&HeadPtr { head: id })
            .map_err(|e| format!("writing head pointer failed: {e}"))?;
        let tmp = self
            .root
            .join(TMP)
            .join(format!("ptr{:016x}", rand::random::<u128>()));
        encrypt_to_file(password, &json, &tmp)
            .map_err(|e| format!("encrypting head pointer failed: {e}"))?;
        fs::rename(&tmp, self.root.join(HEAD))
            .map_err(|e| format!("renaming head pointer failed: {e}"))
    }

    /// Delete every blob not reachable from the given head blob: the old
    /// head blob, old entry payloads, and partial writes.
    fn gc_unlocked(&self, head_id: u64, head: &HeadBlob) -> Result<usize, String> {
        let referenced = referenced_set(head_id, head);
        let read = fs::read_dir(self.root.join(BLOBS))
            .map_err(|e| format!("listing blobs failed: {e}"))?;
        let mut removed = 0;
        for entry in read {
            let entry = entry.map_err(|e| format!("listing blobs failed: {e}"))?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                // Not one of our counter names; anything else is left alone.
                continue;
            };
            let Ok(id) = name.parse::<u64>() else {
                continue;
            };
            // Delete only blobs nothing reachable points at; referenced
            // ones stay. Use the actual directory entry path: numeric aliases
            // such as "1" and "00000001" are not interchangeable paths.
            let canonical = name == format!("{id:08}");
            if !canonical || !referenced.contains(&id) {
                fs::remove_file(entry.path())
                    .map_err(|e| format!("removing {} failed: {e}", entry.path().display()))?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Update the tracking setting and regenerate the completion index as
    /// one locked operation. Otherwise a concurrent mutation can update the
    /// index after this command has read its names but before it writes them.
    pub fn completion(
        &self,
        password: &Passphrase,
        track: Option<bool>,
    ) -> Result<(bool, usize), String> {
        let _guard = self.lock()?;
        if let Some(on) = track {
            let (mut blob, _) = self.load_unlocked(password)?;
            blob.settings.completion_index = on;
            self.recommit(password, blob)?;
        }

        let (blob, _) = self.load_unlocked(password)?;
        let names: Vec<&str> = blob.entries.keys().map(|s| s.as_str()).collect();
        self.write_index(&names)?;
        Ok((blob.settings.completion_index, names.len()))
    }

    /// Rewrite the untrusted plaintext completion index (names only) if
    /// the settings ask for it.
    pub(crate) fn write_index(&self, names: &[&str]) -> Result<(), String> {
        fs::create_dir_all(self.root.join(TMP))
            .map_err(|e| format!("creating {} failed: {e}", self.root.join(TMP).display()))?;
        let json = serde_json::to_vec(&names).map_err(|e| format!("{e}"))?;
        let tmp = self
            .root
            .join(TMP)
            .join(format!("idx{:016x}", rand::random::<u128>()));
        {
            let mut f = File::create(&tmp)
                .map_err(|e| format!("creating {} failed: {e}", tmp.display()))?;
            f.write_all(&json)
                .and_then(|_| f.flush())
                .map_err(|e| format!("writing index failed: {e}"))?;
        }
        fs::rename(&tmp, self.root.join(INDEX)).map_err(|e| format!("renaming index failed: {e}"))
    }

    /// Decrypt one entry payload and check it against the committed
    /// digest. Returns `None` if the entry does not exist.
    pub fn entry(
        &self,
        password: &Passphrase,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        validate_entry_name(name)?;
        let _guard = self.lock()?;
        let blob = self.load_unlocked(password)?.0;
        let Some(reference) = blob.entries.get(name) else {
            return Ok(None);
        };
        let payload = decrypt_stdout(password, &self.blob_path(reference.id))?;
        if blake2b(payload.expose()).to_hex().to_string() != reference.digest {
            return Err(format!(
                "payload digest mismatch for {name:?}: the committed digest does \
                 not match the decrypted payload"
            ));
        }
        Ok(Some(payload.into_zeroizing()))
    }

    /// All entry names, sorted.
    pub fn names(&self, password: &Passphrase) -> Result<Vec<String>, String> {
        let _guard = self.lock()?;
        Ok(self
            .load_unlocked(password)?
            .0
            .entries
            .keys()
            .cloned()
            .collect())
    }

    /// Verify the whole store: the commitments (checked by `load`) plus
    /// every entry payload digest. Reports stale (unreferenced) blobs
    /// without touching them; `crass gc` deletes those.
    pub fn verify(&self, password: &Passphrase) -> Result<VerifyReport, String> {
        let _guard = self.lock()?;
        let (blob, head_id) = self.load_unlocked(password)?;
        for (name, reference) in blob.entries.iter() {
            let payload = decrypt_stdout(password, &self.blob_path(reference.id))?;
            if blake2b(payload.expose()).to_hex().to_string() != reference.digest {
                return Err(format!("payload digest mismatch for {name:?}"));
            }
        }

        let mut stale = 0;
        let read = fs::read_dir(self.root.join(BLOBS))
            .map_err(|e| format!("listing blobs failed: {e}"))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("listing blobs failed: {e}"))?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Ok(id) = name.parse::<u64>() else {
                continue;
            };
            let canonical = name == format!("{id:08}");
            let referenced =
                (id == head_id || blob.entries.values().any(|e| e.id == id)) && canonical;
            if !referenced {
                stale += 1;
            }
        }
        Ok(VerifyReport {
            entries: blob.entries.len(),
            stale,
        })
    }

    /// Delete all blobs not reachable from the current head.
    pub fn gc(&self, password: &Passphrase) -> Result<usize, String> {
        let _guard = self.lock()?;
        let (blob, head_id) = self.load_unlocked(password)?;
        self.gc_unlocked(head_id, &blob)
    }

    fn lock(&self) -> Result<File, String> {
        // Lock the store directory, not `head`. Every commit replaces `head`
        // by rename, so locking its inode would let a second process lock the
        // new inode while the first process still holds the old one.
        let file = File::open(&self.root)
            .map_err(|e| format!("opening store directory for locking failed: {e}"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "flock on store directory failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // The fd closes on drop, which releases the lock. The directory inode
        // remains stable when head, blobs, and the completion index are replaced.
        Ok(file)
    }
}

fn referenced_set(head_id: u64, head: &HeadBlob) -> std::collections::BTreeSet<u64> {
    let mut set = std::collections::BTreeSet::new();
    set.insert(head_id);
    for entry in head.entries.values() {
        set.insert(entry.id);
    }
    set
}

/// Merkle-style commitment to the tree: blake2b over the sorted list of
/// length-prefixed (path, blob id, digest) leaf encodings.
pub fn merkle_root(entries: &BTreeMap<String, EntryRef>) -> String {
    let mut input = Vec::new();
    for (path, reference) in entries {
        input.extend_from_slice(&(path.len() as u64).to_be_bytes());
        input.extend_from_slice(path.as_bytes());
        input.extend_from_slice(&reference.id.to_be_bytes());
        input.extend_from_slice(&(reference.digest.len() as u64).to_be_bytes());
        input.extend_from_slice(reference.digest.as_bytes());
    }
    blake2b(&input).to_hex().to_string()
}

/// Roots for a recommit: the committed snapshot root plus the chained
/// history root (H_0 = blake2b(snapshot_root bytes); H_i =
/// blake2b(H_{i-1} || snapshot_root bytes)).
fn next_roots(blob: &HeadBlob) -> (String, String) {
    let snapshot_root = merkle_root(&blob.entries);
    let history_root = match blob.history.last() {
        // The chain runs over hex-encoded roots: H_i = blake2b(H_{i-1} ||
        // snapshot_root_i), with snapshot_root_i the NEW state's root.
        Some(last) => blake2b(
            [last.history_root.as_bytes(), snapshot_root.as_bytes()]
                .concat()
                .as_slice(),
        )
        .to_hex()
        .to_string(),
        None => blake2b(snapshot_root.as_bytes()).to_hex().to_string(),
    };
    (snapshot_root, history_root)
}

/// Check that the stored history roots match a fresh recomputation of
/// the history chain. A list that was cropped, reordered, or mixed up
/// fails here.
pub fn check_history(history: &[HistEntry]) -> Result<(), String> {
    let mut prev: Option<String> = None;
    for (i, entry) in history.iter().enumerate() {
        let expected = match &prev {
            None => blake2b(entry.snapshot_root.as_bytes()).to_hex().to_string(),
            Some(prev_root) => blake2b(
                [prev_root.as_bytes(), entry.snapshot_root.as_bytes()]
                    .concat()
                    .as_slice(),
            )
            .to_hex()
            .to_string(),
        };
        if entry.history_root != expected {
            return Err(format!("history chain mismatch at entry {i}"));
        }
        prev = Some(expected);
    }
    Ok(())
}

// The plaintext goes through an in-memory fd; the ciphertext to a tmp
// name then rename, so no partial blob is ever readable at its final
// counter-named path.
fn scromble_encrypt_tmp(
    password: &Passphrase,
    bytes: &[u8],
    tmp_dir: &Path,
    dest: &Path,
) -> Result<(), String> {
    let tmp = tmp_dir.join(format!("blob{:016x}", rand::random::<u128>()));
    encrypt_to_file(password, bytes, &tmp)?;
    fs::rename(&tmp, dest).map_err(|e| {
        format!(
            "renaming {} to {} failed: {e}",
            tmp.display(),
            dest.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, digest: &str) -> EntryRef {
        EntryRef {
            id,
            digest: digest.to_string(),
        }
    }

    #[test]
    fn merkle_root_is_value_sensitive() {
        let mut a = BTreeMap::new();
        a.insert("a/b".to_string(), entry(1, "aa"));
        a.insert("a/c".to_string(), entry(2, "bb"));

        // Same paths, different digests.
        let mut b = a.clone();
        b.insert("a/c".to_string(), entry(2, "ab"));
        assert_ne!(merkle_root(&a), merkle_root(&b));

        // Same digests, different ids.
        let mut c = a.clone();
        c.insert("a/c".to_string(), entry(3, "bb"));
        assert_ne!(merkle_root(&a), merkle_root(&c));

        // Different paths.
        let mut d = BTreeMap::new();
        d.insert("a/c".to_string(), entry(1, "aa"));
        d.insert("a/b".to_string(), entry(2, "bb"));
        assert_ne!(merkle_root(&a), merkle_root(&d));

        // Deterministic.
        assert_eq!(merkle_root(&a), merkle_root(&a));

        // Path and id boundaries do not run into each other: (path="a", 1)
        // vs (path="a1", no id) cannot collide because every field is
        // length-prefixed.
        let mut e1 = BTreeMap::new();
        e1.insert("a".to_string(), entry(1, "dd"));
        let mut e2 = BTreeMap::new();
        e2.insert("a1".to_string(), entry(1, "dd"));
        assert_ne!(merkle_root(&e1), merkle_root(&e2));
    }

    #[test]
    fn history_chain_detects_mixed_or_cropped_lists() {
        let mk = |rs: &[String]| -> Vec<HistEntry> {
            let mut prev: Option<String> = None;
            rs.iter()
                .map(|sr| {
                    let hr = match &prev {
                        None => blake2b(sr.as_bytes()).to_hex().to_string(),
                        Some(p) => blake2b([p.as_bytes(), sr.as_bytes()].concat().as_slice())
                            .to_hex()
                            .to_string(),
                    };
                    prev = Some(hr.clone());
                    HistEntry {
                        snapshot_root: sr.clone(),
                        history_root: hr,
                    }
                })
                .collect()
        };

        let roots: Vec<String> = (0..4)
            .map(|i| blake2b(format!("root-{i}").as_bytes()).to_hex().to_string())
            .collect();
        let full = mk(&roots);
        assert!(check_history(&full).is_ok());

        // A cropped list recomputes differently: detected.
        let mut cropped = full.clone();
        cropped.remove(1);
        assert!(check_history(&cropped).is_err());

        // A reordered (mixed-up) list: detected.
        let mut mixed = full.clone();
        mixed.swap(1, 2);
        assert!(check_history(&mixed).is_err());

        // A forged history root on the last entry: detected.
        let mut forged = full.clone();
        forged.last_mut().unwrap().history_root = blake2b(b"forged").to_hex().to_string();
        assert!(check_history(&forged).is_err());

        // An old-but-coherent state verifies; full rollback to it is out
        // of scope by design (and gc deletes old head blobs anyway).
        let old = mk(&roots[..2]);
        assert!(check_history(&old).is_ok());
    }

    #[test]
    fn entry_name_validation() {
        assert!(validate_entry_name("a/b/c").is_ok());
        assert!(validate_entry_name("single").is_ok());
        assert!(validate_entry_name("weird name with spaces").is_ok());
        assert!(validate_entry_name("unicode ok: /etc/passwd-like/names").is_ok());
        assert!(validate_entry_name("").is_err());
        assert!(validate_entry_name("a//b").is_err());
        assert!(validate_entry_name("/abs").is_err());
        assert!(validate_entry_name("trailing/").is_err());
        assert!(validate_entry_name("a/./b").is_err());
        assert!(validate_entry_name("a/../b").is_err());
    }

    #[test]
    fn head_blob_json_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert("a".to_string(), entry(5, "xyz"));
        let blob = HeadBlob {
            version: VERSION,
            settings: Settings {
                completion_index: true,
            },
            entries,
            history: vec![HistEntry {
                snapshot_root: "r".to_string(),
                history_root: "c".to_string(),
            }],
        };
        let json = serde_json::to_vec(&blob).unwrap();
        let back: HeadBlob = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.version, VERSION);
        assert!(back.settings.completion_index);
        assert_eq!(back.entries["a"].id, 5);
        assert_eq!(back.history.len(), 1);
    }

    #[test]
    fn referenced_set_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert("a".to_string(), entry(3, "d"));
        entries.insert("b".to_string(), entry(4, "d"));
        let mut set = referenced_set(
            7,
            &HeadBlob {
                version: VERSION,
                settings: Settings {
                    completion_index: false,
                },
                entries,
                history: vec![],
            },
        );
        assert!(set.remove(&7));
        assert!(set.remove(&3));
        assert!(set.remove(&4));
        assert!(!set.remove(&5));
    }

    #[test]
    fn blob_id_overflow_is_reported() {
        let root = std::env::temp_dir().join(format!("crass-overflow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(BLOBS)).unwrap();
        fs::write(root.join(BLOBS).join(u64::MAX.to_string()), b"stale").unwrap();
        let store = Store { root: root.clone() };
        let error = store
            .put_blob(&Passphrase::new("pw".to_string()), b"value")
            .unwrap_err();
        assert!(error.contains("blob id space exhausted"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }
}
