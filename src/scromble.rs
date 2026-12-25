use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// A user-typed passphrase. Zeroized on drop.
pub struct Passphrase(SecretString);

impl Passphrase {
    pub fn new(s: String) -> Passphrase {
        Passphrase(SecretString::new(s.into_boxed_str()))
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

/// Plaintext bytes held briefly in memory (eg a decrypted entry payload).
/// Callers should drop them promptly; zeroized on drop.
#[derive(Debug)]
pub struct PlainBytes(SecretBox<Vec<u8>>);

impl PlainBytes {
    pub fn new(b: Vec<u8>) -> PlainBytes {
        PlainBytes(SecretBox::new(b.into()))
    }

    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }

    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        // Keep the escape hatch for callers that need owned bytes, but make
        // the returned allocation zeroize on drop too.
        Zeroizing::new(self.0.expose_secret().clone())
    }
}

/// Locate the `scromble` binary: $SCROMBLE, then PATH, then the usual
/// scromble checkout build dirs.
pub fn find_scromble() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("SCROMBLE") {
        let path = PathBuf::from(&p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("SCROMBLE={p} is not a file"));
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("scromble");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        for subdir in ["target/release", "target/debug"] {
            let candidate = Path::new(&home)
                .join("scromble")
                .join(subdir)
                .join("scromble");
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err("scromble binary not found: set SCROMBLE, or put it on PATH".to_string())
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Write the plaintext into an anonymous in-memory fd (memfd_create), then
/// hand that fd's /proc path to `scromble encrypt`. The plaintext never
/// touches disk; the ciphertext goes straight to `outfile`.
pub fn encrypt_to_file(
    password: &Passphrase,
    plaintext: &[u8],
    outfile: &Path,
) -> Result<(), String> {
    let scromble = find_scromble()?;
    let memfd = memfd::MemfdOptions::new()
        .create("crass-plaintext")
        .map_err(|e| format!("memfd_create failed: {e}"))?;
    memfd
        .as_file()
        .write_all(plaintext)
        .map_err(|e| format!("writing plaintext to memfd failed: {e}"))?;

    let pt_path = format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        memfd.as_file().as_raw_fd()
    );

    let mut child = Command::new(&scromble)
        .arg("encrypt")
        .arg(&pt_path)
        .arg(outfile)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawning scromble failed: {e}"))?;

    {
        let mut stdin = child.stdin.take().expect("stdin was piped");
        stdin
            .write_all(password.expose().as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .map_err(|e| format!("writing passphrase to scromble failed: {e}"))?;
    }
    // stdin dropped here: EOF on the passphrase.

    let status = child
        .wait()
        .map_err(|e| format!("waiting on scromble failed: {e}"))?;
    if !status.success() {
        return Err(format!("scromble encrypt failed ({status})"));
    }
    // memfd stays open until here so the child can always resolve the path.
    Ok(())
}

/// Check the MAC over `ciphertext` and decrypt it. Returns nothing and
/// respects `scromble decrypt`'s own behavior: on a wrong password the
/// destination is never written, and here no plaintext bytes come back.
pub fn decrypt_stdout(password: &Passphrase, ciphertext: &Path) -> Result<PlainBytes, String> {
    let scromble = find_scromble()?;

    let mut child = Command::new(&scromble)
        .arg("decrypt")
        .arg(ciphertext)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawning scromble failed: {e}"))?;

    {
        let mut stdin = child.stdin.take().expect("stdin was piped");
        stdin
            .write_all(password.expose().as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .map_err(|e| format!("writing passphrase to scromble failed: {e}"))?;
    }

    // wait_with_output drains stdout and stderr concurrently. Reading only
    // stdout first can deadlock when a child fills the stderr pipe.
    let output = child
        .wait_with_output()
        .map_err(|e| format!("waiting on scromble failed: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("scromble decrypt failed: {}", err.trim()));
    }
    Ok(PlainBytes::new(output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> Passphrase {
        Passphrase::new(s.to_string())
    }

    #[test]
    fn scromble_roundtrip_through_memfd() {
        let scromble = match find_scromble() {
            Ok(s) => s,
            Err(_) => {
                eprintln!("skipping: scromble binary not found");
                return;
            }
        };
        assert!(scromble.exists());

        let dir = std::env::temp_dir().join(format!("crass-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ct = dir.join("roundtrip.enc");

        let plaintext = b"hello, scromble".to_vec();
        encrypt_to_file(&pw("pw1"), &plaintext, &ct).unwrap();
        assert!(ct.is_file());

        let recovered = decrypt_stdout(&pw("pw1"), &ct).unwrap().into_zeroizing();
        assert_eq!(recovered.as_slice(), plaintext.as_slice());

        let wrong = decrypt_stdout(&pw("pw2"), &ct);
        assert!(wrong.is_err());
        assert!(!wrong.unwrap_err().is_empty());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
