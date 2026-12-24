#![deny(warnings)]

mod commands;
mod scromble;
mod store;

use clap::StructOpt;
use scromble::Passphrase;
use std::path::PathBuf;

#[derive(Debug, clap::StructOpt)]
#[structopt(name = "crass",
about = concat!(
"The Cryptographically Reasonable pASSword manager\n\n",
"pass-like store backed by scromble: every byte on disk (metadata\n",
"included) is scromble-encrypted ciphertext, counter-named and never\n",
"rewritten; plaintext only ever lives in memory (memfd) and the\n",
"terminal. See `README.md` for the design.\n\n",
)
)]
struct Cli {
    /// The store directory. Defaults to $CRASS_STORE or ~/.crass-store
    #[structopt(long, short = 's', global = true, parse(from_os_str))]
    store: Option<PathBuf>,

    #[structopt(subcommand)]
    command: Command,
}

#[derive(Debug, clap::StructOpt)]
enum Command {
    /// Create a new store. Prompts twice for the passphrase.
    Init,

    /// List entry names.
    Ls {
        /// Only names starting with this prefix
        prefix: Option<String>,
    },

    /// Print an entry to stdout (decrypted, raw bytes).
    Show { name: String },

    /// Add an entry: from the value argument, or all of stdin if missing
    /// (eg `echo -n secret | crass insert foo`).
    Insert { name: String, value: Option<String> },

    /// Remove an entry (recommits; gc deletes the old payload).
    #[structopt(alias = "rm")]
    Remove { name: String },

    /// Copy an entry path to another name (same blob; no re-encryption).
    #[structopt(alias = "cp")]
    Copy { from: String, to: String },

    /// Move an entry path to another name.
    #[structopt(alias = "mv")]
    Move { from: String, to: String },

    /// Edit an entry in $EDITOR. Decrypted into an in-memory fd; nothing
    /// touches disk.
    Edit { name: String },

    /// Delete all blobs not reachable from the current head.
    Gc,

    /// Check all commitments (history chain, snapshot root, per-entry
    /// payload digests) and report stale blobs.
    Verify,

    /// Regenerate the untrusted plaintext completion index from the db;
    /// with --track on|off, also set whether new names are added to it
    /// on every mutation (that setting is stored encrypted).
    Completion {
        #[structopt(long)]
        track: Option<String>,
    },
}

fn prompt_pass(prompt: &str) -> Result<String, String> {
    rpassword::prompt_password_stderr(prompt).map_err(|e| format!("reading passphrase failed: {e}"))
}

fn prompt_pass_confirmed() -> Result<Passphrase, String> {
    let pass = prompt_pass("Store passphrase: ")?;
    let confirm = prompt_pass("Repeat passphrase: ")?;
    if pass != confirm {
        return Err("passphrases do not match".to_string());
    }
    Ok(Passphrase::new(pass))
}

fn resolve_store_path(flag: Option<&PathBuf>) -> Result<PathBuf, String> {
    match flag {
        Some(p) => Ok(p.to_path_buf()),
        None => store::default_store_path(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::from_args();
    let root = resolve_store_path(cli.store.as_ref())?;

    match &cli.command {
        Command::Init => {
            // The store password is read inside this arm, so other
            // subcommands never prompt twice.
            let password = prompt_pass_confirmed()?;
            commands::init(root, &password)?;
        }
        Command::Ls { prefix } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::ls(&store, &password, prefix.as_deref())?;
        }
        Command::Show { name } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::show(&store, &password, name)?;
        }
        Command::Insert { name, value } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::insert(&store, &password, name, value.clone())?;
        }
        Command::Remove { name } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::remove(&store, &password, name)?;
        }
        Command::Copy { from, to } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::copy(&store, &password, from, to)?;
        }
        Command::Move { from, to } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::mv(&store, &password, from, to)?;
        }
        Command::Edit { name } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::edit(&store, &password, name)?;
        }
        Command::Gc => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::gc(&store, &password)?;
        }
        Command::Verify => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::verify(&store, &password)?;
        }
        Command::Completion { track } => {
            let password = Passphrase::new(prompt_pass("Store passphrase: ")?);
            let store = store::Store::open(root)?;
            commands::completion(&store, &password, track.clone())?;
        }
    }
    Ok(())
}
