//! Encryption engine shared by Muhur's desktop app and command-line tool.
//!
//! Muhur defines no cryptography and no container format of its own. Everything
//! it writes is a standard [age v1](https://age-encryption.org/v1) file, so any
//! other age implementation can open it. This crate adds what an application
//! needs around that: folders, atomic output, progress, cancellation, key
//! storage and defensive unpacking.

mod archive;
mod error;
mod files;
mod keys;
mod output;
mod passphrase;
mod progress;
mod text;

pub use age::secrecy::{ExposeSecret, SecretString};
pub use error::{Error, Result};
pub use files::{Info, Locked, Options, Outcome, decrypt_path, encrypt_path, inspect};
pub use keys::{KeyFile, Recipient, default_key_path, generate_key, load_key, read_public_key};
pub use output::IfExists;
pub use passphrase::{Strength, generate_passphrase, strength};
pub use progress::Progress;
pub use text::{decrypt_text, encrypt_text, inspect_text};

/// How new data is locked.
pub enum Lock {
    Passphrase(SecretString),
    /// Anyone holding one of the matching private keys can open the result.
    Recipients(Vec<Recipient>),
}

/// What is used to open existing data.
pub enum Unlock {
    Passphrase(SecretString),
    Key(KeyFile),
}
