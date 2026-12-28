use std::{
    fmt, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

use age::secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{
    Error, IfExists, Lock, Result,
    files::{open_payload, seal},
    output,
};

/// A public key that data can be locked to.
#[derive(Clone)]
pub enum Recipient {
    /// ML-KEM-768 combined with X25519. What Muhur creates.
    PostQuantum(Box<age::pq::Recipient>),
    /// X25519 only. Accepted so existing age users can receive files.
    #[allow(deprecated)]
    Classic(age::x25519::Recipient),
}

impl Recipient {
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::PostQuantum(_))
    }

    pub(crate) fn as_age(&self) -> &dyn age::Recipient {
        match self {
            Self::PostQuantum(key) => key.as_ref(),
            Self::Classic(key) => key,
        }
    }

    /// Parse public keys from free text: one per line, `#` starts a comment.
    pub fn parse_list(text: &str) -> Result<Vec<Self>> {
        key_lines(text).map(str::parse).collect()
    }
}

fn key_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'))
}

impl FromStr for Recipient {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Ok(key) = text.parse() {
            return Ok(Self::PostQuantum(Box::new(key)));
        }
        if let Ok(key) = text.parse() {
            return Ok(Self::Classic(key));
        }
        // Someone may paste a private key by mistake. Never echo that back.
        let shown = if text.to_ascii_uppercase().contains("SECRET") {
            "(this looks like a private key)".into()
        } else {
            let mut short: String = text.chars().take(24).collect();
            if short.len() < text.len() {
                short.push('…');
            }
            short
        };
        Err(Error::BadPublicKey(shown))
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PostQuantum(key) => key.fmt(f),
            Self::Classic(key) => key.fmt(f),
        }
    }
}

enum Identity {
    PostQuantum(Box<age::pq::Identity>),
    Classic(age::x25519::Identity),
}

/// Unlocked private keys, held in memory only.
pub struct KeyFile {
    identities: Vec<Identity>,
}

impl KeyFile {
    pub(crate) fn identities(&self) -> impl Iterator<Item = &dyn age::Identity> {
        self.identities.iter().map(|identity| match identity {
            Identity::PostQuantum(key) => key.as_ref() as &dyn age::Identity,
            Identity::Classic(key) => key,
        })
    }

    #[allow(deprecated)]
    pub fn recipients(&self) -> Vec<Recipient> {
        self.identities
            .iter()
            .map(|identity| match identity {
                Identity::PostQuantum(key) => Recipient::PostQuantum(Box::new(key.to_public())),
                Identity::Classic(key) => Recipient::Classic(key.to_public()),
            })
            .collect()
    }

    fn parse(text: &str) -> Option<Self> {
        let identities = key_lines(text)
            .map(|line| {
                line.parse()
                    .map(|key| Identity::PostQuantum(Box::new(key)))
                    .or_else(|_| line.parse().map(Identity::Classic))
                    .ok()
            })
            .collect::<Option<Vec<_>>>()?;
        (!identities.is_empty()).then_some(Self { identities })
    }
}

/// Where the desktop app and the command-line tool look for the user's key.
pub fn default_key_path() -> Option<PathBuf> {
    Some(dirs::config_dir()?.join("muhur").join("key.age"))
}

fn public_path(key_path: &Path) -> PathBuf {
    key_path.with_extension("pub")
}

/// Create a key pair. The private key is stored encrypted with `passphrase` at
/// `path`, the public key next to it as `.pub`. Existing keys are never
/// replaced: losing one means losing every file locked to it.
pub fn generate_key(path: &Path, passphrase: &SecretString) -> Result<Recipient> {
    if path.exists() {
        return Err(Error::AlreadyExists(path.into()));
    }
    let parent = output::parent_of(path);
    fs::create_dir_all(parent).map_err(Error::at(parent))?;

    let identity = age::pq::Identity::generate();
    let public = Recipient::PostQuantum(Box::new(identity.to_public()));
    let contents = Zeroizing::new(format!(
        "# public key: {public}\n{}\n",
        identity.to_string().expose_secret()
    ));

    let mut temp = output::temp_file(path, true)?;
    let mut writer = seal(&mut temp, &Lock::Passphrase(passphrase.clone()), true)?;
    writer.write_all(contents.as_bytes())?;
    writer.finish()?;
    output::commit_file(temp, path, IfExists::Fail)?;

    let public_path = public_path(path);
    let mut temp = output::temp_file(&public_path, false)?;
    writeln!(temp, "{public}")?;
    output::commit_file(temp, &public_path, IfExists::Replace)?;
    Ok(public)
}

/// The public half of a stored key, without needing its passphrase.
pub fn read_public_key(key_path: &Path) -> Result<Recipient> {
    let path = public_path(key_path);
    let text = fs::read_to_string(&path).map_err(Error::at(&path))?;
    Recipient::parse_list(&text)?.into_iter().next().ok_or(Error::BadKeyFile(path))
}

/// Load a private key file: Muhur's own, or any plain or passphrase-protected
/// identity file made by another age tool. `ask` is only called for the latter.
pub fn load_key(path: &Path, ask: impl FnOnce() -> Result<SecretString>) -> Result<KeyFile> {
    let raw = Zeroizing::new(fs::read(path).map_err(Error::at(path))?);
    if let Some(key) = std::str::from_utf8(&raw).ok().and_then(KeyFile::parse) {
        return Ok(key);
    }
    let unlock = || ask().map(crate::Unlock::Passphrase);
    let mut reader = match open_payload(&raw[..], unlock) {
        Ok(reader) => reader,
        Err(Error::NotEncrypted | Error::NeedsKey) => return Err(Error::BadKeyFile(path.into())),
        Err(e) => return Err(e),
    };
    let mut text = Zeroizing::new(String::new());
    reader.read_to_string(&mut text).map_err(|_| Error::Damaged)?;
    KeyFile::parse(&text).ok_or_else(|| Error::BadKeyFile(path.into()))
}
