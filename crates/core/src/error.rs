use std::{io, path::PathBuf};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong, kept as data so each front end can word it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("this key cannot open the file")]
    WrongKey,
    #[error("the file is locked with a passphrase, not a key")]
    NeedsPassphrase,
    #[error("the file is locked to a key, not a passphrase")]
    NeedsKey,
    #[error("the data is damaged, incomplete or was tampered with")]
    Damaged,
    #[error("this is not an age-encrypted file")]
    NotEncrypted,
    #[error("the file asks for an unreasonable amount of work to open")]
    ExcessiveWork,
    #[error("the passphrase is empty")]
    EmptyPassphrase,
    #[error("no recipient was given")]
    NoRecipients,
    #[error("not a valid public key: {0}")]
    BadPublicKey(String),
    #[error("post-quantum and classic public keys cannot be combined for one file")]
    MixedRecipients,
    #[error("no usable private key in {0}")]
    BadKeyFile(PathBuf),
    #[error("already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("input and output are the same file: {0}")]
    SameFile(PathBuf),
    #[error("the output would be written inside the folder being encrypted")]
    OutputInsideInput,
    #[error("neither a regular file nor a folder: {0}")]
    Unsupported(PathBuf),
    #[error("changed while it was being read: {0}")]
    ChangedWhileReading(PathBuf),
    #[error("the archive contains an unsafe entry: {0}")]
    UnsafeArchive(String),
    #[error("cancelled")]
    Cancelled,
    #[error("{path}: {source}")]
    Path { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Io(io::Error),
}

impl Error {
    /// Attach the path an I/O error happened at.
    pub(crate) fn at(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |source| match Self::from(source) {
            Self::Io(source) => Self::Path { path, source },
            other => other,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        // Our own errors travel through `Read`/`Write` wrapped in `io::Error`.
        if error.get_ref().is_some_and(|inner| inner.is::<Self>()) {
            let inner = error.into_inner().expect("checked above");
            return *inner.downcast::<Self>().expect("checked above");
        }
        Self::Io(error)
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::other(error)
    }
}

impl From<age::EncryptError> for Error {
    fn from(error: age::EncryptError) -> Self {
        match error {
            age::EncryptError::Io(error) => error.into(),
            age::EncryptError::MissingRecipients => Self::NoRecipients,
            age::EncryptError::IncompatibleRecipients { .. } => Self::MixedRecipients,
            other => Self::Io(io::Error::other(other.to_string())),
        }
    }
}

/// Errors found while reading decrypted data. age reports a failed
/// authentication tag or a missing final chunk as a plain I/O error.
pub(crate) fn while_decrypting(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => match Error::from(error) {
            Error::Io(_) => Error::Damaged,
            ours => ours,
        },
        _ => error.into(),
    }
}
