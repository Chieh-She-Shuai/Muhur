use std::io::{Read, Write};

use age::secrecy::SecretString;
use zeroize::Zeroizing;

use crate::{
    Error, Info, Lock, Result, Unlock,
    error::while_decrypting,
    files::{inspect_reader, open_payload, seal},
};

/// Encrypt a message into printable text that survives chat and e-mail.
pub fn encrypt_text(message: &str, lock: &Lock) -> Result<String> {
    let mut out = Vec::new();
    let mut writer = seal(&mut out, lock, true)?;
    writer.write_all(message.as_bytes())?;
    writer.finish()?;
    // The library ends lines the way the system does. A message should be the
    // same text everywhere, and both forms are valid.
    Ok(String::from_utf8(out).expect("armor is ASCII").replace("\r\n", "\n"))
}

pub fn decrypt_text(armored: &str, unlock: &Unlock) -> Result<SecretString> {
    let mut reader = open_payload(armored.trim().as_bytes(), || Ok(unlock))?;
    let mut bytes = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut bytes).map_err(while_decrypting)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Damaged)?;
    Ok(text.to_owned().into())
}

/// Whether some text is an encrypted message, and how it is locked.
pub fn inspect_text(text: &str) -> Result<Info> {
    inspect_reader(text.trim().as_bytes())
}
