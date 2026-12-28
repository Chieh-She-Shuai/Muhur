use std::{
    borrow::Borrow,
    ffi::OsStr,
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use age::{
    Decryptor, Encryptor,
    armor::{ArmoredReader, ArmoredWriter, Format},
    stream::{StreamReader, StreamWriter},
};

use crate::{
    Error, IfExists, Lock, Progress, Result, Unlock, archive, error::while_decrypting, output,
    passphrase, progress::Tracked,
};

const BUFFER: usize = 128 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Exact destination path. Takes precedence over `folder`.
    pub output: Option<PathBuf>,
    /// Folder to place the result in. By default it goes next to the input.
    pub folder: Option<PathBuf>,
    pub if_exists: IfExists,
    /// Write printable text instead of binary. About a third larger.
    pub armor: bool,
}

#[derive(Debug)]
pub struct Outcome {
    pub path: PathBuf,
    /// Links, sockets and similar that were left out of an encrypted folder.
    pub skipped: Vec<PathBuf>,
    /// Entries whose names this system cannot represent, with the name used.
    pub renamed: Vec<(String, PathBuf)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locked {
    ByPassphrase,
    ToKey { post_quantum: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub locked: Locked,
    pub armored: bool,
}

/// Read how a file is locked from its header. Needs no secret, and says
/// nothing about whether the contents are intact.
pub fn inspect(path: &Path) -> Result<Info> {
    let file = open_regular(path)?;
    inspect_reader(file)
}

pub(crate) fn inspect_reader(reader: impl Read) -> Result<Info> {
    let mut reader = BufReader::new(reader);
    let armored = reader.fill_buf()?.starts_with(b"-----BEGIN");
    let decryptor = parse_header(reader)?;
    let locked = if decryptor.is_scrypt() {
        Locked::ByPassphrase
    } else {
        let has = |tag| decryptor.has_recipient_stanza_tag(tag) == Some(true);
        Locked::ToKey { post_quantum: has("mlkem768x25519") || has("mlkem768p256tagv2") }
    };
    Ok(Info { locked, armored })
}

type Armored<R> = ArmoredReader<BufReader<R>>;

fn parse_header<R: Read>(reader: R) -> Result<Decryptor<Armored<R>>> {
    use io::ErrorKind::{InvalidData, UnexpectedEof};
    Decryptor::new_buffered(ArmoredReader::new(reader)).map_err(|e| match e {
        age::DecryptError::Io(e) if !matches!(e.kind(), InvalidData | UnexpectedEof) => e.into(),
        _ => Error::NotEncrypted,
    })
}

/// Check the header and unwrap the file key. `unlock` is only asked for once
/// the input is known to be an age file.
pub(crate) fn open_payload<R: Read, U: Borrow<Unlock>>(
    reader: R,
    unlock: impl FnOnce() -> Result<U>,
) -> Result<StreamReader<Armored<R>>> {
    let decryptor = parse_header(reader)?;
    let by_passphrase = decryptor.is_scrypt();
    match unlock()?.borrow() {
        Unlock::Passphrase(_) if !by_passphrase => Err(Error::NeedsKey),
        Unlock::Key(_) if by_passphrase => Err(Error::NeedsPassphrase),
        Unlock::Passphrase(secret) => {
            let mut identity = age::scrypt::Identity::new(passphrase::normalized(secret));
            identity.set_max_work_factor(passphrase::MAX_WORK_FACTOR);
            decryptor
                .decrypt(std::iter::once(&identity as &dyn age::Identity))
                .map_err(|e| header_error(e, Error::WrongPassphrase))
        }
        Unlock::Key(key) => {
            decryptor.decrypt(key.identities()).map_err(|e| header_error(e, Error::WrongKey))
        }
    }
}

fn header_error(error: age::DecryptError, wrong_secret: Error) -> Error {
    use age::DecryptError as E;
    match error {
        E::DecryptionFailed | E::KeyDecryptionFailed | E::NoMatchingKeys => wrong_secret,
        E::ExcessiveWork { .. } => Error::ExcessiveWork,
        E::Io(e) => while_decrypting(e),
        _ => Error::Damaged,
    }
}

/// An encrypting writer. Dropping it without `finish` leaves a file that is
/// recognisably truncated.
pub(crate) struct Sealer<W: Write>(StreamWriter<ArmoredWriter<W>>);

impl<W: Write> Sealer<W> {
    pub fn finish(self) -> Result<W> {
        Ok(self.0.finish()?.finish()?)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub(crate) fn seal<W: Write>(writer: W, lock: &Lock, armor: bool) -> Result<Sealer<W>> {
    let format = if armor { Format::AsciiArmor } else { Format::Binary };
    let encryptor = match lock {
        Lock::Passphrase(secret) => {
            if age::secrecy::ExposeSecret::expose_secret(secret).is_empty() {
                return Err(Error::EmptyPassphrase);
            }
            let mut recipient = age::scrypt::Recipient::new(passphrase::normalized(secret));
            recipient.set_work_factor(passphrase::WORK_FACTOR);
            Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))?
        }
        Lock::Recipients(recipients) => {
            Encryptor::with_recipients(recipients.iter().map(|r| r.as_age()))?
        }
    };
    Ok(Sealer(encryptor.wrap_output(ArmoredWriter::wrap_output(writer, format)?)?))
}

/// Encrypt one file or one folder. The original is left untouched.
pub fn encrypt_path(
    source: &Path,
    lock: &Lock,
    options: &Options,
    progress: &Progress,
) -> Result<Outcome> {
    let metadata = fs::metadata(source).map_err(Error::at(source))?;
    let is_dir = metadata.is_dir();
    if !is_dir && !metadata.is_file() {
        return Err(Error::Unsupported(source.into()));
    }
    let name = name_of(source)?;
    let mut encrypted_name = name.clone();
    encrypted_name.push(if is_dir { ".tar.age" } else { ".age" });
    let dest = destination(source, &encrypted_name, options);
    refuse_overlap(source, is_dir, &dest)?;
    refuse_existing(&dest, options.if_exists)?;

    let plan = if is_dir { Some(archive::scan(source, progress)?) } else { None };
    progress.start(plan.as_ref().map_or(metadata.len(), |p| p.total_bytes));

    let mut temp = output::temp_file(&dest, false)?;
    let mut writer = seal(BufWriter::with_capacity(BUFFER, &mut temp), lock, options.armor)?;
    let skipped = match plan {
        Some(plan) => {
            archive::pack(&plan, &name, &mut writer, progress)?;
            plan.skipped
        }
        None => {
            let file = open_regular(source)?;
            io::copy(
                &mut BufReader::with_capacity(BUFFER, Tracked { inner: file, progress }),
                &mut writer,
            )
            .map_err(Error::at(source))?;
            Vec::new()
        }
    };
    writer.finish()?.flush()?;
    progress.check()?;
    let path = output::commit_file(temp, &dest, options.if_exists)?;
    Ok(Outcome { path, skipped, renamed: Vec::new() })
}

/// Decrypt one file. Folders are recognised and unpacked. Nothing appears at
/// the destination until every byte has been authenticated.
pub fn decrypt_path(
    source: &Path,
    unlock: &Unlock,
    options: &Options,
    progress: &Progress,
) -> Result<Outcome> {
    let file = open_regular(source)?;
    progress.start(file.metadata().map_err(Error::at(source))?.len());
    let tracked = Tracked { inner: file, progress };
    let mut payload = open_payload(tracked, || Ok(unlock))?;

    let mut start = Vec::with_capacity(archive::MARKER_LEN);
    (&mut payload)
        .take(archive::MARKER_LEN as u64)
        .read_to_end(&mut start)
        .map_err(while_decrypting)?;
    let is_folder = archive::is_marked(&start);
    let mut contents = io::Cursor::new(start).chain(payload);

    let dest = destination(source, &plain_name(&name_of(source)?, is_folder), options);
    refuse_overlap(source, false, &dest)?;
    refuse_existing(&dest, options.if_exists)?;

    if is_folder {
        let temp = output::temp_dir(&dest)?;
        let unpacked = archive::unpack(&mut contents, temp.path())?;
        progress.check()?;
        let path = output::commit_dir(&unpacked.root, &dest, options.if_exists)?;
        return Ok(Outcome { path, skipped: Vec::new(), renamed: unpacked.renamed });
    }

    let mut temp = output::temp_file(&dest, true)?;
    copy_decrypted(&mut contents, &mut temp)?;
    progress.check()?;
    let path = output::commit_file(temp, &dest, options.if_exists)?;
    Ok(Outcome { path, skipped: Vec::new(), renamed: Vec::new() })
}

/// Like `io::copy`, but tells "the data is damaged" apart from "the disk is full".
pub(crate) fn copy_decrypted(from: &mut impl Read, to: &mut impl Write) -> Result<()> {
    let mut buffer = zeroize::Zeroizing::new(vec![0; BUFFER]);
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buffer[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(while_decrypting(e)),
        }
    }
}

fn open_regular(path: &Path) -> Result<File> {
    // Opening a named pipe would block forever, so look before opening.
    if !fs::metadata(path).map_err(Error::at(path))?.is_file() {
        return Err(Error::Unsupported(path.into()));
    }
    File::open(path).map_err(Error::at(path))
}

fn name_of(path: &Path) -> Result<std::ffi::OsString> {
    if let Some(name) = path.file_name() {
        return Ok(name.into());
    }
    // `.` and `..` have no name of their own.
    let full = path.canonicalize().map_err(Error::at(path))?;
    full.file_name().map(Into::into).ok_or_else(|| Error::Unsupported(path.into()))
}

fn destination(source: &Path, name: &OsStr, options: &Options) -> PathBuf {
    match (&options.output, &options.folder) {
        (Some(output), _) => output.clone(),
        (None, Some(folder)) => folder.join(name),
        (None, None) => beside(source, name),
    }
}

/// A sibling of `source`, also when `source` is `.` or ends in `..`.
fn beside(source: &Path, name: &OsStr) -> PathBuf {
    if source.file_name().is_some() {
        return source.with_file_name(name);
    }
    source.canonicalize().map_or_else(|_| name.into(), |full| full.with_file_name(name))
}

fn plain_name(encrypted: &OsStr, is_folder: bool) -> std::ffi::OsString {
    let path = Path::new(encrypted);
    let strip = |path: &Path, ext: &str| -> Option<PathBuf> {
        let found = path.extension()?.eq_ignore_ascii_case(ext);
        found.then(|| path.with_extension(""))
    };
    match strip(path, "age") {
        Some(plain) if is_folder => strip(&plain, "tar").unwrap_or(plain).into(),
        Some(plain) => plain.into(),
        None => {
            let mut name = encrypted.to_os_string();
            name.push(".decrypted");
            name
        }
    }
}

fn refuse_overlap(source: &Path, source_is_dir: bool, dest: &Path) -> Result<()> {
    let source = source.canonicalize().map_err(Error::at(source))?;
    if dest.canonicalize().is_ok_and(|dest| dest == source) {
        return Err(Error::SameFile(dest.into()));
    }
    if source_is_dir {
        let parent = output::parent_of(dest);
        let parent = parent.canonicalize().map_err(Error::at(parent))?;
        if parent.starts_with(&source) {
            return Err(Error::OutputInsideInput);
        }
    }
    Ok(())
}

/// Report a taken name before spending minutes on the work. The final step
/// checks again without a race.
fn refuse_existing(dest: &Path, policy: IfExists) -> Result<()> {
    let taken = match policy {
        IfExists::Fail => fs::symlink_metadata(dest).is_ok(),
        IfExists::Replace => dest.is_dir(),
        IfExists::Rename => false,
    };
    if taken { Err(Error::AlreadyExists(dest.into())) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names() {
        let p = |s: &str, folder| plain_name(OsStr::new(s), folder).into_string().unwrap();
        assert_eq!(p("a.pdf.age", false), "a.pdf");
        assert_eq!(p("a.pdf.AGE", false), "a.pdf");
        assert_eq!(p("photos.tar.age", true), "photos");
        assert_eq!(p("backup.tar.age", false), "backup.tar");
        assert_eq!(p("photos.age", true), "photos");
        assert_eq!(p("renamed.bin", false), "renamed.bin.decrypted");
    }
}
