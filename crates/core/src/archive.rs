//! Folders travel as an ordinary tar stream inside the encrypted file, so
//! `age -d folder.tar.age | tar x` works without Muhur.
//!
//! A leading comment record, the same device `git archive` uses, marks streams
//! made from a folder. A `.tar` that someone encrypted as a file has no such
//! record and is returned as the file it was.

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tar::{EntryType, Header};
use walkdir::WalkDir;

use crate::{
    Error, Progress, Result, error::while_decrypting, files::copy_decrypted, output,
    progress::Tracked,
};

/// A pax record: its own length in decimal, a space, `key=value`, a newline.
const RECORD: &[u8] = b"27 comment=muhur-folder-v1\n";
const BLOCK: usize = 512;
pub(crate) const MARKER_LEN: usize = 2 * BLOCK;

pub(crate) struct Plan {
    entries: Vec<Item>,
    pub total_bytes: u64,
    pub skipped: Vec<PathBuf>,
}

struct Item {
    path: PathBuf,
    /// Relative to the folder being packed. Empty for the folder itself.
    relative: PathBuf,
    is_dir: bool,
}

/// List the folder first: progress needs a total, and the output file, which
/// may land beside it, must not be picked up.
pub(crate) fn scan(root: &Path, progress: &Progress) -> Result<Plan> {
    let mut plan = Plan { entries: Vec::new(), total_bytes: 0, skipped: Vec::new() };
    // `root` itself may be a link to a folder. Links inside are not followed.
    let resolved = root.canonicalize().map_err(Error::at(root))?;
    for entry in WalkDir::new(&resolved).sort_by_file_name() {
        progress.check()?;
        let entry = entry.map_err(|e| {
            let path = e.path().unwrap_or(root).to_path_buf();
            Error::at(path)(e.into())
        })?;
        let kind = entry.file_type();
        let relative = entry.path().strip_prefix(&resolved).expect("below root").to_path_buf();
        if !kind.is_dir() && !kind.is_file() {
            plan.skipped.push(root.join(relative));
            continue;
        }
        if kind.is_file() {
            let size = entry.metadata().map_err(|e| Error::at(entry.path())(e.into()))?.len();
            plan.total_bytes += size;
        }
        plan.entries.push(Item { path: entry.into_path(), relative, is_dir: kind.is_dir() });
    }
    Ok(plan)
}

pub(crate) fn pack(
    plan: &Plan,
    name: &OsStr,
    writer: &mut impl Write,
    progress: &Progress,
) -> Result<()> {
    writer.write_all(&marker())?;
    let mut tar = tar::Builder::new(writer);
    for item in &plan.entries {
        progress.check()?;
        let archived = if item.relative.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            Path::new(name).join(&item.relative)
        };
        if item.is_dir {
            let metadata = fs::metadata(&item.path).map_err(Error::at(&item.path))?;
            let mut header = header_for(&metadata, EntryType::Directory, 0);
            tar.append_data(&mut header, &archived, io::empty()).map_err(Error::at(&item.path))?;
            continue;
        }
        let file = File::open(&item.path).map_err(Error::at(&item.path))?;
        let metadata = file.metadata().map_err(Error::at(&item.path))?;
        if !metadata.is_file() {
            return Err(Error::ChangedWhileReading(item.path.clone()));
        }
        // The size is written before the contents, so a file that grows or
        // shrinks meanwhile would corrupt everything after it.
        let size = metadata.len();
        let mut header = header_for(&metadata, EntryType::Regular, size);
        let exact =
            Exactly { inner: Tracked { inner: file, progress }, left: size, path: &item.path };
        tar.append_data(&mut header, &archived, BufReader::with_capacity(128 * 1024, exact))
            .map_err(Error::at(&item.path))?;
    }
    tar.finish()?;
    Ok(())
}

/// Owner names and ids are left out: they say something about the sender and
/// mean nothing on another machine.
fn header_for(metadata: &fs::Metadata, kind: EntryType, size: u64) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(kind);
    header.set_size(size);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mode(mode_of(metadata));
    let modified = metadata.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    header.set_mtime(modified.map_or(0, |d| d.as_secs()));
    header
}

#[cfg(unix)]
fn mode_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() { 0o755 } else { 0o644 }
}

struct Exactly<'a, R> {
    inner: R,
    left: u64,
    path: &'a Path,
}

impl<R: Read> Read for Exactly<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let limit = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.inner.read(&mut buf[..limit])?;
        if n == 0 {
            return Err(Error::ChangedWhileReading(self.path.into()).into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

fn marker() -> [u8; MARKER_LEN] {
    let mut header = Header::new_ustar();
    header.set_entry_type(EntryType::XGlobalHeader);
    header.set_path("pax_global_header").expect("short name");
    header.set_size(RECORD.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    let mut out = [0; MARKER_LEN];
    out[..BLOCK].copy_from_slice(header.as_bytes());
    out[BLOCK..BLOCK + RECORD.len()].copy_from_slice(RECORD);
    out
}

pub(crate) fn is_marked(start: &[u8]) -> bool {
    start == marker()
}

pub(crate) struct Unpacked {
    pub root: PathBuf,
    pub renamed: Vec<(String, PathBuf)>,
}

/// Unpack into `target`, a directory just created for this purpose.
///
/// The archive may come from someone else, so it decides very little: only
/// plain files and folders are created, all of them below `target`, and
/// nothing is written through a link or over an existing file.
pub(crate) fn unpack(reader: &mut impl Read, target: &Path) -> Result<Unpacked> {
    let mut renamed = Vec::new();
    let mut root: Option<OsString> = None;
    let mut folders = Vec::new();
    let mut created = HashSet::new();

    for entry in tar::Archive::new(&mut *reader).entries().map_err(while_decrypting)? {
        let mut entry = entry.map_err(bad_archive)?;
        let kind = entry.header().entry_type();
        if kind == EntryType::XGlobalHeader {
            continue;
        }
        let raw = entry.path_bytes().into_owned();
        let shown = String::from_utf8_lossy(&raw).into_owned();
        if !kind.is_dir() && !kind.is_file() {
            return Err(Error::UnsafeArchive(shown));
        }
        let (mut relative, changed) =
            safe_path(&raw).ok_or_else(|| Error::UnsafeArchive(shown.clone()))?;

        // Everything belongs to one top-level folder.
        let first = relative.iter().next().expect("not empty").to_os_string();
        if root.get_or_insert_with(|| first.clone()) != &first {
            return Err(Error::UnsafeArchive(shown));
        }

        let header = entry.header();
        let mode = header.mode().unwrap_or(0o644);
        let modified = UNIX_EPOCH.checked_add(Duration::from_secs(header.mtime().unwrap_or(0)));
        let path = target.join(&relative);
        if kind.is_dir() {
            fs::create_dir_all(&path).map_err(Error::at(&path))?;
            folders.push((path, mode, modified));
        } else {
            let parent = output::parent_of(&path).to_path_buf();
            if !created.contains(&parent) {
                fs::create_dir_all(&parent).map_err(Error::at(&parent))?;
                created.insert(parent);
            }
            let (mut file, path) = create_unique(&path)?;
            copy_decrypted(&mut entry, &mut file)?;
            if let Some(time) = modified {
                let _ = file.set_modified(time);
            }
            set_mode(&path, mode);
            relative = path.strip_prefix(target).expect("below target").into();
        }
        if changed || (!kind.is_dir() && relative.file_name() != target_name(&raw).as_deref()) {
            renamed.push((shown, relative));
        }
    }
    // The tar format ends before the encrypted stream does. Reading on is what
    // proves that the end was not cut off.
    copy_decrypted(reader, &mut io::sink())?;

    // Deepest first, since adding files changes a folder's timestamp.
    for (path, mode, modified) in folders.into_iter().rev() {
        set_dir_time(&path, modified);
        set_mode(&path, mode | 0o700);
    }
    let root = root.ok_or(Error::Damaged)?;
    Ok(Unpacked { root: target.join(root), renamed })
}

/// tar reports malformed structure as `Other`. After authentication that can
/// only mean the archive was made that way.
fn bad_archive(error: io::Error) -> Error {
    match while_decrypting(error) {
        Error::Io(e) if e.kind() == io::ErrorKind::Other => Error::Damaged,
        other => other,
    }
}

fn target_name(raw: &[u8]) -> Option<OsString> {
    os_name(raw.split(|b| *b == b'/').rfind(|part| !part.is_empty())?)
}

/// Turn an archive path into a relative path below the target, or refuse it.
/// The flag says whether a name had to be altered for this system.
fn safe_path(raw: &[u8]) -> Option<(PathBuf, bool)> {
    if raw.starts_with(b"/") || raw.contains(&0) {
        return None;
    }
    let mut path = PathBuf::new();
    let mut changed = false;
    for part in raw.split(|b| *b == b'/') {
        match part {
            b"" | b"." => continue,
            b".." => return None,
            _ => {}
        }
        let name = os_name(part)?;
        let usable = usable_name(&name);
        changed |= usable != name;
        path.push(usable);
    }
    (!path.as_os_str().is_empty()).then_some((path, changed))
}

#[cfg(unix)]
fn os_name(bytes: &[u8]) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes).into())
}

#[cfg(not(unix))]
fn os_name(bytes: &[u8]) -> Option<OsString> {
    Some(String::from_utf8_lossy(bytes).into_owned().into())
}

fn usable_name(name: &OsStr) -> OsString {
    match name.to_str() {
        Some(text) if cfg!(windows) => windows_name(text).into(),
        _ => name.into(),
    }
}

/// Windows treats some characters and names specially: `a:b` would write to a
/// hidden stream, `..\x` would climb out of the folder, `NUL` is a device.
fn windows_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c })
        .collect();
    if out.ends_with(['.', ' ']) {
        out.pop();
        out.push('_');
    }
    let stem = out.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let numbered_device = ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            matches!(
                rest,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    });
    if numbered_device
        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
    {
        out.insert(0, '_');
    }
    out
}

/// Never opens an existing file. `Notes.txt` and `notes.txt` are one name on
/// Windows and macOS, so the second one gets a number.
fn create_unique(path: &Path) -> Result<(File, PathBuf)> {
    let create = |path: &Path| OpenOptions::new().write(true).create_new(true).open(path);
    match create(path) {
        Ok(file) => return Ok((file, path.into())),
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(Error::at(path)(e)),
        Err(_) => {}
    }
    for n in 1..1000 {
        let candidate = output::numbered(path, n);
        match create(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                return Err(Error::at(candidate)(e));
            }
            Err(_) => {}
        }
    }
    Err(Error::AlreadyExists(path.into()))
}

/// Failing to restore a permission or date is no reason to withhold the data:
/// FAT, for one, stores neither faithfully.
#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777));
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

#[cfg(unix)]
fn set_dir_time(path: &Path, time: Option<SystemTime>) {
    if let (Ok(dir), Some(time)) = (File::open(path), time) {
        let _ = dir.set_modified(time);
    }
}

#[cfg(not(unix))]
fn set_dir_time(_: &Path, _: Option<SystemTime>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(entries: &[(&str, EntryType)]) -> Vec<u8> {
        let mut out = marker().to_vec();
        let mut tar = tar::Builder::new(&mut out);
        for (name, kind) in entries {
            let mut header = Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(if kind.is_file() { 2 } else { 0 });
            header.set_mode(0o4777);
            header.set_mtime(1_000_000_000);
            // Written directly: the builder refuses hostile paths itself.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            if kind.is_symlink() || kind.is_hard_link() {
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            tar.append(&header, if kind.is_file() { &b"hi"[..] } else { &[] }).unwrap();
        }
        tar.finish().unwrap();
        drop(tar);
        out
    }

    fn try_unpack(entries: &[(&str, EntryType)]) -> (tempfile::TempDir, Result<Unpacked>) {
        let sandbox = tempfile::tempdir().unwrap();
        let target = sandbox.path().join("target");
        fs::create_dir(&target).unwrap();
        let result = unpack(&mut &archive(entries)[..], &target);
        (sandbox, result)
    }

    #[test]
    fn marker_is_a_valid_pax_record() {
        assert_eq!(RECORD.len(), 27);
        assert!(is_marked(&marker()));
        assert!(!is_marked(&[0; MARKER_LEN]));
        assert!(!is_marked(b"short"));
    }

    #[test]
    fn hostile_entries_are_refused_and_write_nothing_outside() {
        let file = EntryType::Regular;
        for entries in [
            &[("../evil", file)][..],
            &[("a/../../evil", file)],
            &[("/tmp/muhur-evil", file)],
            &[("a/link", EntryType::Symlink), ("a/link/evil", file)],
            &[("a/link", EntryType::Link)],
            &[("a/pipe", EntryType::Fifo)],
            &[("a/device", EntryType::Block)],
            &[("a/x", file), ("b/y", file)],
        ] {
            let (sandbox, result) = try_unpack(entries);
            assert!(
                matches!(result, Err(Error::UnsafeArchive(_))),
                "{:?} was accepted",
                entries.iter().map(|e| e.0).collect::<Vec<_>>()
            );
            let outside = fs::read_dir(sandbox.path()).unwrap().count();
            assert_eq!(outside, 1, "something was written outside the target");
        }
        assert!(!Path::new("/tmp/muhur-evil").exists());
    }

    #[test]
    fn duplicate_names_never_overwrite() {
        let file = EntryType::Regular;
        let (_sandbox, result) = try_unpack(&[("a/x.txt", file), ("a/x.txt", file)]);
        let unpacked = result.unwrap();
        assert_eq!(fs::read_dir(&unpacked.root).unwrap().count(), 2);
        assert_eq!(unpacked.renamed.len(), 1);
        assert!(unpacked.root.join("x (1).txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn setuid_is_dropped() {
        use std::os::unix::fs::PermissionsExt;
        let (_sandbox, result) = try_unpack(&[("a/x", EntryType::Regular)]);
        let mode = fs::metadata(result.unwrap().root.join("x")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o777);
    }

    #[test]
    fn an_archive_cut_short_is_damaged() {
        let whole = archive(&[("a/x", EntryType::Regular)]);
        let target = tempfile::tempdir().unwrap();
        let cut = &whole[..MARKER_LEN + BLOCK + 1];
        assert!(matches!(unpack(&mut &cut[..], target.path()), Err(Error::Damaged)));
    }

    #[test]
    fn windows_names() {
        assert_eq!(windows_name("rapor.txt"), "rapor.txt");
        assert_eq!(windows_name("10:30 toplantı?.txt"), "10_30 toplantı_.txt");
        assert_eq!(windows_name(r"..\..\evil"), ".._.._evil");
        assert_eq!(windows_name("nul"), "_nul");
        assert_eq!(windows_name("Com1.log"), "_Com1.log");
        assert_eq!(windows_name("com10.log"), "com10.log");
        assert_eq!(windows_name("trailing."), "trailing_");
    }
}
