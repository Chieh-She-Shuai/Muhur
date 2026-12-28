//! Output only appears under its final name once it is complete.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use tempfile::{NamedTempFile, TempDir};

use crate::{Error, Result};

/// What to do when the destination name is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IfExists {
    /// Stop with [`Error::AlreadyExists`].
    #[default]
    Fail,
    /// Use `name (1).ext`, `name (2).ext` and so on.
    Rename,
    /// Replace an existing file. Existing folders are never replaced.
    Replace,
}

pub(crate) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// `private` keeps decrypted output readable by its owner only (Unix).
pub(crate) fn temp_file(dest: &Path, private: bool) -> Result<NamedTempFile> {
    let dir = parent_of(dest);
    let mut builder = tempfile::Builder::new();
    builder.prefix(".muhur-");
    #[cfg(unix)]
    if !private {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o666)); // the umask still applies
    }
    #[cfg(not(unix))]
    let _ = private;
    builder.tempfile_in(dir).map_err(Error::at(dir))
}

pub(crate) fn temp_dir(dest: &Path) -> Result<TempDir> {
    let dir = parent_of(dest);
    let mut builder = tempfile::Builder::new();
    builder.prefix(".muhur-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(dir).map_err(Error::at(dir))
}

pub(crate) fn commit_file(
    mut temp: NamedTempFile,
    dest: &Path,
    policy: IfExists,
) -> Result<PathBuf> {
    temp.as_file().sync_all().map_err(Error::at(dest))?;
    if policy == IfExists::Replace {
        if dest.is_dir() {
            return Err(Error::AlreadyExists(dest.into()));
        }
        return match temp.persist(dest) {
            Ok(_) => Ok(dest.into()),
            Err(e) => Err(Error::at(dest)(e.error)),
        };
    }
    for candidate in candidates(dest, policy) {
        match persist_new(temp, &candidate) {
            Ok(_) => return Ok(candidate),
            Err((_, e)) if e.kind() != io::ErrorKind::AlreadyExists => {
                return Err(Error::at(candidate)(e));
            }
            Err((returned, _)) => temp = returned,
        }
    }
    Err(Error::AlreadyExists(dest.into()))
}

fn persist_new(
    temp: NamedTempFile,
    dest: &Path,
) -> std::result::Result<File, (NamedTempFile, io::Error)> {
    let failed = match temp.persist_noclobber(dest) {
        Ok(file) => return Ok(file),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => return Err((e.file, e.error)),
        Err(e) => e,
    };
    // FAT and exFAT, as found on most USB sticks, may support neither an
    // exclusive rename nor hard links. Claim the name first, then replace it.
    if let Err(e) = OpenOptions::new().write(true).create_new(true).open(dest) {
        return Err((failed.file, e));
    }
    failed.file.persist(dest).map_err(|e| {
        let _ = fs::remove_file(dest);
        (e.file, e.error)
    })
}

pub(crate) fn commit_dir(source: &Path, dest: &Path, policy: IfExists) -> Result<PathBuf> {
    let policy = match policy {
        IfExists::Replace => IfExists::Fail,
        other => other,
    };
    for candidate in candidates(dest, policy) {
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        fs::rename(source, &candidate).map_err(Error::at(&candidate))?;
        return Ok(candidate);
    }
    Err(Error::AlreadyExists(dest.into()))
}

fn candidates(dest: &Path, policy: IfExists) -> impl Iterator<Item = PathBuf> + '_ {
    let extra = if policy == IfExists::Rename { 999 } else { 0 };
    std::iter::once(dest.to_path_buf()).chain((1..=extra).map(move |n| numbered(dest, n)))
}

/// `report.pdf` becomes `report (1).pdf`, `photos.tar.age` becomes `photos (1).tar.age`.
pub(crate) fn numbered(path: &Path, n: u32) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_os_string();
    let mut stem = PathBuf::from(&name);
    let mut suffix = OsString::new();
    for _ in 0..3 {
        let Some(ext) = stem.extension().map(|e| e.to_os_string()) else { break };
        let is_wrapper = ext == "age" || ext == "tar";
        let mut longer = OsString::from(".");
        longer.push(&ext);
        longer.push(&suffix);
        suffix = longer;
        stem.set_extension("");
        if !is_wrapper {
            break;
        }
    }
    let mut result = stem.into_os_string();
    result.push(format!(" ({n})"));
    result.push(suffix);
    path.with_file_name(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn decrypted_data_is_private_while_unverified() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempfile::tempdir().unwrap();
        let dest = work.path().join("x");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(temp_dir(&dest).unwrap().path()), 0o700);
        assert_eq!(mode(temp_file(&dest, true).unwrap().path()), 0o600);
    }

    #[test]
    fn numbering_keeps_extensions() {
        let n = |s: &str| numbered(Path::new(s), 1).to_str().unwrap().to_owned();
        assert_eq!(n("report.pdf"), "report (1).pdf");
        assert_eq!(n("report.pdf.age"), "report (1).pdf.age");
        assert_eq!(n("photos.tar.age"), "photos (1).tar.age");
        assert_eq!(n("dir.d/README"), Path::new("dir.d").join("README (1)").to_str().unwrap());
        assert_eq!(n(".bashrc"), ".bashrc (1)");
    }
}
