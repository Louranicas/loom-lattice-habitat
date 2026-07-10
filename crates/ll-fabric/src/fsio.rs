use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    fsync, mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode,
    OFlags,
};
use rustix::io::Errno;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) enum ReadError {
    TooLarge { bytes: u64, max: usize },
    Other(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { bytes, max } => write!(f, "file is {bytes} bytes, exceeding the {max}-byte cap"),
            Self::Other(reason) => f.write_str(reason),
        }
    }
}

fn open_anchor(path: &Path) -> Result<OwnedFd, String> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| format!("failed to open directory anchor '{}': {err}", path.display()))
}

fn pin_directory(dir: &Path, create_missing: bool) -> Result<OwnedFd, String> {
    let mut components = dir.components().peekable();
    let mut display = PathBuf::new();
    let mut fd = if matches!(components.peek(), Some(Component::RootDir)) {
        components.next();
        display.push("/");
        open_anchor(Path::new("/"))?
    } else {
        display.push(".");
        open_anchor(Path::new("."))?
    };
    for component in components {
        let name = match component {
            Component::Normal(name) => name,
            Component::CurDir | Component::RootDir | Component::Prefix(_) => continue,
            // `..` is resolved against the already-pinned directory fd,
            // never by following a pathname symlink.
            Component::ParentDir => OsStr::new(".."),
        };
        display.push(name);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(&fd, name, flags, Mode::empty()) {
            Ok(next) => {
                fd = next;
                continue;
            }
            Err(Errno::NOENT) if create_missing => {}
            Err(err) => {
                return Err(format!(
                    "failed to securely open directory '{}': {err}",
                    display.display()
                ));
            }
        }
        match mkdirat(&fd, name, Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => {
                return Err(format!("failed to create directory '{}': {err}", display.display()));
            }
        }
        fd = openat(&fd, name, flags, Mode::empty()).map_err(|err| {
            format!("failed to securely open directory '{}': {err}", display.display())
        })?;
    }
    Ok(fd)
}

fn split_path(path: &Path) -> Result<(&Path, &OsStr), String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("path '{}' has no file name", path.display()))?;
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Ok((parent, name))
}

pub(crate) fn read_bounded(path: &Path, max: usize) -> Result<Option<Vec<u8>>, ReadError> {
    let (parent, name) = split_path(path).map_err(ReadError::Other)?;
    match std::fs::symlink_metadata(parent) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ReadError::Other(format!("failed to inspect '{}': {err}", parent.display()))),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(ReadError::Other(format!("'{}' is not a real directory", parent.display())));
        }
        Ok(_) => {}
    }
    let dir_fd = pin_directory(parent, false).map_err(ReadError::Other)?;
    read_bounded_at(&dir_fd, name, path, max)
}

pub(crate) fn read_bounded_at(
    dir_fd: &OwnedFd,
    name: &OsStr,
    path: &Path,
    max: usize,
) -> Result<Option<Vec<u8>>, ReadError> {
    let fd = match openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(ReadError::Other(format!("failed to securely open '{}': {err}", path.display()))),
    };
    let metadata = rustix::fs::fstat(&fd)
        .map_err(|err| ReadError::Other(format!("failed to stat '{}': {err}", path.display())))?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(ReadError::Other(format!("'{}' is not a regular file", path.display())));
    }
    let size = u64::try_from(metadata.st_size).unwrap_or(u64::MAX);
    if size > u64::try_from(max).unwrap_or(u64::MAX) {
        return Err(ReadError::TooLarge { bytes: size, max });
    }
    let mut file = std::fs::File::from(fd);
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(max).min(max));
    Read::by_ref(&mut file)
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| ReadError::Other(format!("failed to read '{}': {err}", path.display())))?;
    if bytes.len() > max {
        return Err(ReadError::TooLarge {
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            max,
        });
    }
    Ok(Some(bytes))
}

pub(crate) enum ExistingDirectory {
    Missing,
    Open(OwnedFd),
}

pub(crate) fn pin_existing_directory(path: &Path) -> Result<ExistingDirectory, String> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(ExistingDirectory::Missing),
        Err(err) => return Err(format!("failed to inspect '{}': {err}", path.display())),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(format!("'{}' is not a real directory", path.display()));
        }
        Ok(_) => {}
    }
    pin_directory(path, false).map(ExistingDirectory::Open)
}

pub(crate) fn read_dir_names(
    dir_fd: &OwnedFd,
    display_path: &Path,
    max_entries: usize,
) -> Result<Vec<OsString>, String> {
    let mut dir = Dir::read_from(dir_fd)
        .map_err(|err| format!("failed to list '{}': {err}", display_path.display()))?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|err| format!("failed to list '{}': {err}", display_path.display()))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if names.len() >= max_entries {
            return Err(format!(
                "directory '{}' exceeds the {max_entries}-entry limit",
                display_path.display()
            ));
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    names.sort();
    Ok(names)
}

pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let (parent, name) = split_path(path)?;
    let dir_fd = pin_directory(parent, true)?;
    match statat(&dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
            return Err(format!("refusing symlinked write target '{}'", path.display()));
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(err) => return Err(format!("failed to inspect write target '{}': {err}", path.display())),
    }
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(".pins.toml.tmp-{}-{counter}", std::process::id());
    let temp_fd = openat(
        &dir_fd,
        temp_name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|err| format!("failed to create temporary pin file: {err}"))?;
    let mut temp = std::fs::File::from(temp_fd);
    let result = (|| {
        temp.write_all(contents).map_err(|err| format!("failed to write temporary pin file: {err}"))?;
        temp.sync_all().map_err(|err| format!("failed to sync temporary pin file: {err}"))?;
        renameat(&dir_fd, temp_name.as_str(), &dir_fd, name)
            .map_err(|err| format!("failed to publish '{}': {err}", path.display()))?;
        fsync(&dir_fd).map_err(|err| format!("failed to sync '{}': {err}", parent.display()))
    })();
    if result.is_err() {
        let _ = unlinkat(&dir_fd, temp_name.as_str(), AtFlags::empty());
    }
    result
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{read_bounded, write_atomic};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch(label: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ll-fabric-fsio-test-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        path
    }

    #[test]
    fn read_refuses_a_symlinked_leaf() {
        let dir = scratch("read-leaf");
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "secret").expect("write decoy");
        let link = dir.join("pins.toml");
        symlink(&decoy, &link).expect("create symlink");
        assert!(read_bounded(&link, 1024).is_err());
    }

    #[test]
    fn read_refuses_a_symlinked_parent() {
        let dir = scratch("read-parent");
        let real = dir.join("real");
        std::fs::create_dir(&real).expect("create real dir");
        std::fs::write(real.join("pins.toml"), "secret").expect("write fixture");
        let alias = dir.join("alias");
        symlink(&real, &alias).expect("create symlink");
        assert!(read_bounded(&alias.join("pins.toml"), 1024).is_err());
    }

    #[test]
    fn atomic_write_refuses_a_symlinked_target_without_touching_the_decoy() {
        let dir = scratch("write-leaf");
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "preserve").expect("write decoy");
        let link = dir.join("pins.toml");
        symlink(&decoy, &link).expect("create symlink");
        assert!(write_atomic(&link, b"replacement").is_err());
        assert_eq!(std::fs::read_to_string(&decoy).expect("read decoy"), "preserve");
    }
}
