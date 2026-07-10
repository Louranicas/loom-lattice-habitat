use std::ffi::OsStr;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{open, openat, FileType, Mode, OFlags};
use rustix::io::Errno;

fn io_error(path: &Path, kind: std::io::ErrorKind, reason: impl Into<String>) -> std::io::Error {
    std::io::Error::new(kind, format!("{}: {}", path.display(), reason.into()))
}

fn errno_error(path: &Path, errno: Errno) -> std::io::Error {
    let error = std::io::Error::from(errno);
    io_error(path, error.kind(), error.to_string())
}

fn open_anchor(path: &Path) -> std::io::Result<OwnedFd> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| errno_error(path, errno))
}

fn pin_directory(path: &Path) -> std::io::Result<OwnedFd> {
    let mut components = path.components().peekable();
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
            Component::ParentDir => OsStr::new(".."),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => continue,
        };
        display.push(name);
        fd = openat(
            &fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| errno_error(&display, errno))?;
    }
    Ok(fd)
}

/// Reads one UTF-8 regular file through a pinned parent descriptor. Every
/// path component and the leaf are opened with `O_NOFOLLOW`; non-regular
/// files and inputs that grow beyond `max_bytes` are refused.
pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let name = path
        .file_name()
        .ok_or_else(|| io_error(path, std::io::ErrorKind::InvalidInput, "path has no file name"))?;
    let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dir_fd = pin_directory(parent)?;
    let fd = openat(
        &dir_fd,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| errno_error(path, errno))?;
    let stat = rustix::fs::fstat(&fd).map_err(|errno| errno_error(path, errno))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(io_error(path, std::io::ErrorKind::InvalidData, "not a regular file"));
    }
    if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > max_bytes as u64 {
        return Err(io_error(
            path,
            std::io::ErrorKind::InvalidData,
            format!("file exceeds the {max_bytes}-byte limit"),
        ));
    }
    let file = std::fs::File::from(fd);
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io_error(
            path,
            std::io::ErrorKind::InvalidData,
            format!("file exceeds the {max_bytes}-byte limit"),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| io_error(path, std::io::ErrorKind::InvalidData, error.to_string()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::read_bounded_utf8;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch() -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ll-router-fsio-test-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        path
    }

    #[test]
    fn reads_a_bounded_regular_file() {
        let path = scratch().join("input.txt");
        std::fs::write(&path, "bounded").expect("write fixture");
        assert_eq!(read_bounded_utf8(&path, 7).expect("read"), "bounded");
    }

    #[test]
    fn refuses_a_symlinked_leaf() {
        let dir = scratch();
        let decoy = dir.join("decoy.txt");
        std::fs::write(&decoy, "secret").expect("write decoy");
        let path = dir.join("input.txt");
        symlink(&decoy, &path).expect("create symlink");
        assert!(read_bounded_utf8(&path, 1024).is_err());
    }

    #[test]
    fn refuses_a_symlinked_parent_component() {
        let dir = scratch();
        let real = dir.join("real");
        std::fs::create_dir(&real).expect("create real dir");
        std::fs::write(real.join("input.txt"), "secret").expect("write fixture");
        let alias = dir.join("alias");
        symlink(&real, &alias).expect("create parent symlink");
        assert!(read_bounded_utf8(&alias.join("input.txt"), 1024).is_err());
    }

    #[test]
    fn refuses_a_file_above_the_bound() {
        let path = scratch().join("input.txt");
        std::fs::write(&path, "too large").expect("write fixture");
        let error = read_bounded_utf8(&path, 3).expect_err("oversized input must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
