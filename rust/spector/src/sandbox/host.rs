//! What the engine processes of one host share outside Docker: a directory in the user's cache
//! (`$XDG_CACHE_HOME/codeql-spector`, else `~/.cache/codeql-spector`) and locks on its files.
//! A lock is the kernel's (`flock`), held by an open file: a process that dies, however it dies,
//! lets go of every lock it held. Two opens of one file conflict even within one process.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// The directory every engine process of this host shares. Not `RUSTSPECTOR_CACHE`: passes on one
/// host may each keep their downloads apart, and what they share must still be one.
pub fn dir() -> PathBuf {
    let base = match std::env::var_os("XDG_CACHE_HOME").filter(|dir| !dir.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => match std::env::var_os("HOME").filter(|home| !home.is_empty()) {
            Some(home) => PathBuf::from(home).join(".cache"),
            None => std::env::temp_dir(),
        },
    };
    base.join("codeql-spector")
}

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Opens (and creates, with its directory) a lock file.
pub fn open(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}

/// Takes the file's lock when nobody holds it: `Ok(false)` when another open of it does.
pub fn try_lock(file: &File) -> std::io::Result<bool> {
    // SAFETY: `flock` reads nothing but the descriptor, which `file` keeps open.
    if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Takes the file's lock, waiting for whoever holds it.
pub fn lock(file: &File) -> std::io::Result<()> {
    loop {
        // SAFETY: as in `try_lock`.
        if unsafe { flock(file.as_raw_fd(), LOCK_EX) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_is_one_open_files_until_it_is_closed() {
        let root = crate::util::temp_dir("codeql-spector-host").unwrap();
        let path = root.join("nested").join("a.lock");
        let first = open(&path).unwrap();
        let second = open(&path).unwrap();
        assert!(try_lock(&first).unwrap());
        assert!(!try_lock(&second).unwrap(), "another open of the file is refused, even in this process");
        drop(first);
        assert!(try_lock(&second).unwrap(), "closing the file let go of its lock");
        lock(&second).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
