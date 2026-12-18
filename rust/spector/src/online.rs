//! `codeql-spector online`: the autonomous research pass.
//!
//! The controller is a Python program (`online/rsonline`), embedded in this binary and
//! unpacked into a private directory when a pass starts. It discovers repositories, runs
//! this same binary on each (`scan` in the sandbox, then `verify`), has every verified
//! finding reviewed, and synchronizes the approved ones. Python because it is orchestration
//! of long-running children, network clients and a terminal view, which the two sibling
//! adapters already do the same way.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::util;

macro_rules! controller_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../online/rsonline/", $name)))),*]
    };
}

/// Every module of the controller. `every_module_is_embedded` fails when one is missing.
const FILES: &[(&str, &str)] = controller_files![
    "__init__.py",
    "__main__.py",
    "claude.py",
    "cli.py",
    "contacts.py",
    "controller.py",
    "discover.py",
    "github.py",
    "languages.py",
    "peer_review.py",
    "pipeline.py",
    "prefilter.py",
    "preflight.py",
    "recipes.py",
    "resources.py",
    "satori.py",
    "screen.py",
    "state.py",
    "status.py",
    "tui.py",
    "util.py",
];

/// A checkout's controller instead of the embedded one (development).
const SOURCE_OVERRIDE: &str = "RUSTSPECTOR_ONLINE_DIR";

fn unpack() -> Result<PathBuf> {
    let directory = util::temp_dir("rustspector-online").context("creating the controller's directory")?;
    let package = directory.join("rsonline");
    std::fs::create_dir(&package).with_context(|| format!("creating {}", package.display()))?;
    for (name, text) in FILES {
        std::fs::write(package.join(name), text).with_context(|| format!("writing {name}"))?;
    }
    // The built-in fix recipes, which the controller compares a learned recipe with.
    std::fs::write(package.join("builtin-recipes.json"), include_str!("../recipes/fix.json")).context("writing the built-in recipes")?;
    Ok(directory)
}

fn python() -> Result<&'static str> {
    for candidate in ["python3", "python"] {
        let version = util::run(
            Command::new(candidate).args(["-c", "import sys; print('%d.%d' % sys.version_info[:2])"]),
            None,
            std::time::Duration::from_secs(20),
        );
        let text = version.out();
        let mut parts = text.trim().split('.').filter_map(|part| part.parse::<u32>().ok());
        if let (true, Some(major), Some(minor)) = (version.ok(), parts.next(), parts.next()) {
            if (major, minor) >= (3, 9) {
                return Ok(candidate);
            }
        }
    }
    bail!("`codeql-spector online` needs Python 3.9 or newer on PATH")
}

pub fn run(args: &[String]) -> Result<u8> {
    let python = python()?;
    let (directory, unpacked) = match std::env::var_os(SOURCE_OVERRIDE) {
        Some(path) => {
            let path = PathBuf::from(path);
            if !path.join("rsonline").join("__main__.py").is_file() {
                bail!("{SOURCE_OVERRIDE} must hold the `rsonline` package; `{}` does not", path.display());
            }
            (path, false)
        }
        None => (unpack()?, true),
    };
    let binary = std::env::current_exe().context("locating this binary")?;
    let mut command = Command::new(python);
    command
        .args(["-m", "rsonline"])
        .args(args)
        .env("PYTHONPATH", join_python_path(&directory))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("RUSTSPECTOR_BINARY", &binary)
        .env("RUSTSPECTOR_VERSION", env!("CARGO_PKG_VERSION"));
    if unpacked {
        // The controller removes its own copy when it exits: this process is replaced by it.
        command.env("RUSTSPECTOR_ONLINE_UNPACKED", &directory);
    }
    replace_process(command)
}

fn join_python_path(directory: &Path) -> std::ffi::OsString {
    let mut parts = vec![directory.to_path_buf()];
    if let Some(existing) = std::env::var_os("PYTHONPATH") {
        parts.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(parts).unwrap_or_else(|_| directory.as_os_str().to_os_string())
}

/// Becomes the controller, so the terminal, the signals and the exit status are its own.
#[cfg(unix)]
fn replace_process(mut command: Command) -> Result<u8> {
    use std::os::unix::process::CommandExt;
    let error = command.exec();
    Err(error).context("starting the online controller")
}

#[cfg(not(unix))]
fn replace_process(mut command: Command) -> Result<u8> {
    let status = command.status().context("starting the online controller")?;
    Ok(status.code().and_then(|code| u8::try_from(code).ok()).unwrap_or(3))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_module_is_embedded() {
        let package = Path::new(env!("CARGO_MANIFEST_DIR")).join("online").join("rsonline");
        let mut on_disk: Vec<String> = std::fs::read_dir(&package)
            .expect("the controller's sources")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".py"))
            .collect();
        on_disk.sort();
        let mut embedded: Vec<String> = FILES.iter().map(|(name, _)| (*name).to_string()).collect();
        embedded.sort();
        assert_eq!(embedded, on_disk, "list every module of online/rsonline in FILES");
    }

    #[test]
    fn the_controller_is_unpacked_into_a_private_directory() {
        let directory = unpack().unwrap();
        assert!(directory.join("rsonline").join("__main__.py").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let _ = std::fs::remove_dir_all(directory);
    }
}
