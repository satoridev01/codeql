//! Small shared helpers: running a process under a deadline, per-run random values, hashing
//! and the quoting the driver and the reports need.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// What a finished (or killed) process left behind.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    /// The process could not be started at all.
    pub spawn_error: Option<String>,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && !self.timed_out && self.spawn_error.is_none()
    }

    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    /// Both streams, for a failure message.
    pub fn combined(&self) -> String {
        if let Some(error) = &self.spawn_error {
            return error.clone();
        }
        let mut text = self.err();
        let out = self.out();
        if !out.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&out);
        }
        if self.timed_out {
            text.push_str("\n[stopped at its time limit]");
        }
        text
    }
}

/// Runs `command` to completion or until `timeout`, feeding it `stdin`. Both output streams
/// are read on their own threads so a chatty process can never block on a full pipe.
pub fn run(command: &mut Command, stdin: Option<&[u8]>, timeout: Duration) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return Output {
                spawn_error: Some(format!(
                    "could not start `{}`: {error}",
                    command.get_program().to_string_lossy()
                )),
                ..Output::default()
            }
        }
    };
    let writer = match (child.stdin.take(), stdin) {
        (Some(mut pipe), Some(bytes)) => {
            let bytes = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let _ = pipe.write_all(&bytes);
            }))
        }
        _ => None,
    };
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);
    let started = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok().and_then(|status| status.code());
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break None,
        }
    };
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    Output {
        code,
        stdout: stdout.and_then(|handle| handle.join().ok()).unwrap_or_default(),
        stderr: stderr.and_then(|handle| handle.join().ok()).unwrap_or_default(),
        timed_out,
        spawn_error: None,
    }
}

fn drain<R: Read + Send + 'static>(mut reader: R) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = reader.read_to_end(&mut buffer);
        buffer
    })
}

/// `n` random bytes from the operating system. Falls back to a clock-and-address mix when
/// the device cannot be read; tokens only need to be unpredictable to the application under
/// test, not to an adversary with access to this host.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    if let Ok(mut device) = std::fs::File::open("/dev/urandom") {
        if device.read_exact(&mut bytes).is_ok() {
            return bytes;
        }
    }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ (std::process::id() as u64).rotate_left(32)
        ^ (&bytes as *const Vec<u8> as u64);
    for byte in &mut bytes {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = seed as u8;
    }
    bytes
}

/// Text without the terminal escape sequences a colored logger writes.
pub fn strip_ansi(line: &str) -> String {
    let mut text = String::with_capacity(line.len());
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\u{1b}' && characters.peek() == Some(&'[') {
            characters.next();
            for following in characters.by_ref() {
                if following.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            text.push(character);
        }
    }
    text
}

/// Standard base64 with padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(ALPHABET[((value >> (18 - 6 * index)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A per-run token: a letter followed by lower-case hex, inert in shells, SQL, HTML and URLs.
pub fn token(prefix: &str) -> String {
    format!("{prefix}{}", hex(&random_bytes(8)))
}

/// A random number in `low..high`.
pub fn random_between(low: u64, high: u64) -> u64 {
    let bytes = random_bytes(8);
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | u64::from(byte);
    }
    low + value % (high - low).max(1)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Percent-encodes everything outside the unreserved set, for a query value or a path segment.
pub fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Decodes `%XX` escapes (and `+` as a space, as forms write it); invalid escapes stay as written.
pub fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escaped = (bytes[index] == b'%' && index + 3 <= bytes.len())
            .then(|| std::str::from_utf8(&bytes[index + 1..index + 3]).ok().and_then(|hex| u8::from_str_radix(hex, 16).ok()))
            .flatten();
        match (escaped, bytes[index]) {
            (Some(byte), _) => {
                decoded.push(byte);
                index += 3;
                continue;
            }
            (None, b'+') => decoded.push(b' '),
            (None, byte) => decoded.push(byte),
        }
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Like `percent_encode`, but leaves `/` alone: for a value that fills a wildcard path tail.
pub fn percent_encode_path(value: &str) -> String {
    value.split('/').map(percent_encode).collect::<Vec<_>>().join("/")
}

/// Quotes `value` for a POSIX shell.
pub fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'@' | b'%' | b'+' | b',')
        })
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Cuts `text` to at most `limit` characters on a character boundary.
/// The JSON objects written at the top level of a model's reply, in order: a reply may hold a
/// plan, a remark ("Wait — …") and a corrected plan, and its first `{` to its last `}` then
/// spans all three. Strings (and the braces in them) are skipped.
pub fn json_objects(text: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let (mut depth, mut start, mut in_string, mut escaped) = (0usize, 0usize, false, false);
    for (index, character) in text.char_indices() {
        if in_string {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match character {
            '"' if depth > 0 => in_string = true,
            '{' => {
                if depth == 0 {
                    start = index;
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    objects.push(&text[start..=index]);
                }
            }
            _ => {}
        }
    }
    objects
}

/// The last JSON object of a reply that reads as `T`: the model's final answer.
pub fn last_json<T: serde::de::DeserializeOwned>(text: &str) -> Option<T> {
    json_objects(text).into_iter().rev().find_map(|object| serde_json::from_str(object).ok())
}

/// The first `head` and the last `tail` characters of `text` when it is longer: a failure's
/// command and its last lines (where an exception is), not only its banner.
pub fn clip_head_tail(text: &str, head: usize, tail: usize) -> String {
    let count = text.chars().count();
    if count <= head + tail + 5 {
        return text.to_string();
    }
    let first: String = text.chars().take(head).collect();
    let last: String = text.chars().skip(count - tail).collect();
    format!("{first}\n…\n{last}")
}

pub fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(limit).collect();
    clipped.push('…');
    clipped
}

/// The last `lines` lines of `text`.
pub fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

/// Creates a fresh private directory under the system temporary directory.
/// The repository's Rust sources, relative path and text: at most `limit` files and 30 MB,
/// outside build output, vendored code and hidden directories.
/// Whether a 1-based line of a Rust source lies inside test code: a `#[cfg(test)]` item or a
/// function marked as a test (`#[test]`, `#[tokio::test]` …), found by matching braces.
pub fn in_test_item(text: &str, line: usize) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let target = line.saturating_sub(1);
    for (index, current) in lines.iter().enumerate().take(target + 1) {
        let trimmed = current.trim();
        let marks_test = trimmed.starts_with("#[cfg(test)]")
            || ["#[test]", "#[tokio::test", "#[sqlx::test", "#[rstest", "#[actix_web::test", "#[actix_rt::test"].iter().any(|mark| trimmed.starts_with(mark));
        if !marks_test {
            continue;
        }
        // The item after the attribute: its braces, from its first opening one.
        let mut depth = 0i32;
        let mut opened = false;
        for (offset, following) in lines.iter().enumerate().skip(index + 1) {
            for character in following.chars() {
                match character {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if opened && depth <= 0 {
                if offset >= target && index < target {
                    return true;
                }
                break;
            }
            if !opened && following.trim_end().ends_with(';') {
                break;
            }
        }
    }
    false
}

pub fn rust_sources(root: &Path, limit: usize) -> Vec<(String, String)> {
    let mut sources = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut total = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_dir && !name.starts_with('.') && !["target", "vendor", "node_modules"].contains(&name.as_str()) {
                pending.push(path);
            } else if name.ends_with(".rs") && path.is_file() && sources.len() < limit && total < 30_000_000 {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    total += text.len();
                    let relative = path.strip_prefix(root).unwrap_or(&path).display().to_string();
                    sources.push((relative, text));
                }
            }
        }
    }
    sources
}

pub fn temp_dir(prefix: &str) -> std::io::Result<PathBuf> {
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let candidate = base.join(format!("{prefix}-{}", hex(&random_bytes(6))));
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                restrict(&candidate);
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::other("could not create a temporary directory"))
}

#[cfg(unix)]
fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict(_path: &Path) {}

/// Directory names never copied into a sandbox or parsed: build output, version control and
/// dependency trees.
pub fn is_skipped_dir(name: &str) -> bool {
    matches!(name, "target" | ".git" | "node_modules" | ".hg" | ".svn" | ".venv" | "__pycache__" | ".gradle" | ".tox")
}

/// Copies a source tree, leaving out the directories `is_skipped_dir` names and anything
/// that is not a regular file or a directory. Returns the number of bytes copied.
pub fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
    std::fs::create_dir_all(to)?;
    let mut copied = 0;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let kind = entry.file_type()?;
        let target = to.join(&name);
        if kind.is_dir() {
            if is_skipped_dir(&name.to_string_lossy()) {
                continue;
            }
            // Installed dependencies (Ruby's `vendor/bundle` and `vendor/cache`) are the build's to
            // make, not the source's.
            if from.file_name().is_some_and(|parent| parent == "vendor") && matches!(name.to_string_lossy().as_ref(), "bundle" | "cache") {
                continue;
            }
            copied += copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            copied += std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(copied)
}

/// Whether `program` can be started.
pub fn program_exists(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// The directory the adapter keeps its downloads and caches in.
/// Until when the model account is at its usage limit, as every pass on this host records it
/// (the controller's reviews read and write the same file, `claude.pause_file`): epoch seconds.
pub fn model_pause_file() -> PathBuf {
    cache_dir().join("model-paused-until")
}

/// The pause recorded in `model_pause_file`, when it has not passed.
pub fn model_paused_until() -> Option<u64> {
    let until = std::fs::read_to_string(model_pause_file()).ok()?.trim().parse::<f64>().ok()? as u64;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    (until > now).then_some(until)
}

/// Records that the model account is at its usage limit until `until` (epoch seconds).
pub fn record_model_pause(until: u64) {
    if model_paused_until().is_some_and(|known| known >= until) {
        return;
    }
    let path = model_pause_file();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let temporary = path.with_extension(format!("{}", std::process::id()));
    if std::fs::write(&temporary, format!("{until}\n")).is_ok() {
        let _ = std::fs::rename(&temporary, &path);
    }
}

/// Epoch seconds at which a usage-limit message (`You've hit your 5-hour limit · resets
/// 10:40am (UTC)`) says the limit ends, plus a minute; five hours from now without a time.
/// `None` when `text` is not such a message.
pub fn usage_limit_reset(text: &str, now: u64) -> Option<u64> {
    let lower = text.to_ascii_lowercase();
    let limited = lower.contains("usage limit")
        || lower.contains("limit reached")
        || lower.contains("out of extra usage")
        || lower.find("hit your").is_some_and(|at| lower[at..].split_whitespace().take(4).any(|word| word.starts_with("limit")));
    if !limited {
        return None;
    }
    let Some(after) = lower.find("resets").map(|at| &lower[at + "resets".len()..]) else {
        return Some(now + 5 * 3600);
    };
    let digits: String = after.trim_start().trim_start_matches("at ").chars().take_while(|c| c.is_ascii_digit() || *c == ':').collect();
    let (hour, minute) = match digits.split_once(':') {
        Some((hour, minute)) => (hour.parse::<u64>().ok(), minute.parse::<u64>().ok()),
        None => (digits.parse::<u64>().ok(), Some(0)),
    };
    let rest = after.trim_start().trim_start_matches("at ").trim_start_matches(|c: char| c.is_ascii_digit() || c == ':').trim_start();
    let (Some(mut hour), Some(minute)) = (hour, minute) else {
        return Some(now + 5 * 3600);
    };
    if rest.starts_with("pm") && hour < 12 {
        hour += 12;
    } else if rest.starts_with("am") && hour == 12 {
        hour = 0;
    }
    if hour > 23 || minute > 59 {
        return Some(now + 5 * 3600);
    }
    // The CLI names the time in UTC.
    let target = hour * 3600 + minute * 60;
    let today = now % 86_400;
    let wait = (target + 86_400 - today) % 86_400;
    Some(now + wait + 60)
}

pub fn cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("RUSTSPECTOR_CACHE") {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(dir).join("rustspector");
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".cache").join("rustspector"),
        None => std::env::temp_dir().join("rustspector-cache"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_usage_limit_message_says_until_when() {
        // 2026-12-18T10:39:00Z
        let now = 1_797_590_340;
        let until = super::usage_limit_reset("You've hit your 5-hour limit \u{b7} resets 10:40am (UTC)", now).unwrap();
        assert_eq!(until, now + 60 + 60, "10:40 UTC, plus a minute");
        assert_eq!(super::usage_limit_reset("You've hit your limit · resets 1pm (UTC)", now), Some(now + (13 * 3600 - (10 * 3600 + 39 * 60)) + 60));
        assert_eq!(super::usage_limit_reset("Claude AI usage limit reached", now), Some(now + 5 * 3600));
        assert_eq!(super::usage_limit_reset("the request timed out", now), None);
    }

    use super::*;

    #[test]
    fn encodes_reserved_characters() {
        assert_eq!(percent_encode("../a b"), "..%2Fa%20b");
        assert_eq!(percent_encode_path("../a b"), "../a%20b");
        assert_eq!(percent_encode("safe-Name_1.txt~"), "safe-Name_1.txt~");
    }

    #[test]
    fn quotes_for_the_shell() {
        assert_eq!(shell_quote("plain/path"), "plain/path");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn tokens_are_inert_and_distinct() {
        let first = token("rs");
        let second = token("rs");
        assert_ne!(first, second);
        assert!(first.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()));
        assert_eq!(first.len(), 18);
    }

    #[test]
    fn runs_with_stdin_and_a_deadline() {
        let echoed = run(&mut Command::new("cat"), Some(b"hello"), Duration::from_secs(5));
        assert!(echoed.ok());
        assert_eq!(echoed.out(), "hello");
        let slow = run(Command::new("sleep").arg("5"), None, Duration::from_millis(100));
        assert!(slow.timed_out);
        assert!(!slow.ok());
        let missing = run(&mut Command::new("rustspector-no-such-program"), None, Duration::from_secs(1));
        assert!(missing.spawn_error.is_some());
    }

    #[test]
    fn clips_on_character_boundaries() {
        assert_eq!(clip("héllo", 2), "hé…");
        assert_eq!(clip("ok", 5), "ok");
    }
}
