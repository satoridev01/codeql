//! Satori's security callback service as the public name of the SSRF marker, as JSSpector
//! and the PySpector fork use it.
//!
//! Satori registers a token for 15 minutes (`POST https://api-v2.satori.ci/callbacks`);
//! `https://<token>.callback.satori.ci` then records every request for that token and answers
//! `CANARY <token>`. The sandboxed program never reaches the internet: inside the sandbox the
//! marker also answers under the registered host name (a network alias), so a payload names a
//! real external host. Once the marker has seen the request, the verifier mirrors it to the
//! registered host from its own machine; the answer `CANARY <token>` confirms that Satori
//! recorded it. The isolated marker's hit stays the proof: a relay that fails changes nothing.
//! A published reproduction names the host `CALLBACK_HOST`.
//!
//! The account's token comes from `SATORI_TOKEN`, is sent to that one service only, and never
//! appears on a command line.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::util;

pub const PLACEHOLDER: &str = "CALLBACK_HOST";
const API_URL: &str = "https://api-v2.satori.ci/callbacks";
const SUFFIX: &str = ".callback.satori.ci";
/// How long a registration lasts.
const LEASE: Duration = Duration::from_secs(15 * 60);
/// A lease with less than this left is renewed before an attack that needs it.
pub const MIN_LEFT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone)]
pub struct Lease {
    /// `<32 hex>.callback.satori.ci`
    pub host: String,
    pub expires: Instant,
}

impl Lease {
    pub fn fresh(&self) -> bool {
        self.expires.saturating_duration_since(Instant::now()) >= MIN_LEFT
    }
}

/// The registered token of a callback host, when `host` is one.
pub fn token_of(host: &str) -> Option<&str> {
    let token = host.strip_suffix(SUFFIX)?;
    (token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(token)
}

/// The host of a callback URL the API answered with.
fn host_of(url: &str) -> Option<String> {
    let host = url.trim().strip_prefix("https://")?.trim_end_matches('/').to_ascii_lowercase();
    token_of(&host).map(|_| host.clone())
}

/// Registers one callback as the account of `SATORI_TOKEN`.
pub fn register() -> Result<Lease, String> {
    let token = std::env::var("SATORI_TOKEN").map_err(|_| "no SATORI_TOKEN to register a callback with".to_string())?;
    if token.trim().is_empty() || token.contains(['"', '\n', '\r', '\\']) {
        return Err("SATORI_TOKEN is not a token".to_string());
    }
    // The header travels in curl's configuration on standard input, not on its command line.
    let mut config = format!("header = \"Authorization: Bearer {}\"\nheader = \"Accept: application/json\"\n", token.trim());
    if let Ok(organization) = std::env::var("SATORI_ORGANIZATION") {
        if !organization.is_empty() && !organization.contains(['"', '\n', '\r', '\\']) {
            config.push_str(&format!("header = \"X-Satori-Organization: {organization}\"\n"));
        }
    }
    let output = util::run(
        Command::new("curl").args(["--fail", "--silent", "--show-error", "--max-time", "30", "--config", "-", "--request", "POST", "--data", "", API_URL]),
        Some(config.as_bytes()),
        Duration::from_secs(45),
    );
    if !output.ok() {
        return Err(format!("the callbacks API did not register a callback: {}", util::clip(&output.err(), 200)));
    }
    let answer: serde_json::Value =
        serde_json::from_str(&output.out()).map_err(|_| "the callbacks API answered no JSON".to_string())?;
    let host = answer
        .get("url")
        .and_then(serde_json::Value::as_str)
        .and_then(host_of)
        .ok_or_else(|| "the callbacks API answered no callback.satori.ci URL".to_string())?;
    Ok(Lease { host, expires: Instant::now() + LEASE })
}

/// What mirroring a marker hit to the public callback showed.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Relay {
    pub url: String,
    pub relayed: bool,
    /// Satori answered `CANARY <token>`: it recorded the request.
    pub confirmed: bool,
}

/// Mirrors the request the marker received (`method`, `path`) to `https://<host><path>`.
pub fn relay(host: &str, method: &str, path: &str) -> Option<Relay> {
    let token = token_of(host)?;
    if !path.starts_with('/') || path.contains(char::is_whitespace) || path.len() > 2000 {
        return None;
    }
    let url = format!("https://{host}{path}");
    let method: String = method.chars().filter(char::is_ascii_uppercase).take(10).collect();
    let output = util::run(
        Command::new("curl").args([
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "15",
            "--header",
            "X-Satori-Callback-Relay: isolated-target",
            "--header",
            &format!("X-Satori-Original-Method: {}", if method.is_empty() { "GET" } else { method.as_str() }),
            "--user-agent",
            "RustSpector relay of a request made by the application in its isolated sandbox",
            &url,
        ]),
        None,
        Duration::from_secs(25),
    );
    let relayed = output.ok();
    let confirmed = relayed && output.out().contains(&format!("CANARY {token}"));
    Some(Relay { url, relayed, confirmed })
}

/// `text` with every mention of the callback host replaced by `CALLBACK_HOST`.
pub fn public(text: &str, host: Option<&str>) -> String {
    match host {
        Some(host) if !host.is_empty() => text.replace(host, PLACEHOLDER),
        _ => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_registered_callback_hosts_are_accepted() {
        let host = "0123456789abcdef0123456789abcdef.callback.satori.ci";
        assert_eq!(token_of(host), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(host_of(&format!("https://{host}/")).as_deref(), Some(host));
        assert!(host_of(&format!("http://{host}")).is_none());
        assert!(host_of("https://evil.example/x.callback.satori.ci").is_none());
        assert!(token_of("short.callback.satori.ci").is_none());
        assert!(relay("spector-marker", "GET", "/cb/x").is_none());
        assert_eq!(public(&format!("curl 'http://TARGET_HOST/f?url=http%3A%2F%2F{host}%2Fcb%2Fm1'"), Some(host)),
                   "curl 'http://TARGET_HOST/f?url=http%3A%2F%2FCALLBACK_HOST%2Fcb%2Fm1'");
    }
}
