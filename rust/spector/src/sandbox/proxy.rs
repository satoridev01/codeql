//! The host's download proxy: one bandwidth budget for everything the adapter downloads.
//!
//! The host's link is shared with people, and one download at full speed fills it. The host-wide
//! `downloads` slot (`sandbox::slots`) keeps downloads from running side by side; this caps their
//! rate. One HTTP proxy per host (and user) forwards every connection of the containers that
//! download (a scan's fetch and extraction, a build's `cargo fetch`, `go mod download` or a
//! plan's fetch, an image build's `RUN` steps) and of the online controller's clones through
//! one token bucket: `SPECTOR_DOWNLOAD_KBPS` (300) KB/s for all connections and both directions
//! together, `0` for no limit.
//!
//! It speaks the two forms package managers use: `CONNECT host:port` tunnels (HTTPS) and plain
//! HTTP requests with an absolute URI. Its clients are the build scripts of repositories nobody
//! reviewed, so it is no way into the host or its network: only ports 80 and 443, the name is
//! resolved once and refused when any of its addresses is loopback, private, link-local,
//! carrier-grade NAT, unique-local, unspecified or otherwise not on the Internet, and the
//! connection goes to an address that was checked. It listens on loopback (for this host's
//! processes) and on the default Docker bridge's gateway (where the networked containers, which
//! run on that bridge, reach the host), never on every address.
//!
//! The first process that needs it starts it in the background (`ensure`): one process holds
//! `proxy.lock` under the host's directory (`~/.cache/codeql-spector/proxy/`) while it serves, and
//! writes where it listens to `state.json`; a lock nobody holds means none runs. Its output, a
//! line a minute with what went through and every refused destination, goes to `proxy.log`, and
//! the last minute to `stats.json` (`doctor` and the online controller read it). When it cannot
//! be started or reached, downloads go out directly, with a warning: never a failed scan for it.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sandbox::host;
use crate::util;

/// The budget when nothing else says: KB/s (of 1000 bytes), all connections, both directions.
pub const DEFAULT_KBPS: u64 = 300;
const KB: u64 = 1000;
/// The one path the proxy answers itself (a client's request without a host to go to).
pub const STATUS_PATH: &str = "/spector-proxy/status";
/// The longest request head read, and how long a client may take to send it.
const MAX_HEAD: usize = 64 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A connection that moves nothing either way for this long is closed.
const IDLE: Duration = Duration::from_secs(300);
/// How often a blocked read looks at the connection's idle time.
const IDLE_POLL: Duration = Duration::from_secs(30);
/// The most connections at once: each is two threads.
const MAX_OPEN: u64 = 256;
/// The largest read forwarded at once.
const CHUNK: usize = 16 * 1024;
/// A proxy with no connection for this long, and no download slot held, ends; the next download
/// starts another.
const IDLE_EXIT: Duration = Duration::from_secs(2 * 3600);
/// Where the Maven settings that name the proxy are written in a networked container (`/tmp` is a
/// tmpfs in every one).
const MAVEN_SETTINGS: &str = "/tmp/codeql-spector-maven.xml";
const NO_PROXY: &str = "localhost,127.0.0.1,::1";

// ------------------------------------------------------------------------------ destinations

/// Where clients may go.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The destination ports allowed.
    pub ports: Vec<u16>,
    /// Loopback destinations are allowed too: only for tests, where a local server stands for the
    /// Internet.
    pub loopback: bool,
}

impl Policy {
    /// What every client of the host's proxy is held to.
    pub fn public() -> Policy {
        Policy { ports: vec![80, 443], loopback: false }
    }

    fn check_port(&self, port: u16) -> Result<(), String> {
        if self.ports.contains(&port) {
            Ok(())
        } else {
            Err(format!("port {port} is not one of {}", self.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")))
        }
    }

    /// `10.0.0.1, a private address (RFC 1918)` when `ip` is refused.
    fn check_address(&self, ip: IpAddr) -> Result<(), String> {
        match refused_address(ip) {
            Some(LOOPBACK) if self.loopback => Ok(()),
            Some(why) => Err(format!("{ip}, {why}")),
            None => Ok(()),
        }
    }
}

const LOOPBACK: &str = "a loopback address";

/// Why a connection to `ip` is refused: an address that is not on the Internet (this host, its
/// networks, the sandboxes' networks, multicast, reserved space), IPv4 inside IPv6 judged as the
/// IPv4 address it carries.
pub fn refused_address(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(ip) => refused_v4(ip),
        IpAddr::V6(ip) => refused_v6(ip),
    }
}

fn refused_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (0, _, _) => "unspecified (0.0.0.0/8)",
        (127, _, _) => LOOPBACK,
        (10, _, _) | (172, 16..=31, _) | (192, 168, _) => "a private address (RFC 1918)",
        (169, 254, _) => "a link-local address",
        (100, 64..=127, _) => "a carrier-grade NAT address (100.64.0.0/10)",
        // The public-looking networks the sandboxes create for the legitimate request of a server-side
        // request forgery's fix (`docker.rs`, 11.x.y.z/29): the host routes to them, and nothing a
        // download needs is there.
        (11, _, _) => "in 11.0.0.0/8, where the sandboxes' own networks are",
        (192, 0, 0) => "reserved for protocol assignments (192.0.0.0/24)",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "a documentation address",
        (198, 18..=19, _) => "reserved for benchmarks (198.18.0.0/15)",
        (224..=239, _, _) => "a multicast address",
        (240..=255, _, _) => "reserved (240.0.0.0/4)",
        _ => return None,
    })
}

fn refused_v6(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("unspecified (::)");
    }
    if ip.is_loopback() {
        return Some(LOOPBACK);
    }
    let s = ip.segments();
    let carried = |high: u16, low: u16| Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
    // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) addresses.
    if s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) {
        return refused_v4(carried(s[6], s[7]));
    }
    // NAT64's well-known prefix carries the IPv4 address it reaches.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return refused_v4(carried(s[6], s[7]));
    }
    // 6to4 carries one in its prefix.
    if s[0] == 0x2002 {
        return refused_v4(carried(s[1], s[2]));
    }
    Some(match s[0] {
        0x64 if s[1] == 0xff9b && s[2] == 1 => "a local-use NAT64 address (64:ff9b:1::/48)",
        first if first & 0xfe00 == 0xfc00 => "a unique-local address (fc00::/7)",
        first if first & 0xffc0 == 0xfe80 => "a link-local address (fe80::/10)",
        first if first & 0xffc0 == 0xfec0 => "a site-local address (fec0::/10)",
        first if first & 0xff00 == 0xff00 => "a multicast address",
        0x2001 if s[1] == 0 => "a Teredo tunnel (2001::/32)",
        0x2001 if s[1] == 0x0db8 => "a documentation address",
        0x0100 if s[1..4] == [0; 3] => "discard-only (100::/64)",
        _ => return None,
    })
}

/// `host` and port of an authority (`host:port`, `[v6]:port`), the port `default` when it names
/// none. A host name is letters, digits, dots, hyphens and underscores; an IPv6 address is in
/// brackets.
pub fn split_authority(authority: &str, default: Option<u16>) -> Result<(String, u16), String> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or_else(|| format!("`{authority}` has no closing bracket"))?;
        inside.parse::<Ipv6Addr>().map_err(|_| format!("`{inside}` is not an IPv6 address"))?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or_else(|| format!("`{authority}` is not host:port"))?),
        };
        (inside.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, _)) if host.contains(':') => return Err(format!("`{authority}`: an IPv6 address goes in brackets")),
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port {
        Some(text) => text.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| format!("`{text}` is not a port"))?,
        None => default.ok_or_else(|| format!("`{authority}` names no port"))?,
    };
    let name = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !name && host.parse::<Ipv6Addr>().is_err() {
        return Err(format!("`{host}` is not a host name"));
    }
    Ok((host, port))
}

// ------------------------------------------------------------------------------ the budget

/// One token bucket for every connection and both directions: bytes per second, `0` for no limit.
/// A caller reserves what it is about to send and waits until the budget has paid for it, so
/// callers are served in the order they asked, each at its share.
pub struct Bucket {
    rate: AtomicU64,
    state: Mutex<(f64, Instant)>,
}

impl Bucket {
    pub fn new(bytes_per_second: u64) -> Bucket {
        Bucket { rate: AtomicU64::new(bytes_per_second), state: Mutex::new((burst(bytes_per_second), Instant::now())) }
    }

    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    pub fn set_rate(&self, bytes_per_second: u64) {
        self.rate.store(bytes_per_second, Ordering::Relaxed);
    }

    /// Reserves `bytes` at `now`: how long the caller waits before sending them.
    pub fn reserve(&self, bytes: usize, now: Instant) -> Duration {
        let rate = self.rate();
        if rate == 0 {
            return Duration::ZERO;
        }
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (tokens, at) = &mut *state;
        let elapsed = now.saturating_duration_since(*at).as_secs_f64();
        *at = (*at).max(now);
        *tokens = (*tokens + elapsed * rate as f64).min(burst(rate)) - bytes as f64;
        if *tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-*tokens / rate as f64)
        }
    }

    /// Waits until `bytes` may be sent.
    pub fn take(&self, bytes: usize) {
        let wait = self.reserve(bytes, Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
    }

    /// The largest read worth forwarding at once at this rate.
    fn chunk(&self) -> usize {
        match self.rate() {
            0 => CHUNK,
            rate => (burst(rate) as usize).clamp(1024, CHUNK),
        }
    }
}

/// What an idle bucket holds: an eighth of a second at the rate, 16 KiB at least.
fn burst(rate: u64) -> f64 {
    (rate as f64 / 8.0).max(16384.0)
}

// ------------------------------------------------------------------------------ the server

#[derive(Default)]
struct Counters {
    bytes: AtomicU64,
    connections: AtomicU64,
    refused: AtomicU64,
    open: AtomicU64,
    /// Unix seconds of the last connection.
    last: AtomicU64,
}

/// What the counters said at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Snapshot {
    bytes: u64,
    connections: u64,
    refused: u64,
}

pub struct Proxy {
    bucket: Bucket,
    policy: Policy,
    counters: Counters,
}

/// Why a request is not forwarded, and what the client is answered.
#[derive(Debug)]
enum Failure {
    /// A destination the policy refuses: 403, and a line in the log.
    Refused(String, String),
    /// Unreachable or unknown: 502.
    Gateway(String),
    /// Not a request the proxy understands: 400.
    Bad(String),
}

/// Where a request goes.
#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Tunnel { host: String, port: u16 },
    Forward { host: String, port: u16, authority: String, path: String },
    Status,
}

impl Proxy {
    pub fn new(policy: Policy, bytes_per_second: u64) -> Arc<Proxy> {
        Arc::new(Proxy { bucket: Bucket::new(bytes_per_second), policy, counters: Counters::default() })
    }

    /// Serves every listener, each on a thread of its own.
    pub fn serve(self: &Arc<Proxy>, listeners: Vec<TcpListener>) {
        for listener in listeners {
            let proxy = self.clone();
            let _ = std::thread::Builder::new().name("proxy-accept".to_string()).spawn(move || proxy.accept(listener));
        }
    }

    fn accept(self: Arc<Proxy>, listener: TcpListener) {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(stream) => stream,
                // Out of descriptors, or a connection reset before it was taken.
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if self.counters.open.load(Ordering::Relaxed) >= MAX_OPEN {
                respond(&mut stream, 503, "Service Unavailable", "too many connections through the download proxy; try again");
                continue;
            }
            self.counters.open.fetch_add(1, Ordering::Relaxed);
            self.counters.connections.fetch_add(1, Ordering::Relaxed);
            self.counters.last.store(now_secs(), Ordering::Relaxed);
            let proxy = self.clone();
            let spawned = std::thread::Builder::new().name("proxy-conn".to_string()).stack_size(256 * 1024).spawn(move || {
                let _open = Open(&proxy.counters.open);
                proxy.handle(stream);
            });
            if spawned.is_err() {
                self.counters.open.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            bytes: self.counters.bytes.load(Ordering::Relaxed),
            connections: self.counters.connections.load(Ordering::Relaxed),
            refused: self.counters.refused.load(Ordering::Relaxed),
        }
    }

    fn handle(&self, mut client: TcpStream) {
        let peer = client.peer_addr().map(|address| address.ip().to_string()).unwrap_or_else(|_| "?".to_string());
        let _ = client.set_read_timeout(Some(HEAD_TIMEOUT));
        // A handshake's small records go on at once, not after a delayed acknowledgement.
        let _ = client.set_nodelay(true);
        let (head, early) = match read_head(&mut client) {
            Ok(read) => read,
            Err(why) => return respond(&mut client, 400, "Bad Request", &why),
        };
        let request = match Request::parse(&head) {
            Ok(request) => request,
            Err(why) => return respond(&mut client, 400, "Bad Request", &why),
        };
        let opened = request.destination().and_then(|destination| match destination {
            Destination::Status => Ok(None),
            Destination::Tunnel { host, port } => self.connect(&host, port).map(|upstream| Some((upstream, None))),
            Destination::Forward { host, port, authority, path } => {
                self.connect(&host, port).map(|upstream| Some((upstream, Some(request.forwarded(&authority, &path)))))
            }
        });
        match opened {
            Ok(None) => {
                let body = self.status_json();
                let text = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = client.write_all(text.as_bytes());
            }
            Ok(Some((mut upstream, forwarded))) => {
                let started = match &forwarded {
                    // A plain request goes on in origin form, then whatever the client sent after it.
                    Some(head) => self.send(&mut upstream, head.as_bytes()).and_then(|_| self.send(&mut upstream, &early)),
                    None => client
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .and_then(|_| self.send(&mut upstream, &early)),
                };
                if started.is_ok() {
                    self.relay(client, upstream);
                }
            }
            Err(Failure::Refused(destination, why)) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                log(&format!("refused {destination} for {peer}: {why}"));
                respond(&mut client, 403, "Forbidden", &format!("the download proxy refuses {destination}: {why}"));
            }
            Err(Failure::Gateway(why)) => respond(&mut client, 502, "Bad Gateway", &why),
            Err(Failure::Bad(why)) => respond(&mut client, 400, "Bad Request", &why),
        }
    }

    /// Resolves `host` once, refuses it when any of its addresses is refused, and connects to one
    /// of the addresses checked.
    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Failure> {
        let destination = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let refuse = |why: String| Failure::Refused(destination.clone(), why);
        self.policy.check_port(port).map_err(refuse)?;
        let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => (host, port)
                .to_socket_addrs()
                .map_err(|error| Failure::Gateway(format!("{host} could not be resolved: {error}")))?
                .collect(),
        };
        if addresses.is_empty() {
            return Err(Failure::Gateway(format!("{host} resolves to no address")));
        }
        let literal = host.parse::<IpAddr>().is_ok();
        for address in &addresses {
            self.policy.check_address(address.ip()).map_err(|why| refuse(if literal { why } else { format!("{host} resolves to {why}") }))?;
        }
        // IPv4 first: a host without an IPv6 route would wait for each IPv6 address to fail.
        let mut addresses = addresses;
        addresses.sort_by_key(SocketAddr::is_ipv6);
        let mut failures = Vec::new();
        for address in &addresses {
            match TcpStream::connect_timeout(address, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(error) => failures.push(format!("{address}: {error}")),
            }
        }
        Err(Failure::Gateway(format!("could not connect to {destination} ({})", failures.join("; "))))
    }

    /// Sends `bytes` within the budget.
    fn send(&self, to: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
        for piece in bytes.chunks(self.bucket.chunk()) {
            self.bucket.take(piece.len());
            self.counters.bytes.fetch_add(piece.len() as u64, Ordering::Relaxed);
            to.write_all(piece)?;
        }
        Ok(())
    }

    /// Forwards both ways until both ends are done, or nothing moved for `IDLE`.
    fn relay(&self, client: TcpStream, upstream: TcpStream) {
        let (Ok(client_reader), Ok(upstream_writer)) = (client.try_clone(), upstream.try_clone()) else { return };
        let activity = AtomicU64::new(now_secs());
        let ended = AtomicU64::new(0);
        for stream in [&client, &upstream] {
            let _ = stream.set_read_timeout(Some(IDLE_POLL));
        }
        std::thread::scope(|scope| {
            scope.spawn(|| self.pump(client_reader, upstream_writer, &activity, &ended));
            self.pump(upstream, client, &activity, &ended);
        });
    }

    /// Forwards one direction. `ended` counts the directions that are done: once one is, the
    /// other is given `IDLE_POLL` of silence, not `IDLE` (a client that went away leaves a server
    /// that waits for nothing).
    fn pump(&self, mut from: TcpStream, mut to: TcpStream, activity: &AtomicU64, ended: &AtomicU64) {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            let limit = self.bucket.chunk();
            match from.read(&mut buffer[..limit]) {
                Ok(0) => break,
                Ok(read) => {
                    activity.store(now_secs(), Ordering::Relaxed);
                    if self.send(&mut to, &buffer[..read]).is_err() {
                        return end(&from, &to);
                    }
                }
                Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    let idle = if ended.load(Ordering::Relaxed) > 0 { IDLE_POLL } else { IDLE };
                    if now_secs().saturating_sub(activity.load(Ordering::Relaxed)) >= idle.as_secs() {
                        return end(&from, &to);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return end(&from, &to),
            }
        }
        // This direction is done; the other may still have something to say.
        ended.fetch_add(1, Ordering::Relaxed);
        let _ = to.shutdown(Shutdown::Write);
    }

    fn status_json(&self) -> String {
        let snapshot = self.snapshot();
        serde_json::json!({
            "pid": std::process::id(),
            "kbps": self.bucket.rate() / KB,
            "open": self.counters.open.load(Ordering::Relaxed),
            "total": {"bytes": snapshot.bytes, "connections": snapshot.connections, "refused": snapshot.refused},
        })
        .to_string()
    }
}

/// Counts a connection open while it lives.
struct Open<'a>(&'a AtomicU64);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Ends a connection both ways: the other direction's read returns.
fn end(from: &TcpStream, to: &TcpStream) {
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn respond(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let body = format!("{body}\n");
    let text = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(text.as_bytes());
    let _ = stream.flush();
}

/// The request head (through the empty line) and what the client sent after it.
fn read_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let early = buffer.split_off(end + 4);
            return Ok((buffer, early));
        }
        if buffer.len() > MAX_HEAD {
            return Err("the request head is too long".to_string());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("the connection closed before the request head ended".to_string()),
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("no request head: {error}")),
        }
    }
}

struct Request {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

/// Headers that concern the connection to the proxy, not the request.
const HOP_BY_HOP: &[&str] = &["connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "host", "te", "trailer", "upgrade"];

impl Request {
    fn parse(head: &[u8]) -> Result<Request, String> {
        let text = std::str::from_utf8(head).map_err(|_| "the request head is not text".to_string())?;
        let mut lines = text.split("\r\n");
        let line = lines.next().unwrap_or_default();
        let mut parts = line.split(' ');
        let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(format!("`{}` is not a request line", util::clip(line, 120)));
        };
        if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) || !version.starts_with("HTTP/1.") {
            return Err(format!("`{}` is not an HTTP/1 request line", util::clip(line, 120)));
        }
        let headers = lines
            .filter(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':').map(|(name, value)| (name.trim().to_string(), value.trim().to_string())))
            .collect();
        Ok(Request { method: method.to_string(), target: target.to_string(), version: version.to_string(), headers })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    fn destination(&self) -> Result<Destination, Failure> {
        if self.method == "CONNECT" {
            let (host, port) = split_authority(&self.target, None).map_err(Failure::Bad)?;
            return Ok(Destination::Tunnel { host, port });
        }
        if self.target == STATUS_PATH {
            return Ok(Destination::Status);
        }
        let lowered = self.target.to_ascii_lowercase();
        let (authority, path) = if lowered.starts_with("http://") {
            let rest = &self.target["http://".len()..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let path = rest[end..].split('#').next().unwrap_or_default();
            let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
            (rest[..end].to_string(), path)
        } else if lowered.starts_with("https://") {
            return Err(Failure::Bad("an https:// URL goes through CONNECT".to_string()));
        } else if self.target.starts_with('/') {
            // Origin form: the host is the one the request names.
            let host = self.header("Host").ok_or_else(|| Failure::Bad("a request without an absolute URI names no Host".to_string()))?;
            (host.to_string(), self.target.clone())
        } else {
            return Err(Failure::Bad(format!("`{}` is not a URL the proxy forwards", util::clip(&self.target, 120))));
        };
        if authority.contains('@') {
            return Err(Failure::Bad("credentials in a URL are not forwarded".to_string()));
        }
        let (host, port) = split_authority(&authority, Some(80)).map_err(Failure::Bad)?;
        Ok(Destination::Forward { host, port, authority, path })
    }

    /// The request as the origin server is sent it: origin form, its own Host, no hop-by-hop
    /// headers, one request per connection.
    fn forwarded(&self, authority: &str, path: &str) -> String {
        let mut head = format!("{} {path} {}\r\nHost: {authority}\r\n", self.method, self.version);
        for (name, value) in &self.headers {
            if !HOP_BY_HOP.iter().any(|hop| name.eq_ignore_ascii_case(hop)) {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        head.push_str("Connection: close\r\n\r\n");
        head
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs()).unwrap_or_default()
}

/// `2026-12-18T10:04:05Z` for Unix seconds.
fn utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

fn log(line: &str) {
    eprintln!("{} {line}", utc(now_secs()));
}

// ------------------------------------------------------------------------------ the host's proxy

/// Where the host's proxy keeps its lock, its address, its numbers and its log.
pub fn dir() -> PathBuf {
    host::dir().join("proxy")
}

/// Where the running proxy listens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub pid: u32,
    pub port: u16,
    /// Every address it listens on.
    pub listen: Vec<String>,
    /// The proxy for this host's processes: `http://127.0.0.1:<port>`.
    pub host_url: String,
    /// Where the containers reach it (the Docker bridge's gateway, or Docker Desktop's
    /// `host.docker.internal`); none when they cannot.
    pub container_host: Option<String>,
    /// The budget it started with.
    pub kbps: u64,
    pub started: u64,
}

/// The proxy as a networked container is given it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    /// The proxy's settings, by the names the package managers read: curl, git, Go, pip, cargo,
    /// npm, yarn, NuGet, bundler and composer take the environment's; the JVM's are in
    /// `java_options`, Maven's in the settings `shell_prelude` writes (`MAVEN_ARGS`, Maven 3.9+).
    pub fn env(&self) -> Vec<(&'static str, String)> {
        let url = self.url();
        let mut env: Vec<(&'static str, String)> = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
            .into_iter()
            .map(|name| (name, url.clone()))
            .collect();
        env.extend([("NO_PROXY", NO_PROXY.to_string()), ("no_proxy", NO_PROXY.to_string())]);
        env.extend(["npm_config_proxy", "npm_config_https_proxy", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY", "CARGO_HTTP_PROXY"].into_iter().map(|name| (name, url.clone())));
        // Maven's resolver ignores the JVM's proxy properties (Maven 3.10, with them alone,
        // downloads directly): its proxy comes from settings, the global ones here, which leave a
        // project's own (`-s`) in force. `MAVEN_ARGS` is read by Maven 3.9 and later.
        env.push(("MAVEN_ARGS", format!("-gs {MAVEN_SETTINGS}")));
        env
    }

    /// The JVM's proxy properties (Gradle, the Maven wrapper, a JVM's own downloads).
    pub fn java_options(&self) -> String {
        let (host, port) = (&self.host, self.port);
        format!("-Dhttp.proxyHost={host} -Dhttp.proxyPort={port} -Dhttps.proxyHost={host} -Dhttps.proxyPort={port}")
    }

    /// Shell commands a networked container's script starts with: the Maven settings
    /// `MAVEN_ARGS` names.
    pub fn shell_prelude(&self) -> String {
        let proxy = |id: &str, protocol: &str| {
            format!(
                "<proxy><id>{id}</id><active>true</active><protocol>{protocol}</protocol><host>{}</host><port>{}</port>\
                 <nonProxyHosts>localhost|127.0.0.1</nonProxyHosts></proxy>",
                self.host, self.port
            )
        };
        let settings = format!("<settings><proxies>{}{}</proxies></settings>", proxy("codeql-spector-http", "http"), proxy("codeql-spector-https", "https"));
        format!("printf '%s\\n' {} > {MAVEN_SETTINGS} 2>/dev/null; ", util::shell_quote(&settings))
    }
}

/// `docker run` arguments of a container that downloads through `proxy`: the default bridge (the
/// network whose gateway the proxy listens on) and the settings, `JAVA_TOOL_OPTIONS` made of
/// `java_base` and the proxy's properties. Without a proxy, only `java_base`.
pub fn docker_env(proxy: Option<&Endpoint>, java_base: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut java = java_base.to_string();
    if let Some(proxy) = proxy {
        args.extend(["--network".to_string(), "bridge".to_string()]);
        for (name, value) in proxy.env() {
            args.extend(["-e".to_string(), format!("{name}={value}")]);
        }
        java = format!("{java} {}", proxy.java_options()).trim().to_string();
    }
    if !java.is_empty() {
        args.extend(["-e".to_string(), format!("JAVA_TOOL_OPTIONS={java}")]);
    }
    args
}

/// `docker build` arguments of an image built through `proxy`: the predefined proxy arguments,
/// which `RUN` steps see (apt, rustup, curl) and the image does not keep.
pub fn build_args(proxy: &Endpoint) -> Vec<String> {
    let url = proxy.url();
    let mut args = Vec::new();
    for (name, value) in [("HTTP_PROXY", &url), ("HTTPS_PROXY", &url), ("http_proxy", &url), ("https_proxy", &url)] {
        args.extend(["--build-arg".to_string(), format!("{name}={value}")]);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        args.extend(["--build-arg".to_string(), format!("{name}={NO_PROXY}")]);
    }
    args
}

/// The proxy is off (`SPECTOR_DOWNLOAD_PROXY=0`): downloads go out directly.
fn disabled() -> bool {
    std::env::var("SPECTOR_DOWNLOAD_PROXY").is_ok_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no"))
}

/// The budget, KB/s: the host's `kbps` file (`download-proxy --set-kbps`) when there is one,
/// else `SPECTOR_DOWNLOAD_KBPS`, else 300.
pub fn budget_kbps(dir: &Path) -> u64 {
    std::fs::read_to_string(dir.join("kbps"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .or_else(|| std::env::var("SPECTOR_DOWNLOAD_KBPS").ok().and_then(|value| value.trim().parse().ok()))
        .unwrap_or(DEFAULT_KBPS)
}

extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn setsid() -> i32;
    fn getuid() -> u32;
}

const EPERM: i32 = 1;
const SIGTERM: i32 = 15;

fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else { return false };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 delivers nothing; it only asks whether the process exists.
    let answered = unsafe { kill(pid, 0) };
    answered == 0 || std::io::Error::last_os_error().raw_os_error() == Some(EPERM)
}

/// The running proxy: its lock is held (by it) and its process lives.
fn running(dir: &Path) -> Option<State> {
    let lock = host::open(&dir.join("proxy.lock")).ok()?;
    // Taken: nobody held it, so none runs (it is let go with `lock`).
    if host::try_lock(&lock).ok()? {
        return None;
    }
    let state: State = serde_json::from_str(&std::fs::read_to_string(dir.join("state.json")).ok()?).ok()?;
    pid_alive(state.pid).then_some(state)
}

/// When this process last failed to start the proxy: it does not try again for a while, so a
/// host where it cannot run does not make every download wait for it.
static FAILED: Mutex<Option<Instant>> = Mutex::new(None);
const RETRY_AFTER: Duration = Duration::from_secs(300);

/// Warnings this process gave: each once.
static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn warn_once(message: String) {
    let mut warned = WARNED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !warned.contains(&message) {
        eprintln!("[proxy] {message}");
        warned.push(message);
    }
}

/// Makes sure the host's proxy runs, starting it in the background when none does. `None` when
/// it is off or cannot be started: downloads then go out directly.
pub fn ensure() -> Option<State> {
    if disabled() {
        return None;
    }
    let dir = dir();
    if let Some(state) = running(&dir) {
        return Some(state);
    }
    if FAILED.lock().ok()?.is_some_and(|at| at.elapsed() < RETRY_AFTER) {
        return None;
    }
    let started = (|| {
        std::fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        // One process starts it; the others wait for it, then use it.
        let start = host::open(&dir.join("start.lock")).map_err(|error| error.to_string())?;
        host::lock(&start).map_err(|error| error.to_string())?;
        match running(&dir) {
            Some(state) => Ok(state),
            None => start_detached(&dir),
        }
    })();
    match started {
        Ok(state) => Some(state),
        Err(why) => {
            if let Ok(mut failed) = FAILED.lock() {
                *failed = Some(Instant::now());
            }
            warn_once(format!("the download proxy could not be started ({why}); downloads go out directly, outside the budget"));
            None
        }
    }
}

/// This program, to start the proxy with: the file it was started from, also when an update
/// replaced it since (`/proc/self/exe` then names a deleted file).
fn own_binary() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|error| format!("this program cannot be found: {error}"))?;
    if exe.exists() {
        return Ok(exe);
    }
    let text = exe.to_string_lossy();
    if let Some(original) = text.strip_suffix(" (deleted)").map(PathBuf::from).filter(|path| path.exists()) {
        return Ok(original);
    }
    std::env::var_os("RUSTSPECTOR_BINARY").map(PathBuf::from).filter(|path| path.exists()).ok_or_else(|| format!("{} no longer exists", exe.display()))
}

/// What the proxy's process keeps of this one's environment: where it runs, its budget and how to
/// reach Docker. No token or secret.
const KEPT_ENV: &[&str] = &[
    "PATH", "HOME", "XDG_CACHE_HOME", "TMPDIR", "LANG", "LC_ALL", "SPECTOR_DOWNLOAD_KBPS", "SPECTOR_PROXY_PORT", "DOCKER_HOST",
    "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
];

fn start_detached(dir: &Path) -> Result<State, String> {
    use std::os::unix::process::CommandExt;
    let binary = own_binary()?;
    let log_path = dir.join("proxy.log");
    if std::fs::metadata(&log_path).is_ok_and(|meta| meta.len() > 4 << 20) {
        let _ = std::fs::rename(&log_path, dir.join("proxy.log.1"));
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|error| format!("{}: {error}", log_path.display()))?;
    let log_err = log.try_clone().map_err(|error| error.to_string())?;
    let mut command = Command::new(&binary);
    command.arg("download-proxy").current_dir("/").stdin(Stdio::null()).stdout(log).stderr(log_err).env_clear();
    for name in KEPT_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    // SAFETY: `setsid` only makes the child the leader of a new session, with no terminal: it
    // outlives this process and the terminal it may have been started from.
    unsafe {
        command.pre_exec(|| {
            setsid();
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| format!("{} could not be started: {error}", binary.display()))?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(state) = running(dir).filter(|state| state.pid == pid) {
            eprintln!("[proxy] started the host's download proxy (pid {pid}) at {}; its log is {}", state.listen.join(", "), log_path.display());
            // Reaped when it ends while this process lives; adopted by init otherwise.
            std::thread::spawn(move || child.wait());
            return Ok(state);
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("it ended at once ({status}); see {}", log_path.display()));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("it did not listen within 15 s; see {}", log_path.display()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Where the networked containers download through, when they can reach the host's proxy.
pub fn for_containers() -> Option<Endpoint> {
    let state = ensure()?;
    let Some(host) = state.container_host.clone() else {
        warn_once(
            "the download proxy listens on no address the containers reach (no Docker bridge gateway on this host); \
             containers download directly, outside the budget"
                .to_string(),
        );
        return None;
    };
    let endpoint = Endpoint { host, port: state.port };
    if reachable(&state, &endpoint) == Some(false) {
        warn_once(format!(
            "a container could not reach the download proxy at {} (a firewall on the bridge?); containers download directly, outside the budget",
            endpoint.url()
        ));
        return None;
    }
    Some(endpoint)
}

/// Whether a container on the default bridge reaches the proxy, asked once per proxy and host (a
/// firewall may drop what the bridge sends the host). `None` when it could not be asked (no
/// sandbox image yet): the proxy is used, and an image build that fails through it is retried
/// without it.
fn reachable(state: &State, endpoint: &Endpoint) -> Option<bool> {
    #[derive(Serialize, Deserialize)]
    struct Probe {
        pid: u32,
        port: u16,
        host: String,
        reachable: bool,
    }
    static KNOWN: Mutex<Option<(u32, u16, bool)>> = Mutex::new(None);
    if let Some((pid, port, known)) = *KNOWN.lock().ok()? {
        if (pid, port) == (state.pid, state.port) {
            return Some(known);
        }
    }
    let dir = dir();
    let path = dir.join("probe.json");
    let recorded = || -> Option<bool> {
        let probe: Probe = serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?;
        ((probe.pid, probe.port, probe.host.as_str()) == (state.pid, state.port, endpoint.host.as_str())).then_some(probe.reachable)
    };
    let answer = match recorded() {
        Some(known) => Some(known),
        None => {
            // One process asks; the others wait for its answer.
            let lock = host::open(&dir.join("probe.lock")).ok()?;
            host::lock(&lock).ok()?;
            match recorded() {
                Some(known) => Some(known),
                None => {
                    let answer = probe(endpoint)?;
                    let probe = Probe { pid: state.pid, port: state.port, host: endpoint.host.clone(), reachable: answer };
                    let _ = write_atomically(&path, &serde_json::to_string(&probe).unwrap_or_default());
                    Some(answer)
                }
            }
        }
    }?;
    if let Ok(mut known) = KNOWN.lock() {
        *known = Some((state.pid, state.port, answer));
    }
    Some(answer)
}

/// Asks the proxy's status from a throwaway container of the sandbox image on the default bridge.
fn probe(endpoint: &Endpoint) -> Option<bool> {
    let image = crate::sandbox::docker::base_image_tag();
    if !crate::sandbox::docker::docker(&["image", "inspect", "--format", "{{.Id}}", &image], None, Duration::from_secs(60)).ok() {
        return None;
    }
    let url = format!("{}{STATUS_PATH}", endpoint.url());
    let asked = crate::sandbox::docker::docker(
        &[
            "run", "--rm", "--network", "bridge", "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--label", &format!("{}.probe=1", crate::sandbox::docker::LABEL), &image, "curl", "-fsS", "-m", "10", "-o", "/dev/null", &url,
        ],
        None,
        Duration::from_secs(120),
    );
    match asked.code {
        Some(0) => Some(true),
        // curl could not connect (7) or was not answered in time (28).
        Some(7) | Some(28) => Some(false),
        _ => None,
    }
}

fn write_atomically(path: &Path, text: &str) -> std::io::Result<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&temporary, text)?;
    std::fs::rename(&temporary, path)
}

/// The proxy's port when it can have it: one per user of the host, so a proxy started again
/// listens where the containers started before it were told it does. `SPECTOR_PROXY_PORT` names
/// another.
fn preferred_port() -> u16 {
    if let Some(port) = std::env::var("SPECTOR_PROXY_PORT").ok().and_then(|value| value.trim().parse().ok()) {
        return port;
    }
    // SAFETY: getuid reads the process's user id and cannot fail.
    30_000 + (unsafe { getuid() } % 2000) as u16
}

/// The default Docker bridge's gateway addresses: where its containers reach this host.
fn bridge_gateways() -> Vec<IpAddr> {
    let inspected = crate::sandbox::docker::docker(
        &["network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}"],
        None,
        Duration::from_secs(30),
    );
    let mut gateways: Vec<IpAddr> = inspected.out().split_whitespace().filter_map(|word| word.parse().ok()).collect();
    // IPv4 first: every container has an IPv4 address on the bridge.
    gateways.sort_by_key(|ip| ip.is_ipv6());
    gateways.retain(|ip| !ip.is_unspecified() && !ip.is_loopback());
    gateways
}

/// Listeners on loopback and on each gateway that is an address of this host, all on one port:
/// `wanted` when it is free everywhere, else one the system picks. Returns the port, the
/// listeners and the gateways listened on.
fn bind(wanted: u16, gateways: &[IpAddr]) -> std::io::Result<(u16, Vec<TcpListener>, Vec<IpAddr>)> {
    let mut last = None;
    for port in [wanted, 0, 0, 0, 0] {
        let loopback = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => listener,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                last = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        let port = loopback.local_addr()?.port();
        let mut listeners = vec![loopback];
        let mut bound = Vec::new();
        let mut clash = None;
        for gateway in gateways {
            match TcpListener::bind((*gateway, port)) {
                Ok(listener) => {
                    listeners.push(listener);
                    bound.push(*gateway);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    clash = Some(error);
                    break;
                }
                // Not an address of this host (Docker Desktop's VM, rootless Docker): skipped.
                Err(_) => {}
            }
        }
        match clash {
            Some(error) => last = Some(error),
            None => return Ok((port, listeners, bound)),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrInUse, "no port is free")))
}

/// Runs the host's proxy in the foreground until it is stopped or idle for two hours. Another
/// already running is left alone.
pub fn serve_host() -> anyhow::Result<u8> {
    let dir = dir();
    std::fs::create_dir_all(&dir)?;
    let lock = host::open(&dir.join("proxy.lock"))?;
    // A process that looks whether one runs holds the lock for a moment: try for a while.
    let mut held = false;
    for _ in 0..30 {
        if host::try_lock(&lock)? {
            held = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !held {
        match running(&dir) {
            Some(state) => println!("the host's download proxy runs already (pid {}) at {}", state.pid, state.listen.join(", ")),
            None => println!("another process holds {}", dir.join("proxy.lock").display()),
        }
        return Ok(0);
    }
    let kbps = budget_kbps(&dir);
    let gateways = bridge_gateways();
    let (port, listeners, bound) = bind(preferred_port(), &gateways)?;
    let container_host = bound
        .first()
        .map(|ip| if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() })
        // Docker Desktop: the bridge is in its VM, which reaches this host's loopback by that name.
        .or_else(|| (cfg!(target_os = "macos") && !gateways.is_empty()).then(|| "host.docker.internal".to_string()));
    let mut listen = vec![format!("127.0.0.1:{port}")];
    listen.extend(bound.iter().map(|ip| SocketAddr::new(*ip, port).to_string()));
    let state = State {
        pid: std::process::id(),
        port,
        listen: listen.clone(),
        host_url: format!("http://127.0.0.1:{port}"),
        container_host: container_host.clone(),
        kbps,
        started: now_secs(),
    };
    write_atomically(&dir.join("state.json"), &serde_json::to_string_pretty(&state)?)?;
    let _ = std::fs::remove_file(dir.join("probe.json"));
    log(&format!(
        "listening on {}; containers reach it at {}; budget {} for all connections, both directions",
        listen.join(", "),
        container_host.as_deref().unwrap_or("nothing (they download directly)"),
        describe_kbps(kbps)
    ));
    let proxy = Proxy::new(Policy::public(), kbps * KB);
    proxy.counters.last.store(now_secs(), Ordering::Relaxed);
    proxy.serve(listeners);
    proxy.watch(&dir, kbps);
    let _ = std::fs::remove_file(dir.join("state.json"));
    drop(lock);
    Ok(0)
}

fn describe_kbps(kbps: u64) -> String {
    if kbps == 0 {
        "unlimited".to_string()
    } else {
        format!("{kbps} KB/s")
    }
}

/// The numbers of one minute.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Minute {
    pub bytes: u64,
    pub kbps: f64,
    pub connections: u64,
    pub refused: u64,
}

/// What `stats.json` holds: the budget, the last minute, what is open now, the totals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Stats {
    pub ts: u64,
    pub pid: u32,
    pub kbps: u64,
    pub minute: Minute,
    pub open: u64,
    pub total: Minute,
}

impl Proxy {
    /// Every five seconds the budget is read again (`--set-kbps`); every minute a line goes to
    /// the log (once an hour while nothing moves) and the numbers to `stats.json`. Returns once
    /// the proxy has been idle for `IDLE_EXIT`.
    fn watch(&self, dir: &Path, started_kbps: u64) {
        let mut before = self.snapshot();
        let mut minute = Instant::now();
        let mut quiet_since: Option<Instant> = None;
        let mut kbps = started_kbps;
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let wanted = std::fs::read_to_string(dir.join("kbps")).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(started_kbps);
            if wanted != kbps {
                log(&format!("budget changed from {} to {}", describe_kbps(kbps), describe_kbps(wanted)));
                kbps = wanted;
                self.bucket.set_rate(kbps * KB);
            }
            if minute.elapsed() < Duration::from_secs(60) {
                continue;
            }
            let now = self.snapshot();
            let open = self.counters.open.load(Ordering::Relaxed);
            let stats = stats_of(before, now, minute.elapsed(), kbps, open);
            minute = Instant::now();
            before = now;
            let _ = write_atomically(&dir.join("stats.json"), &serde_json::to_string(&stats).unwrap_or_default());
            let moved = stats.minute.connections > 0 || stats.minute.bytes > 0 || open > 0;
            if moved || quiet_since.is_none_or(|since| since.elapsed() >= Duration::from_secs(3600)) {
                log(&minute_line(&stats));
                quiet_since = (!moved).then(Instant::now);
            }
            let idle = now_secs().saturating_sub(self.counters.last.load(Ordering::Relaxed));
            // A container that holds a download slot may be told this proxy and not have
            // connected yet (it waits for cargo's package-cache lock): the proxy stays for it.
            let downloading = crate::sandbox::slots::Slots::host().in_use(crate::sandbox::slots::Pool::Downloads) > 0;
            if open == 0 && !downloading && idle >= IDLE_EXIT.as_secs() {
                log(&format!("no connection for {} h; the proxy ends (the next download starts another)", idle / 3600));
                return;
            }
        }
    }
}

fn stats_of(before: Snapshot, now: Snapshot, elapsed: Duration, kbps: u64, open: u64) -> Stats {
    let bytes = now.bytes.saturating_sub(before.bytes);
    let seconds = elapsed.as_secs_f64().max(1.0);
    Stats {
        ts: now_secs(),
        pid: std::process::id(),
        kbps,
        minute: Minute {
            bytes,
            kbps: ((bytes as f64 / seconds / KB as f64) * 10.0).round() / 10.0,
            connections: now.connections.saturating_sub(before.connections),
            refused: now.refused.saturating_sub(before.refused),
        },
        open,
        total: Minute { bytes: now.bytes, kbps: 0.0, connections: now.connections, refused: now.refused },
    }
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

fn minute_line(stats: &Stats) -> String {
    format!(
        "last minute: {} at {} KB/s of {}, {} connection(s) ({} open), {} refused; since start {} in {} connection(s)",
        megabytes(stats.minute.bytes),
        stats.minute.kbps,
        describe_kbps(stats.kbps),
        stats.minute.connections,
        stats.open,
        stats.minute.refused,
        megabytes(stats.total.bytes),
        stats.total.connections
    )
}

/// The proxy's last minute, when it wrote one: `stats.json`.
pub fn last_stats() -> Option<Stats> {
    serde_json::from_str(&std::fs::read_to_string(dir().join("stats.json")).ok()?).ok()
}

/// One line for `doctor`: the budget, where the proxy listens and its last minute.
pub fn describe() -> String {
    let dir = dir();
    if disabled() {
        return "off (SPECTOR_DOWNLOAD_PROXY); downloads go out directly".to_string();
    }
    let budget = describe_kbps(budget_kbps(&dir));
    match running(&dir) {
        None => format!("budget {budget} for all downloads; not running (the first download starts it; log {})", dir.join("proxy.log").display()),
        Some(state) => {
            let containers = match &state.container_host {
                Some(host) => format!("containers use http://{host}:{}", state.port),
                None => "containers cannot reach it and download directly".to_string(),
            };
            let minute = last_stats()
                .filter(|stats| stats.pid == state.pid && now_secs().saturating_sub(stats.ts) < 180)
                .map(|stats| format!("; {}", minute_line(&stats)))
                .unwrap_or_default();
            format!("budget {budget} for all downloads; runs (pid {}) on {}, {containers}{minute}", state.pid, state.listen.join(", "))
        }
    }
}

/// `download-proxy --set-kbps`: the host's budget from now on, read by the running proxy within
/// five seconds and by every proxy started later.
pub fn set_kbps(kbps: u64) -> std::io::Result<()> {
    let dir = dir();
    std::fs::create_dir_all(&dir)?;
    write_atomically(&dir.join("kbps"), &format!("{kbps}\n"))
}

/// `download-proxy --stop`: ends the running proxy. True when there was one.
pub fn stop() -> bool {
    match running(&dir()) {
        Some(state) => {
            // SAFETY: a signal to the process that holds the proxy's lock.
            unsafe { kill(state.pid as i32, SIGTERM) == 0 }
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_proxy(policy: Policy, bytes_per_second: u64) -> (Arc<Proxy>, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let proxy = Proxy::new(policy, bytes_per_second);
        proxy.serve(vec![listener]);
        (proxy, address)
    }

    /// A server on loopback that runs `answer` on its first connection.
    fn local_server(answer: impl FnOnce(TcpStream) + Send + 'static) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            answer(stream);
        });
        (port, handle)
    }

    fn read_all(mut stream: TcpStream) -> Vec<u8> {
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        answer
    }

    fn ask(proxy: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(proxy).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        String::from_utf8_lossy(&read_all(stream)).into_owned()
    }

    #[test]
    fn addresses_off_the_internet_are_refused_and_public_ones_are_not() {
        for refused in [
            "127.0.0.1", "127.8.9.10", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
            "100.127.255.255", "0.0.0.0", "11.4.5.8", "224.0.0.1", "255.255.255.255", "::1", "::", "fd00::1", "fc12::1", "fe80::1",
            "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:a00:1::1", "ff02::1",
            "2001:db8::1", "2001::1",
        ] {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(refused_address(ip).is_some(), "{refused} should be refused");
        }
        for allowed in ["1.1.1.1", "140.82.112.3", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert_eq!(refused_address(ip), None, "{allowed}");
        }
        let policy = Policy::public();
        assert!(policy.check_port(443).is_ok() && policy.check_port(80).is_ok());
        assert!(policy.check_port(22).is_err() && policy.check_port(8080).is_err());
        assert!(policy.check_address("127.0.0.1".parse().unwrap()).is_err());
        let testing = Policy { ports: vec![1], loopback: true };
        assert!(testing.check_address("127.0.0.1".parse().unwrap()).is_ok());
        assert!(testing.check_address("10.0.0.1".parse().unwrap()).is_err(), "only loopback is let through for tests");
    }

    #[test]
    fn authorities_are_split_and_odd_hosts_refused() {
        assert_eq!(split_authority("index.crates.io:443", None).unwrap(), ("index.crates.io".to_string(), 443));
        assert_eq!(split_authority("[2606:4700::1111]:443", None).unwrap(), ("2606:4700::1111".to_string(), 443));
        assert_eq!(split_authority("deb.debian.org", Some(80)).unwrap(), ("deb.debian.org".to_string(), 80));
        assert!(split_authority("example.com", None).is_err(), "CONNECT names its port");
        assert!(split_authority("2606:4700::1111:443", None).is_err());
        assert!(split_authority("exa mple.com:443", None).is_err());
        assert!(split_authority("example.com:0", None).is_err());
        assert!(split_authority("example.com:99999", None).is_err());
        assert!(split_authority(":443", None).is_err());
    }

    #[test]
    fn the_bucket_holds_every_caller_to_one_rate() {
        let bucket = Bucket::new(100_000);
        let start = Instant::now();
        // The burst goes at once; what follows waits its turn at the rate.
        assert_eq!(bucket.reserve(16_384, start), Duration::ZERO);
        let mut last = Duration::ZERO;
        for _ in 0..100 {
            last = bucket.reserve(10_000, start);
        }
        // A megabyte at 100 KB/s, however many callers reserved it: ten seconds.
        assert!((last.as_secs_f64() - 10.0).abs() < 0.01, "{last:?}");
        // Time pays the debt: ten seconds later the next reservation waits a burst's worth at most.
        assert!(bucket.reserve(16_384, start + Duration::from_secs(10)) <= Duration::from_millis(200));
        // Idle, it fills up to the burst only.
        assert_eq!(bucket.reserve(16_384, start + Duration::from_secs(60)), Duration::ZERO);
        assert!(bucket.reserve(16_384, start + Duration::from_secs(60)) > Duration::from_millis(100));
        let unlimited = Bucket::new(0);
        assert_eq!(unlimited.reserve(1 << 30, Instant::now()), Duration::ZERO);
    }

    #[test]
    fn a_tunnel_reaches_the_server_with_what_the_client_sent_early() {
        let (port, server) = local_server(|mut stream| {
            let mut hello = [0u8; 4];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(&hello, b"ping");
            stream.write_all(b"pong").unwrap();
        });
        let (proxy, address) = test_proxy(Policy { ports: vec![port], loopback: true }, 0);
        // The client's first bytes ride with the request head, as a TLS client hello does.
        let answer = ask(address, &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\nping"));
        server.join().unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 Connection established\r\n\r\n"), "{answer}");
        assert!(answer.ends_with("pong"), "{answer}");
        // Both directions count.
        assert_eq!(proxy.snapshot().bytes, 8);
        assert_eq!(proxy.snapshot().connections, 1);
    }

    #[test]
    fn a_plain_request_goes_on_in_origin_form() {
        let (port, server) = local_server(|mut stream| {
            let (head, _) = read_head(&mut stream).unwrap();
            let head = String::from_utf8(head).unwrap();
            assert!(head.starts_with("GET /simple/flask/?x=1 HTTP/1.1\r\n"), "{head}");
            assert!(head.contains(&format!("Host: 127.0.0.1:{}\r\n", stream.local_addr().unwrap().port())), "{head}");
            assert!(head.contains("Connection: close\r\n") && head.contains("User-Agent: pip\r\n"), "{head}");
            assert!(!head.contains("Proxy-Connection") && !head.contains("Proxy-Authorization"), "{head}");
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
        });
        let (_proxy, address) = test_proxy(Policy { ports: vec![port], loopback: true }, 0);
        let answer = ask(
            address,
            &format!(
                "GET http://127.0.0.1:{port}/simple/flask/?x=1#frag HTTP/1.1\r\nHost: elsewhere.example\r\nUser-Agent: pip\r\n\
                 Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic eDp5\r\n\r\n"
            ),
        );
        server.join().unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK") && answer.ends_with("ok"), "{answer}");
    }

    #[test]
    fn destinations_off_the_internet_and_other_ports_are_refused() {
        let (proxy, address) = test_proxy(Policy::public(), 0);
        let requests = [
            "CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n",
            "CONNECT 10.1.2.3:443 HTTP/1.1\r\n\r\n",
            "CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n",
            "CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
            "CONNECT [::ffff:192.168.0.1]:443 HTTP/1.1\r\n\r\n",
            // A name is judged by what it resolves to.
            "CONNECT localhost:443 HTTP/1.1\r\n\r\n",
            // Ports are judged before anything is resolved.
            "CONNECT github.com:22 HTTP/1.1\r\n\r\n",
            "CONNECT 1.1.1.1:8080 HTTP/1.1\r\n\r\n",
            "GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
            "GET http://192.168.1.1:443/ HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ];
        for request in requests {
            let answer = ask(address, request);
            assert!(answer.starts_with("HTTP/1.1 403 Forbidden"), "{request:?}: {answer}");
        }
        assert_eq!(proxy.snapshot().refused, requests.len() as u64);
        let answer = ask(address, "CONNECT github.com:22 HTTP/1.1\r\n\r\n");
        assert!(answer.contains("port 22 is not one of 80, 443"), "{answer}");
        let answer = ask(address, "CONNECT localhost:443 HTTP/1.1\r\n\r\n");
        assert!(answer.contains("localhost resolves to") && answer.contains("loopback"), "{answer}");
        for bad in ["GET https://example.com/ HTTP/1.1\r\n\r\n", "BREW /pot HTCPCP/1.0\r\n\r\n", "GET http://user:pw@example.com/ HTTP/1.1\r\n\r\n"] {
            assert!(ask(address, bad).starts_with("HTTP/1.1 400"), "{bad:?}");
        }
        // The proxy answers its status itself.
        let status = ask(address, &format!("GET {STATUS_PATH} HTTP/1.1\r\nHost: 172.17.0.1\r\n\r\n"));
        assert!(status.starts_with("HTTP/1.1 200 OK") && status.contains("\"refused\""), "{status}");
    }

    #[test]
    fn a_download_through_the_proxy_keeps_to_the_budget() {
        const SIZE: usize = 120_000;
        let (port, server) = local_server(|mut stream| {
            stream.write_all(&vec![7u8; SIZE]).unwrap();
        });
        // 100 KB/s: the first 16 KiB go at once, the rest at the rate.
        let (proxy, address) = test_proxy(Policy { ports: vec![port], loopback: true }, 100_000);
        let started = Instant::now();
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let answer = read_all(stream);
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert_eq!(answer.len(), "HTTP/1.1 200 Connection established\r\n\r\n".len() + SIZE);
        assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
        assert_eq!(proxy.snapshot().bytes, SIZE as u64);
    }

    #[test]
    fn networked_containers_are_given_the_proxy_by_every_name_their_tools_read() {
        let proxy = Endpoint { host: "172.17.0.1".to_string(), port: 30_501 };
        let args = docker_env(Some(&proxy), "-Duser.home=/deps/home");
        let env: Vec<&str> = args.iter().filter(|arg| arg.contains('=')).map(String::as_str).collect();
        for expected in [
            "HTTP_PROXY=http://172.17.0.1:30501", "HTTPS_PROXY=http://172.17.0.1:30501", "http_proxy=http://172.17.0.1:30501",
            "https_proxy=http://172.17.0.1:30501", "NO_PROXY=localhost,127.0.0.1,::1", "npm_config_proxy=http://172.17.0.1:30501",
            "npm_config_https_proxy=http://172.17.0.1:30501", "CARGO_HTTP_PROXY=http://172.17.0.1:30501",
            "MAVEN_ARGS=-gs /tmp/codeql-spector-maven.xml",
            "JAVA_TOOL_OPTIONS=-Duser.home=/deps/home -Dhttp.proxyHost=172.17.0.1 -Dhttp.proxyPort=30501 -Dhttps.proxyHost=172.17.0.1 -Dhttps.proxyPort=30501",
        ] {
            assert!(env.contains(&expected), "{expected} missing from {env:?}");
        }
        assert_eq!(args.iter().filter(|arg| arg.starts_with("JAVA_TOOL_OPTIONS=")).count(), 1, "one JAVA_TOOL_OPTIONS: Docker keeps the last");
        assert!(args.windows(2).any(|pair| pair == ["--network", "bridge"]), "the bridge whose gateway the proxy listens on");
        // Without a proxy, only what the container had.
        assert_eq!(docker_env(None, "-Duser.home=/deps/home"), vec!["-e".to_string(), "JAVA_TOOL_OPTIONS=-Duser.home=/deps/home".to_string()]);
        assert!(docker_env(None, "").is_empty());
        let prelude = proxy.shell_prelude();
        assert!(prelude.contains("<host>172.17.0.1</host><port>30501</port>") && prelude.contains("> /tmp/codeql-spector-maven.xml"), "{prelude}");
        assert!(prelude.contains("<protocol>https</protocol>"), "{prelude}");
        let build = build_args(&proxy);
        assert!(build.contains(&"https_proxy=http://172.17.0.1:30501".to_string()) && build.contains(&"NO_PROXY=localhost,127.0.0.1,::1".to_string()));
    }

    #[test]
    fn a_proxy_runs_while_its_lock_is_held_by_a_living_process() {
        let directory = util::temp_dir("codeql-spector-proxy").unwrap();
        let state = State {
            pid: std::process::id(),
            port: 30_501,
            listen: vec!["127.0.0.1:30501".to_string()],
            host_url: "http://127.0.0.1:30501".to_string(),
            container_host: Some("172.17.0.1".to_string()),
            kbps: 300,
            started: 0,
        };
        write_atomically(&directory.join("state.json"), &serde_json::to_string(&state).unwrap()).unwrap();
        // A state file nobody's lock stands behind is what a dead proxy left.
        assert_eq!(running(&directory), None);
        let lock = host::open(&directory.join("proxy.lock")).unwrap();
        assert!(host::try_lock(&lock).unwrap());
        assert_eq!(running(&directory), Some(state.clone()));
        // A lock held while the state names a process that is gone: not running.
        let dead = State { pid: i32::MAX as u32 - 1, ..state };
        write_atomically(&directory.join("state.json"), &serde_json::to_string(&dead).unwrap()).unwrap();
        assert_eq!(running(&directory), None);
        drop(lock);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_minute_is_told_in_kilobytes_per_second() {
        let before = Snapshot { bytes: 1_000, connections: 2, refused: 0 };
        let now = Snapshot { bytes: 18_001_000, connections: 9, refused: 1 };
        let stats = stats_of(before, now, Duration::from_secs(60), 300, 2);
        assert_eq!(stats.minute, Minute { bytes: 18_000_000, kbps: 300.0, connections: 7, refused: 1 });
        let line = minute_line(&stats);
        assert!(line.starts_with("last minute: 18.0 MB at 300 KB/s of 300 KB/s, 7 connection(s) (2 open), 1 refused"), "{line}");
        assert_eq!(utc(1_797_588_245), "2026-12-18T10:04:05Z");
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
    }
}
