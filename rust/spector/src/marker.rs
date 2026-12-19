//! The marker service: an HTTP listener that records every request it receives. A server-side
//! request forgery is proven when the application, and nothing else, makes this service see a
//! token that was minted for one request.
//!
//! This file uses only the standard library and has its own `main`, because it is compiled
//! twice: as a module of the adapter (the local runtime runs it on a thread) and on its own
//! inside the sandbox base image (`rustc marker.rs`), where it runs in a separate container.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// The prefix of a recorded request line: `MARKER\t<method>\t<path>\t<peer>\t<user agent>` (the
/// address the request came from and its `User-Agent`, empty when it sent none; a record of an
/// older marker has the method and the path only).
pub const RECORD_PREFIX: &str = "MARKER\t";

/// One request the marker service received.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    /// The address it came from (the application's container on the sandbox network).
    pub peer: String,
    /// Its `User-Agent`: what made it (`Java/21`, `python-requests`, `curl`), when it said.
    pub agent: String,
}

/// Serves until the listener fails. `record` receives one line per request.
pub fn serve<F>(listener: TcpListener, record: F)
where
    F: Fn(String) + Send + Sync + 'static,
{
    let record = std::sync::Arc::new(record);
    for connection in listener.incoming() {
        let Ok(stream) = connection else { continue };
        let record = std::sync::Arc::clone(&record);
        std::thread::spawn(move || {
            if let Some(line) = answer(stream) {
                record(line);
            }
        });
    }
}

/// Reads one request head, answers it, and returns the line to record.
fn answer(mut stream: TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    while head.len() < 16 * 1024 && !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => head.extend_from_slice(&buffer[..read]),
        }
    }
    let text = String::from_utf8_lossy(&head);
    let peer = stream.peer_addr().map(|address| address.ip().to_string()).unwrap_or_default();
    let agent = text
        .lines()
        .skip(1)
        .find_map(|line| line.split_once(':').filter(|(name, _)| name.trim().eq_ignore_ascii_case("user-agent")).map(|(_, value)| value.trim().to_string()))
        .unwrap_or_default();
    let request_line = text.lines().next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if !parts.next().is_some_and(|version| version.starts_with("HTTP/")) {
        return None;
    }
    let body = "spector-marker\n";
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.flush();
    let clean = |value: &str| value.chars().filter(|character| !character.is_control()).take(200).collect::<String>();
    Some(format!("{RECORD_PREFIX}{}\t{}\t{}\t{}", clean(method), clean(path), clean(&peer), clean(&agent)))
}

/// The request paths in a marker log, in the order they arrived.
pub fn recorded_paths(log: &str) -> Vec<String> {
    recorded_requests(log).into_iter().map(|request| request.path).collect()
}

/// The requests in a marker log, in the order they arrived.
pub fn recorded_requests(log: &str) -> Vec<Recorded> {
    log.lines()
        .filter_map(|line| line.strip_prefix(RECORD_PREFIX))
        .filter_map(|rest| {
            let mut fields = rest.split('\t');
            let method = fields.next()?.to_string();
            let path = fields.next()?.to_string();
            Some(Recorded { method, path, peer: fields.next().unwrap_or_default().to_string(), agent: fields.next().unwrap_or_default().to_string() })
        })
        .collect()
}

#[allow(dead_code)]
fn main() {
    let address = std::env::args().nth(1).unwrap_or_else(|| "0.0.0.0:80".to_string());
    let listener = match TcpListener::bind(&address) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("spector-marker: cannot listen on {address}: {error}");
            std::process::exit(1);
        }
    };
    println!("spector-marker listening on {address}");
    serve(listener, |line| {
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn records_the_path_of_each_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&hits);
        std::thread::spawn(move || serve(listener, move |line| sink.lock().unwrap().push(line)));

        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"GET /cb/rs0123 HTTP/1.1\r\nHost: marker\r\nUser-Agent: Java/21.0.12\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("spector-marker\n"));

        for _ in 0..100 {
            if !hits.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let log = hits.lock().unwrap().join("\n");
        assert_eq!(recorded_paths(&log), vec!["/cb/rs0123"]);
        let received = recorded_requests(&log).remove(0);
        assert_eq!((received.method.as_str(), received.peer.as_str(), received.agent.as_str()), ("GET", "127.0.0.1", "Java/21.0.12"));
    }

    #[test]
    fn ignores_lines_that_are_not_records() {
        let log = "spector-marker listening on 0.0.0.0:80\nMARKER\tPOST\t/a?b=c\nnoise\tGET\t/x";
        assert_eq!(recorded_paths(log), vec!["/a?b=c"]);
        // An older marker's record has the method and the path only.
        assert_eq!(recorded_requests("MARKER\tGET\t/cb/x")[0], Recorded { method: "GET".into(), path: "/cb/x".into(), ..Recorded::default() });
    }
}
