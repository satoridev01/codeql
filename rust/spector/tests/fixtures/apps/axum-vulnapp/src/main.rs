//! Deliberately vulnerable axum service used as a RustSpector fixture.
//!
//! Every `/…` route below carries one vulnerability class. The `/safe/…` routes are the
//! correct counterparts, and `/guarded/…` is a flow a static analyzer reports but that an
//! attacker cannot use, so the verifier must answer `not-reproduced` for it.
//!
//! Never deploy this program.

use std::path::{Path as FsPath, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use serde::Deserialize;

type Db = Arc<Mutex<Connection>>;

#[derive(Deserialize)]
struct FileParams {
    name: String,
}

#[derive(Deserialize)]
struct PingParams {
    host: String,
    count: Option<u8>,
}

#[derive(Deserialize)]
struct UserParams {
    name: String,
}

#[derive(Deserialize)]
struct FetchParams {
    url: String,
}

#[derive(Deserialize)]
struct GreetParams {
    name: String,
}

#[derive(Deserialize)]
struct Note {
    title: String,
    body: String,
}

async fn health() -> &'static str {
    "ok"
}

/// CWE-22 (read): the name is joined to the served directory unchecked.
async fn read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let path = FsPath::new("public").join(&params.name);
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// CWE-22 (read) through a path segment: axum percent-decodes the segment.
async fn download(Path(name): Path<String>) -> Result<Vec<u8>, StatusCode> {
    let path = PathBuf::from("public").join(name);
    std::fs::read(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// The correct version: resolve, then require the served directory as a prefix.
async fn safe_read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let root = std::fs::canonicalize("public").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let path = std::fs::canonicalize(root.join(&params.name)).map_err(|_| StatusCode::NOT_FOUND)?;
    if !path.starts_with(&root) {
        return Err(StatusCode::FORBIDDEN);
    }
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        && !name.starts_with('.')
}

/// A flow that is reported statically but cannot be exploited: the character allow-list
/// admits no separator, so no payload leaves the served directory.
async fn guarded_read_file(Query(params): Query<FileParams>) -> Result<String, StatusCode> {
    let name = params.name;
    if !is_plain_name(&name) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = FsPath::new("public").join(name);
    std::fs::read_to_string(path).map_err(|_| StatusCode::NOT_FOUND)
}

/// CWE-22 / CWE-73 (write): the title chooses the file that is written.
async fn save_note(Json(note): Json<Note>) -> Result<String, StatusCode> {
    let path = FsPath::new("notes").join(format!("{}.txt", note.title));
    std::fs::write(&path, note.body).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok("saved".to_string())
}

/// CWE-78: the host is interpolated into a shell command line.
async fn ping(Query(params): Query<PingParams>) -> Result<String, StatusCode> {
    let count = params.count.unwrap_or(1).min(3);
    let line = format!("echo pinging {} {} times", params.host, count);
    let output = Command::new("sh")
        .arg("-c")
        .arg(line)
        .output()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// CWE-89: the name is concatenated into the statement.
async fn find_user(
    State(db): State<Db>,
    Query(params): Query<UserParams>,
) -> Result<String, StatusCode> {
    let sql = format!(
        "SELECT name FROM users WHERE name = '{}' ORDER BY id",
        params.name
    );
    let conn = db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut stmt = conn.prepare(&sql).map_err(|_| StatusCode::BAD_REQUEST)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    Ok(names.join("\n"))
}

/// CWE-918: the server fetches whatever URL it is given and returns the body.
async fn fetch(Query(params): Query<FetchParams>) -> Result<String, StatusCode> {
    let response = reqwest::get(&params.url)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    response.text().await.map_err(|_| StatusCode::BAD_GATEWAY)
}

/// CWE-79: the name is placed in the page unescaped.
async fn greet(Query(params): Query<GreetParams>) -> Html<String> {
    Html(format!("<html><body><h1>Hello, {}!</h1></body></html>", params.name))
}

fn open_database() -> Db {
    let conn = Connection::open_in_memory().expect("in-memory database");
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
         INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret');
         INSERT INTO users (name, secret) VALUES ('bob', 'bob-secret');",
    )
    .expect("seed data");
    Arc::new(Mutex::new(conn))
}

fn app(db: Db) -> Router {
    let safe = Router::new().route("/files", get(safe_read_file));
    Router::new()
        .route("/health", get(health))
        .route("/files", get(read_file))
        .route("/download/{name}", get(download))
        .route("/guarded/files", get(guarded_read_file))
        .route("/notes", post(save_note))
        .route("/ping", get(ping))
        .route("/users", get(find_user))
        .route("/fetch", get(fetch))
        .route("/greet", get(greet))
        .nest("/safe", safe)
        .merge(lookups())
        .with_state(db)
}

#[tokio::main]
async fn main() {
    std::fs::create_dir_all("notes").expect("notes directory");
    // Bound to loopback with a fixed port on purpose: the verifier must find the listener
    // and drive it from inside the sandbox instead of relying on a published port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("bind 127.0.0.1:3000");
    axum::serve(listener, app(open_database()))
        .await
        .expect("server");
}

/// Routes whose handlers take the query as a map of names to values, registered by a
/// function of their own.
fn lookups() -> Router<Db> {
    Router::new()
        .route("/search", get(search))
        .route("/lookup", get(lookup))
        .route("/echo", get(echo))
}

/// CWE-89 through a map: the term is looked up by name among the query's pairs.
async fn search(
    State(db): State<Db>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<String, StatusCode> {
    let term = params.get("q").map(String::as_str).unwrap_or("");
    let sql = format!("SELECT name FROM users WHERE name = '{}' ORDER BY id", term);
    let conn = db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut stmt = conn.prepare(&sql).map_err(|_| StatusCode::BAD_REQUEST)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    Ok(names.join("\n"))
}

/// CWE-89 through a map, the value cloned out of it.
async fn lookup(
    State(db): State<Db>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<String, StatusCode> {
    let name = params.get("name").cloned().unwrap_or_default();
    let sql = format!("SELECT name FROM users WHERE name = '{name}' ORDER BY id");
    let conn = db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut stmt = conn.prepare(&sql).map_err(|_| StatusCode::BAD_REQUEST)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    Ok(names.join("\n"))
}

/// CWE-78 through a helper that takes the value by reference.
async fn echo(Query(params): Query<PingParams>) -> Result<String, StatusCode> {
    shell_echo(&params.host)
}

fn shell_echo(text: &str) -> Result<String, StatusCode> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("echo {text}"))
        .output()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
