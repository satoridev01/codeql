"""python-vulnapp: a deliberately vulnerable Flask service used as a spector fixture.

Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the
correct counterpart of one of them (a true negative): the verifier must answer
`not-reproduced` for it.

The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
relative to the directory it is started in (public/).

Never deploy this program.
"""

import os
import sqlite3
import subprocess
import threading
from urllib.parse import urljoin, urlsplit

import requests
from flask import Flask, Response, request

PUBLIC_DIR = "public"

# Hosts /safe/fetch may reach.
ALLOWED_FETCH_HOSTS = {"example.com", "www.example.com"}

app = Flask(__name__)


def open_database():
    """Open a private in-memory SQLite database and seed it."""
    # One connection shared by the request threads, guarded by DB_LOCK: an in-memory
    # database lives as long as its connection.
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(
        """CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
        INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret'), ('bob', 'bob-secret');"""
    )
    return db


DB = open_database()
DB_LOCK = threading.Lock()


def text(body, status=200):
    return Response(body, status=status, mimetype="text/plain")


@app.get("/")
def index():
    return text("python-vulnapp: see README.md for the routes\n")


@app.get("/health")
def health():
    return text("ok\n")


# CWE-22 (read): the name is joined to the served directory unchecked. A run of ../
# climbs out of it, and os.path.join drops the directory entirely for an absolute name.
@app.get("/files")
def read_file():
    name = request.args.get("name", "")
    try:
        with open(os.path.join(PUBLIC_DIR, name), "rb") as f:
            return text(f.read())
    except OSError:
        return text("not found\n", 404)


# The correct version: resolve, then require the served directory as the parent.
@app.get("/safe/files")
def safe_read_file():
    path = within(PUBLIC_DIR, request.args.get("name", ""))
    if path is None:
        return text("forbidden\n", 403)
    try:
        with open(path, "rb") as f:
            return text(f.read())
    except OSError:
        return text("not found\n", 404)


def within(directory, name):
    """Resolve name under directory; return the path, or None if it leaves directory."""
    root = os.path.realpath(directory)
    path = os.path.realpath(os.path.join(root, name))
    if path == root or os.path.commonpath([root, path]) != root:
        return None
    return path


# CWE-78: the host is spliced into a shell command line (shell=True).
@app.get("/ping")
def ping():
    host = request.args.get("host", "")
    out = subprocess.run(
        "echo pinging " + host, shell=True, capture_output=True, timeout=10
    )
    return text(out.stdout + out.stderr)


# The correct version: the program is run directly, the host is one argument.
@app.get("/safe/ping")
def safe_ping():
    host = request.args.get("host", "")
    out = subprocess.run(["echo", "pinging", host], capture_output=True, timeout=10)
    return text(out.stdout + out.stderr)


# CWE-89: the name is formatted into the statement.
@app.get("/users")
def find_user():
    name = request.args.get("name", "")
    query = "SELECT name FROM users WHERE name = '%s' ORDER BY id" % name
    try:
        with DB_LOCK:
            rows = DB.execute(query).fetchall()
    except sqlite3.Error as e:
        return text("query failed: %s\n" % e, 500)
    return text("".join("%s\n" % row[0] for row in rows))


# The correct version: a bound parameter.
@app.get("/safe/users")
def safe_find_user():
    name = request.args.get("name", "")
    try:
        with DB_LOCK:
            rows = DB.execute(
                "SELECT name FROM users WHERE name = ? ORDER BY id", (name,)
            ).fetchall()
    except sqlite3.Error:
        return text("query failed\n", 500)
    return text("".join("%s\n" % row[0] for row in rows))


# CWE-918: the server fetches whatever URL it is given and returns the body.
@app.get("/fetch")
def fetch():
    try:
        resp = requests.get(request.args.get("url", ""), timeout=10)
    except requests.RequestException as e:
        return text("fetch failed: %s\n" % e, 502)
    return text(resp.content[: 1 << 20])


# The correct version: only http(s) URLs of allow-listed hosts, redirects included.
@app.get("/safe/fetch")
def safe_fetch():
    target = request.args.get("url", "")
    if not allowed_url(target):
        return text("host not allowed\n", 403)
    try:
        for _ in range(5):
            resp = requests.get(target, timeout=10, allow_redirects=False)
            if not resp.is_redirect:
                return text(resp.content[: 1 << 20])
            target = urljoin(target, resp.headers.get("Location", ""))
            if not allowed_url(target):
                return text("redirect refused\n", 502)
    except requests.RequestException:
        return text("fetch failed\n", 502)
    return text("too many redirects\n", 502)


def allowed_url(url):
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and host in ALLOWED_FETCH_HOSTS


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    # debug stays off: the Werkzeug debugger would be a second, unintended RCE.
    app.run(host=host, port=port, debug=False, threaded=True)
