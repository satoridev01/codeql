// js-vulnapp: a deliberately vulnerable Express service used as a spector fixture.
//
// Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the
// correct counterpart of one of them (a true negative): the verifier must answer
// `not-reproduced` for it. SQLite is sql.js (WebAssembly, no native module to build).
//
// The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
// relative to the directory it is started in (public/).
//
// Never deploy this program.
"use strict";

const { exec, execFile } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const initSqlJs = require("sql.js");

const PUBLIC_DIR = "public";

// Hosts /safe/fetch may reach.
const ALLOWED_FETCH_HOSTS = new Set(["example.com", "www.example.com"]);

function param(req, name) {
  const value = req.query[name];
  return value === undefined ? "" : String(value);
}

function text(res, status, body) {
  res.status(status).type("text/plain").send(body);
}

function routes(db) {
  const app = express();

  app.get("/", (req, res) => text(res, 200, "js-vulnapp: see README.md for the routes\n"));
  app.get("/health", (req, res) => text(res, 200, "ok\n"));

  // CWE-22 (read): the name is joined to the served directory unchecked. path.join
  // normalizes the result, but a leading run of ../ still climbs out of the directory.
  app.get("/files", (req, res) => {
    fs.readFile(path.join(PUBLIC_DIR, param(req, "name")), (err, data) => {
      if (err) return text(res, 404, "not found\n");
      text(res, 200, data);
    });
  });

  // The correct version: resolve, then require the served directory as a prefix.
  app.get("/safe/files", (req, res) => {
    const file = within(PUBLIC_DIR, param(req, "name"));
    if (file === null) return text(res, 403, "forbidden\n");
    fs.readFile(file, (err, data) => {
      if (err) return text(res, 404, "not found\n");
      text(res, 200, data);
    });
  });

  // CWE-78: the host is spliced into a shell command line.
  app.get("/ping", (req, res) => {
    exec("echo pinging " + param(req, "host"), { timeout: 10000 }, (err, stdout, stderr) => {
      text(res, 200, stdout + stderr);
    });
  });

  // The correct version: the program is run directly, the host is one argument.
  app.get("/safe/ping", (req, res) => {
    execFile("echo", ["pinging", param(req, "host")], { timeout: 10000 }, (err, stdout, stderr) => {
      text(res, 200, stdout + stderr);
    });
  });

  // CWE-89: the name is concatenated into the statement. db.exec runs every statement
  // in the string, so stacked statements work too.
  app.get("/users", (req, res) => {
    const sql = "SELECT name FROM users WHERE name = '" + param(req, "name") + "' ORDER BY id";
    let results;
    try {
      results = db.exec(sql);
    } catch (err) {
      return text(res, 500, "query failed: " + err.message + "\n");
    }
    const names = results.flatMap((result) => result.values.map((row) => row[0]));
    text(res, 200, names.map((name) => name + "\n").join(""));
  });

  // The correct version: a bound parameter.
  app.get("/safe/users", (req, res) => {
    const names = [];
    const stmt = db.prepare("SELECT name FROM users WHERE name = ? ORDER BY id");
    try {
      stmt.bind([param(req, "name")]);
      while (stmt.step()) names.push(stmt.get()[0]);
    } catch (err) {
      return text(res, 500, "query failed\n");
    } finally {
      stmt.free();
    }
    text(res, 200, names.map((name) => name + "\n").join(""));
  });

  // CWE-918: the server fetches whatever URL it is given and returns the body.
  app.get("/fetch", async (req, res) => {
    try {
      const resp = await fetch(param(req, "url"));
      const body = Buffer.from(await resp.arrayBuffer());
      text(res, 200, body.subarray(0, 1 << 20));
    } catch (err) {
      const cause = err.cause ? " (" + err.cause.message + ")" : "";
      text(res, 502, "fetch failed: " + err.message + cause + "\n");
    }
  });

  // The correct version: only http(s) URLs of allow-listed hosts, redirects included.
  app.get("/safe/fetch", async (req, res) => {
    let target = param(req, "url");
    if (!allowedUrl(target)) return text(res, 403, "host not allowed\n");
    try {
      for (let hop = 0; hop < 5; hop++) {
        const resp = await fetch(target, { redirect: "manual" });
        const location = resp.headers.get("location");
        if (resp.status < 300 || resp.status >= 400 || !location) {
          const body = Buffer.from(await resp.arrayBuffer());
          return text(res, 200, body.subarray(0, 1 << 20));
        }
        target = new URL(location, target).href;
        if (!allowedUrl(target)) return text(res, 502, "redirect refused\n");
      }
      text(res, 502, "too many redirects\n");
    } catch (err) {
      text(res, 502, "fetch failed\n");
    }
  });

  // CWE-79 (reflected): the name is written into the HTML page as it came.
  app.get("/greet", (req, res) => {
    res.send("<!doctype html><html><body><h1>Hello, " + param(req, "name") + "!</h1></body></html>");
  });

  // The correct version: the name is HTML-escaped.
  app.get("/safe/greet", (req, res) => {
    res.send("<!doctype html><html><body><h1>Hello, " + escapeHtml(param(req, "name")) + "!</h1></body></html>");
  });

  return app;
}

// within resolves name under dir; it returns the path, or null if the path leaves dir.
function within(dir, name) {
  const root = path.resolve(dir);
  const file = path.resolve(root, name);
  return file.startsWith(root + path.sep) ? file : null;
}

function allowedUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  return (url.protocol === "http:" || url.protocol === "https:") && ALLOWED_FETCH_HOSTS.has(url.hostname.toLowerCase());
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// openDatabase opens a private in-memory SQLite database and seeds it.
async function openDatabase() {
  const SQL = await initSqlJs();
  const db = new SQL.Database();
  db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
    INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret'), ('bob', 'bob-secret');`);
  return db;
}

async function main() {
  const host = process.env.HOST || "0.0.0.0";
  const port = Number(process.env.PORT || 8080);
  const db = await openDatabase();
  routes(db).listen(port, host, (err) => {
    if (err) throw err;
    console.log(`js-vulnapp listening on ${host}:${port}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
