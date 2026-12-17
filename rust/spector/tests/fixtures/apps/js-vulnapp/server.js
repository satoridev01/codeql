// js-vulnapp-extra: a deliberately vulnerable Express service used as a spector fixture.
// It is js-vulnapp (path read, command injection, SQL injection, SSRF, reflected XSS) plus
// the exploitation families of extraRoutes(): template injection, XXE, XPath injection,
// open redirect, CORS, unverified JWT, code injection, prototype pollution, ReDoS and
// resource exhaustion, stack-trace exposure, cookie flags and unsafe deserialization.
//
// Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the
// correct counterpart of one of them (a true negative): the verifier must answer
// `not-reproduced` for it. SQLite is sql.js (WebAssembly, no native module to build).
// libxmljs is a native module: `npm ci` compiles it (python3, make and g++ are needed).
//
// The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
// relative to the directory it is started in (public/).
//
// Never deploy this program.
"use strict";

const { exec, execFile } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DOMParser } = require("@xmldom/xmldom");
const cors = require("cors");
const ejs = require("ejs");
const express = require("express");
const yaml = require("js-yaml");
const yamlJsTypes = require("js-yaml-js-types");
const jwt = require("jsonwebtoken");
const libxmljs = require("libxmljs");
const { MongoClient } = require("mongodb");
const serialize = require("node-serialize");
const initSqlJs = require("sql.js");
const xpath = require("xpath");

const PUBLIC_DIR = "public";

// Hosts /safe/fetch may reach.
const ALLOWED_FETCH_HOSTS = new Set(["example.com", "www.example.com"]);

// Origins the /safe/cors routes trust with credentials.
const ALLOWED_ORIGINS = ["https://app.example.com"];

// The key /jwt/login signs with and /safe/jwt/me verifies with: JWT_SECRET, or a random
// key for this run.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");

// The directory the XPath routes query. The secrets must never be returned.
const USERS_XML =
  "<users>" +
  "<user><name>alice</name><email>alice@example.com</email><secret>alice-secret</secret></user>" +
  "<user><name>bob</name><email>bob@example.com</email><secret>bob-secret</secret></user>" +
  "</users>";

// A js-yaml schema that also builds JavaScript functions (!!js/function), regexps and
// undefined: loading untrusted YAML with it runs the attacker's code.
const UNSAFE_YAML_SCHEMA = yaml.DEFAULT_SCHEMA.extend(yamlJsTypes.all);

// The settings /proto/setting edits.
const SETTINGS = { ui: { theme: "light" }, mail: { sender: "noreply@example.com" } };

// The data the CORS routes hand out to a signed-in browser.
const ACCOUNT = { user: "alice", email: "alice@example.com", apiKey: "ak_live_alice_0001" };

// The MongoDB the /nosql routes use (MONGO_URL). Only those routes need it: without a
// server they answer 503 and the rest of the program works.
const MONGO_URL = process.env.MONGO_URL || "mongodb://127.0.0.1:27017";
let mongoUsers = null;

// usersCollection connects on first use and seeds vulnapp.users with alice and bob.
function usersCollection() {
  if (mongoUsers === null) {
    const client = new MongoClient(MONGO_URL, { serverSelectionTimeoutMS: 3000 });
    mongoUsers = client
      .connect()
      .then(async () => {
        const users = client.db("vulnapp").collection("users");
        await users.deleteMany({});
        await users.insertMany([
          { name: "alice", password: "alice-pw-7f3a", role: "admin" },
          { name: "bob", password: "bob-pw-91c2", role: "user" },
        ]);
        return users;
      })
      .catch((err) => {
        mongoUsers = null;
        client.close().catch(() => {});
        throw err;
      });
  }
  return mongoUsers;
}

function param(req, name) {
  const value = req.query[name];
  return value === undefined ? "" : String(value);
}

function text(res, status, body) {
  res.status(status).type("text/plain").send(body);
}

function routes(db) {
  const app = express();

  app.get("/", (req, res) => text(res, 200, "js-vulnapp-extra: see README.md for the routes\n"));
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

  extraRoutes(app);
  return app;
}

// The routes js-vulnapp-extra adds to js-vulnapp.
function extraRoutes(app) {
  const usersDoc = new DOMParser().parseFromString(USERS_XML, "text/xml");
  const textBody = express.text({ type: "*/*", limit: "1mb" });
  const jsonBody = express.json();
  const formBody = express.urlencoded({ extended: false });

  // CWE-1336 / CWE-94 (template injection): the query is the EJS template. EJS compiles it
  // to a function, so `<%= ... %>` runs any JavaScript.
  app.get("/render", (req, res) => {
    let page;
    try {
      page = ejs.render(param(req, "template"), { name: "guest" });
    } catch (err) {
      return text(res, 400, "template error\n");
    }
    text(res, 200, page);
  });

  // The correct version: the template is fixed and the input is only data (and escaped).
  app.get("/safe/render", (req, res) => {
    text(res, 200, ejs.render("Template preview: <%= template %>\n", { template: param(req, "template") }));
  });

  // CWE-611 (XXE): the posted document is parsed with entity substitution (noent), so an
  // external entity reads a local file into the text the route returns.
  app.post("/xml", textBody, (req, res) => {
    let doc;
    try {
      doc = libxmljs.parseXml(bodyText(req), { noent: true });
    } catch (err) {
      return text(res, 400, "invalid xml\n");
    }
    text(res, 200, doc.root() ? doc.root().text() : "");
  });

  // The correct version: no DTD is accepted and entities are left alone.
  app.post("/safe/xml", textBody, (req, res) => {
    const body = bodyText(req);
    if (/<!DOCTYPE/i.test(body)) return text(res, 400, "DTDs are not accepted\n");
    let doc;
    try {
      doc = libxmljs.parseXml(body, { noent: false, nonet: true });
    } catch (err) {
      return text(res, 400, "invalid xml\n");
    }
    text(res, 200, doc.root() ? doc.root().text() : "");
  });

  // CWE-643 (XPath injection): the name is spliced into the expression. A quote closes the
  // predicate; a union then selects the secrets.
  app.get("/xpath/user", (req, res) => {
    let nodes;
    try {
      nodes = xpath.select("//user[name='" + param(req, "name") + "']/email", usersDoc);
    } catch (err) {
      return text(res, 400, "bad query\n");
    }
    if (nodes.length === 0) return text(res, 404, "no such user\n");
    text(res, 200, nodes.map((node) => node.textContent + "\n").join(""));
  });

  // The correct version: the expression is constant; the name is compared in JavaScript.
  app.get("/safe/xpath/user", (req, res) => {
    const name = param(req, "name");
    const emails = xpath
      .select("//user", usersDoc)
      .filter((user) => xpath.select1("string(name)", user) === name)
      .map((user) => xpath.select1("string(email)", user));
    if (emails.length === 0) return text(res, 404, "no such user\n");
    text(res, 200, emails.map((email) => email + "\n").join(""));
  });

  // CWE-943 (NoSQL injection): the JSON body's values go into the query object as they
  // are, so {"password": {"$ne": null}} matches any password (MongoDB, MONGO_URL).
  app.post("/nosql/login", jsonBody, async (req, res) => {
    const body = req.body || {};
    let users;
    try {
      users = await usersCollection();
    } catch (err) {
      return text(res, 503, "database unavailable\n");
    }
    const user = await users.findOne({ name: body.name, password: body.password });
    if (!user) return text(res, 401, "invalid credentials\n");
    res.json({ name: user.name, role: user.role });
  });

  // The correct version: both values must be strings, compared with $eq.
  app.post("/safe/nosql/login", jsonBody, async (req, res) => {
    const body = req.body || {};
    if (typeof body.name !== "string" || typeof body.password !== "string") {
      return text(res, 400, "name and password must be strings\n");
    }
    let users;
    try {
      users = await usersCollection();
    } catch (err) {
      return text(res, 503, "database unavailable\n");
    }
    const user = await users.findOne({ name: { $eq: body.name }, password: { $eq: body.password } });
    if (!user) return text(res, 401, "invalid credentials\n");
    res.json({ name: user.name, role: user.role });
  });

  // CWE-601 (open redirect): the server redirects to whatever `next` says.
  app.get("/redirect", (req, res) => {
    res.redirect(param(req, "next") || "/");
  });

  // The correct version: only a path on this site.
  app.get("/safe/redirect", (req, res) => {
    const next = param(req, "next") || "/";
    if (!isLocalPath(next)) return text(res, 400, "only local paths\n");
    res.redirect(next);
  });

  // CWE-942 / CWE-346 (CORS): any Origin is echoed back with credentials allowed, so any
  // site can read the signed-in user's account from a browser.
  app.get("/cors/account", (req, res) => {
    const origin = req.get("origin");
    if (origin) {
      res.set("Access-Control-Allow-Origin", origin);
      res.set("Access-Control-Allow-Credentials", "true");
    }
    res.json(ACCOUNT);
  });

  // The correct version: only allow-listed origins are echoed.
  app.get("/safe/cors/account", (req, res) => {
    const origin = req.get("origin");
    res.set("Vary", "Origin");
    if (origin && ALLOWED_ORIGINS.includes(origin)) {
      res.set("Access-Control-Allow-Origin", origin);
      res.set("Access-Control-Allow-Credentials", "true");
    }
    res.json(ACCOUNT);
  });

  // CWE-942 through the cors package: `origin: true` reflects every Origin, with credentials.
  app.get("/cors/pkg/account", cors({ origin: true, credentials: true }), (req, res) => {
    res.json(ACCOUNT);
  });

  // The correct version: an origin allow-list.
  app.get("/safe/cors/pkg/account", cors({ origin: ALLOWED_ORIGINS, credentials: true }), (req, res) => {
    res.json(ACCOUNT);
  });

  // Issues an HS256 token signed with JWT_SECRET (role "user"): the legitimate token.
  app.post("/jwt/login", formBody, (req, res) => {
    const user = String((req.body || {}).user || "guest");
    res.json({ token: jwt.sign({ sub: user, role: "user" }, JWT_SECRET, { algorithm: "HS256", expiresIn: "1h" }) });
  });

  // CWE-347 (JWT signature not verified): verify() is given no key and allows "none", so
  // an unsigned token with any claims is accepted.
  app.get("/jwt/me", (req, res) => {
    let claims;
    try {
      claims = jwt.verify(bearer(req), null, { algorithms: ["none"] });
    } catch (err) {
      return text(res, 401, "invalid token\n");
    }
    res.json({ sub: claims.sub, role: claims.role, admin: claims.role === "admin" });
  });

  // The correct version: the signature is checked with the key, HS256 only.
  app.get("/safe/jwt/me", (req, res) => {
    let claims;
    try {
      claims = jwt.verify(bearer(req), JWT_SECRET, { algorithms: ["HS256"] });
    } catch (err) {
      return text(res, 401, "invalid token\n");
    }
    res.json({ sub: claims.sub, role: claims.role, admin: claims.role === "admin" });
  });

  // CWE-94 (code injection): the expression is passed to eval. A direct eval sees this
  // module's scope, `require` included.
  app.get("/eval", (req, res) => {
    let result;
    try {
      result = eval(param(req, "expr"));
    } catch (err) {
      return text(res, 400, "evaluation failed\n");
    }
    text(res, 200, String(result) + "\n");
  });

  // The correct version: integer arithmetic, parsed here; nothing is evaluated.
  app.get("/safe/eval", (req, res) => {
    const value = arithmetic(param(req, "expr"));
    if (value === null) return text(res, 400, "only integer arithmetic (+ - *) is accepted\n");
    text(res, 200, value + "\n");
  });

  // CWE-1321 (prototype pollution): the JSON body is deep-merged with a merge that follows
  // any key, `__proto__` included, so `{"__proto__": {...}}` writes to Object.prototype.
  app.post("/proto/preferences", jsonBody, (req, res) => {
    res.json(deepMerge({ theme: "light" }, req.body || {}));
  });

  // The correct version: the merge skips __proto__, constructor and prototype.
  app.post("/safe/proto/preferences", jsonBody, (req, res) => {
    res.json(safeMerge({ theme: "light" }, req.body || {}));
  });

  // CWE-1321 through an assignment: SETTINGS[section][key] = value with both names from the
  // form; section=__proto__ writes to Object.prototype.
  app.post("/proto/setting", formBody, (req, res) => {
    const form = req.body || {};
    const section = String(form.section || "");
    const key = String(form.key || "");
    if (!SETTINGS[section]) SETTINGS[section] = {};
    SETTINGS[section][key] = String(form.value || "");
    res.json(SETTINGS);
  });

  // The correct version: only the existing sections, and no prototype keys.
  app.post("/safe/proto/setting", formBody, (req, res) => {
    const form = req.body || {};
    const section = String(form.section || "");
    const key = String(form.key || "");
    if (!Object.hasOwn(SETTINGS, section) || key === "__proto__" || key === "constructor" || key === "prototype") {
      return text(res, 400, "unknown setting\n");
    }
    SETTINGS[section][key] = String(form.value || "");
    res.json(SETTINGS);
  });

  // The gadget the pollution reaches: a fresh options object has no own `banner`, so a
  // polluted Object.prototype.banner is what this route prints.
  app.get("/proto/banner", (req, res) => {
    const options = {};
    text(res, 200, (options.banner || "welcome") + "\n");
  });

  // CWE-1333 (ReDoS): a regexp with exponential backtracking, `^([a-z0-9]+\s?)*$`, checks the
  // query. A run of letters followed by `!` takes time doubling with each letter.
  app.get("/redos/username", (req, res) => {
    const valid = /^([a-z0-9]+\s?)*$/i.test(param(req, "value"));
    text(res, 200, valid ? "valid\n" : "invalid\n");
  });

  // The correct version: an unambiguous regexp (each repetition starts with the space) and
  // a length cap.
  app.get("/safe/redos/username", (req, res) => {
    const value = param(req, "value");
    const valid = value.length <= 64 && /^[a-z0-9]+(\s[a-z0-9]+)*$/i.test(value);
    text(res, 200, valid ? "valid\n" : "invalid\n");
  });

  // CWE-1333 (polynomial ReDoS): the `\s+$` alternative is quadratic in a run of spaces that
  // is not at the end of the posted text.
  app.post("/redos/trim", textBody, (req, res) => {
    const body = typeof req.body === "string" ? req.body : "";
    const trimmed = body.replace(/^\s+|\s+$/g, "");
    text(res, 200, "length " + trimmed.length + "\n");
  });

  // The correct version: String.prototype.trim is linear.
  app.post("/safe/redos/trim", textBody, (req, res) => {
    text(res, 200, "length " + bodyText(req).trim().length + "\n");
  });

  // CWE-730 (regex injection): the pattern is compiled as given, so `^(a+)+$` against a run
  // of `a` followed by `!` blocks the event loop.
  app.get("/regex/search", (req, res) => {
    let pattern;
    try {
      pattern = new RegExp(param(req, "pattern"));
    } catch (err) {
      return text(res, 400, "bad pattern\n");
    }
    text(res, 200, pattern.test(param(req, "text")) ? "match\n" : "no match\n");
  });

  // The correct version: the pattern is escaped and matched as literal text.
  app.get("/safe/regex/search", (req, res) => {
    const pattern = new RegExp(escapeRegExp(param(req, "pattern")));
    text(res, 200, pattern.test(param(req, "text")) ? "match\n" : "no match\n");
  });

  // CWE-834 (loop bound injection): `items` is any JSON value; an object with a huge
  // `length` makes the loop run that many times.
  app.post("/loop/sum", jsonBody, (req, res) => {
    const items = (req.body || {}).items;
    if (items === undefined || items === null) return text(res, 400, "items required\n");
    let total = 0;
    for (let i = 0; i < items.length; i++) {
      total += Number(items[i]) || 0;
    }
    res.json({ total });
  });

  // The correct version: an array of at most 10000 items.
  app.post("/safe/loop/sum", jsonBody, (req, res) => {
    const items = (req.body || {}).items;
    if (!Array.isArray(items) || items.length > 10000) return text(res, 400, "items must be an array of at most 10000 numbers\n");
    let total = 0;
    for (let i = 0; i < items.length; i++) {
      total += Number(items[i]) || 0;
    }
    res.json({ total });
  });

  // CWE-209 (stack trace exposure): a parse error is answered with its stack, which names
  // the program's files and line numbers.
  app.get("/stack/parse", (req, res) => {
    try {
      res.json(JSON.parse(param(req, "json")));
    } catch (err) {
      res.status(500).type("text/plain").send(err.stack);
    }
  });

  // The correct version: the stack goes to the log, the client gets a fixed message.
  app.get("/safe/stack/parse", (req, res) => {
    try {
      res.json(JSON.parse(param(req, "json")));
    } catch (err) {
      console.error(err.stack);
      text(res, 400, "invalid JSON\n");
    }
  });

  // CWE-614 / CWE-1004 (cookie flags): the session cookie is set without Secure and
  // without HttpOnly (and without SameSite).
  app.post("/cookie/login", formBody, (req, res) => {
    res.cookie("session_id", crypto.randomBytes(16).toString("hex"));
    text(res, 200, "signed in\n");
  });

  // The correct version: HttpOnly, Secure and SameSite=Strict.
  app.post("/safe/cookie/login", formBody, (req, res) => {
    res.cookie("session_id", crypto.randomBytes(16).toString("hex"), { httpOnly: true, secure: true, sameSite: "strict" });
    text(res, 200, "signed in\n");
  });

  // CWE-502 (unsafe deserialization): the posted YAML is loaded with a schema that builds
  // functions (!!js/function). Concatenating the profile name calls its toString.
  app.post("/yaml/profile", textBody, (req, res) => {
    let profile;
    try {
      profile = yaml.load(bodyText(req), { schema: UNSAFE_YAML_SCHEMA });
    } catch (err) {
      return text(res, 400, "invalid yaml\n");
    }
    text(res, 200, "Hello " + (profile && profile.name) + "\n");
  });

  // The correct version: js-yaml's default schema, which has no function type.
  app.post("/safe/yaml/profile", textBody, (req, res) => {
    let profile;
    try {
      profile = yaml.load(bodyText(req));
    } catch (err) {
      return text(res, 400, "invalid yaml\n");
    }
    text(res, 200, "Hello " + (profile && profile.name) + "\n");
  });

  // CWE-502 through node-serialize: unserialize evals every `_$$ND_FUNC$$_` value, and a
  // trailing `()` runs the function while the state is restored.
  app.post("/session/restore", textBody, (req, res) => {
    let state;
    try {
      state = serialize.unserialize(bodyText(req));
    } catch (err) {
      return text(res, 400, "invalid state\n");
    }
    res.json(state);
  });

  // The correct version: JSON.parse builds data only.
  app.post("/safe/session/restore", textBody, (req, res) => {
    let state;
    try {
      state = JSON.parse(bodyText(req));
    } catch (err) {
      return text(res, 400, "invalid state\n");
    }
    res.json(state);
  });
}

function bodyText(req) {
  return typeof req.body === "string" ? req.body : "";
}

function bearer(req) {
  const header = req.get("authorization") || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}

function isLocalPath(target) {
  return target.startsWith("/") && !target.startsWith("//") && !target.startsWith("/\\") && !/[\r\n\t]/.test(target);
}

function isObject(value) {
  return value !== null && typeof value === "object";
}

// deepMerge copies source into target, recursing where both sides hold an object. It
// follows every key: for "__proto__", target[key] is Object.prototype.
function deepMerge(target, source) {
  for (const key in source) {
    if (isObject(target[key]) && isObject(source[key])) {
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// safeMerge is deepMerge over own keys, without the keys that reach a prototype.
function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (Object.hasOwn(target, key) && isObject(target[key]) && isObject(source[key])) {
      safeMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// arithmetic evaluates integer + - * (with the usual precedence), or returns null.
function arithmetic(expr) {
  if (!/^\s*\d{1,9}(\s*[-+*]\s*\d{1,9})*\s*$/.test(expr)) return null;
  const tokens = expr.match(/\d+|[-+*]/g);
  const terms = [];
  let sign = 1;
  let product = Number(tokens[0]);
  for (let i = 1; i < tokens.length; i += 2) {
    const op = tokens[i];
    const operand = Number(tokens[i + 1]);
    if (op === "*") {
      product *= operand;
    } else {
      terms.push(sign * product);
      sign = op === "+" ? 1 : -1;
      product = operand;
    }
  }
  terms.push(sign * product);
  return String(terms.reduce((a, b) => a + b, 0));
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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
    console.log(`js-vulnapp-extra listening on ${host}:${port}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
