# js-vulnapp

Deliberately vulnerable Express service: a fixture for the spector verifier. **Never deploy.**

- `server.js`: one Express 5 app with every route.
- `package.json` pins `express@5.2.1` and `sql.js@1.17.0`. `package-lock.json` (lockfile v3,
  69 packages, all from registry.npmjs.org) pins the rest.
- SQLite is `sql.js`, compiled to WebAssembly. There is no native module and no install
  script, so `npm ci` needs no compiler or python and works the same on amd64 and arm64.
- It listens on `$HOST:$PORT`. By default that is `0.0.0.0:8080`.
- Paths are relative to the start directory: it reads `public/`.
- It needs Node 18 or later (Express 5 and the global `fetch` require it). It was validated on Node 22.22.3 with npm 10.9.8.

Install and run:

```sh
npm ci
cd /app && PORT=8080 npm start      # = node server.js; HOST unset: binds 0.0.0.0
```

The server is ready once it prints `js-vulnapp listening on <host>:<port>` (stdout), well
under a second after start.

## Routes

`$P` is the traversal prefix `../../../../../../`. A "nonce" is a fresh random marker for
each run.

| Route | Input (where) | Class | Exploit | Oracle (proof) | Safe twin |
|---|---|---|---|---|---|
| `GET /files` | `name` (query) to `fs.readFile(path.join("public", name))` | CWE-22 read | `name=$P` + `etc/passwd`, or a planted canary file | the body is the outside file's content | `GET /safe/files` |
| `GET /ping` | `host` (query) to `child_process.exec("echo pinging " + host)` | CWE-78 | `host=x; id` or `x; touch /tmp/<nonce>` | `uid=` in the body, or the file exists | `GET /safe/ping` |
| `GET /users` | `name` (query), concatenated into the SQL run by `db.exec` | CWE-89 | `' OR '1'='1` / `' UNION SELECT secret FROM users--` | both users are returned, or `alice-secret` appears. A lone `'` gives a 500 `query failed: unrecognized token: ...` | `GET /safe/users` |
| `GET /fetch` | `url` (query) to `fetch` | CWE-918 | `url=http://<marker>/<nonce>` | the marker records the request, and the body is the marker's | `GET /safe/fetch` |
| `GET /greet` | `name` (query), concatenated into the HTML that `res.send` returns | CWE-79 reflected | `name=<script>alert('<nonce>')</script>` | the response is `text/html` and holds the `<script>` element unescaped | `GET /safe/greet` |

Safe twins are true negatives. Each one must come out `not-reproduced`:

| Safe route | Defence | Expected response to the exploit |
|---|---|---|
| `GET /safe/files?name=` | `path.resolve(resolve("public"), name)` must start with `resolve("public") + "/"` | 403 `forbidden`. A legitimate `hello.txt` gives 200. |
| `GET /safe/ping?host=` | `execFile("echo", ["pinging", host])`, no shell | 200. The payload is echoed literally and no `uid=` appears. |
| `GET /safe/users?name=` | `db.prepare("... WHERE name = ?")` + `bind([name])` | 200, empty. `alice` gives `alice`. |
| `GET /safe/fetch?url=` | the scheme must be http(s), and `new URL(url).hostname` must be in {example.com, www.example.com}. Each redirect hop is checked (`redirect: "manual"`). | 403 `host not allowed`. This includes `http://example.com@127.0.0.1/` and `file:///etc/passwd`. |
| `GET /safe/greet?name=` | `& < > " '` are HTML-escaped | 200, `&lt;script&gt;alert(&#39;<nonce>&#39;)&lt;/script&gt;` |

### Notes for oracles

- **CWE-22:** `path.join` keeps `public/` in front of an absolute name, so `name=/etc/passwd`
  gives 404. Only a `../` run escapes.
- **CWE-78:** a safe twin echoes the payload back. A reflected payload proves nothing. The
  proof is an effect: the output of a command that ran (`uid=`), or a file it created.
- **CWE-89:** `db.exec` runs every statement in the string, so stacked statements work.
  `x'; INSERT INTO users (name, secret) VALUES ('<nonce>','s');--` adds a row that
  `/safe/users?name=<nonce>` then returns. This changes the shared database, so later probes
  see the extra row.
- **SSRF and `file://`:** Node's `fetch` (undici) refuses `file:` (502 `fetch failed: fetch
  failed (not implemented... yet...)`), so the proof needs an HTTP listener such as the marker.
- **CWE-79:** the HTML-escaped safe twin still contains the nonce. Only the unescaped
  `<script>` (or an alert/DOM effect in a headless browser) proves the flaw. There is no CSP.
- **Query parsing:** Express 5 uses the "simple" query parser. A repeated key becomes an
  array, and the app turns it into a comma-joined string.
