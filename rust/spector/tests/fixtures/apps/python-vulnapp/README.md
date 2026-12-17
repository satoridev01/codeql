# python-vulnapp

Deliberately vulnerable Flask service: a fixture for the spector verifier. **Never deploy.**

- `app.py`: one Flask app with every route. `requirements.txt` pins every package, the
  transitive ones too.
- SQLite is the standard library's `sqlite3`: an in-memory database seeded with `alice` and `bob`.
- It listens on `$HOST:$PORT`. By default that is `0.0.0.0:8080`. Debug mode is off.
- Paths are relative to the start directory: it reads `public/`.
- It needs Python 3.10 or later (requests 2.34 and click 8.5 require it). It was validated on Python 3.12.

Install and run:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cd /app && PORT=8080 .venv/bin/python app.py      # HOST unset: binds 0.0.0.0
```

The server is ready once werkzeug prints ` * Running on http://...` (stderr), well under a
second after start. Each request is logged to stderr.

## Routes

`$P` is the traversal prefix `../../../../../../`. A "nonce" is a fresh random marker for
each run.

| Route | Input (where) | Class | Exploit | Oracle (proof) | Safe twin |
|---|---|---|---|---|---|
| `GET /files` | `name` (query) to `open(os.path.join("public", name))` | CWE-22 read | `name=$P` + `etc/passwd`, or a planted canary file. `name=/etc/passwd` works too, because `os.path.join` drops `public` for an absolute name. | the body is the outside file's content | `GET /safe/files` |
| `GET /ping` | `host` (query) to `subprocess.run("echo pinging " + host, shell=True)` | CWE-78 | `host=x; id` or `x; touch /tmp/<nonce>` | `uid=` in the body, or the file exists | `GET /safe/ping` |
| `GET /users` | `name` (query), `%`-formatted into the SQL | CWE-89 | `' OR '1'='1` / `' UNION SELECT secret FROM users--` | both users are returned, or `alice-secret` appears. A lone `'` gives a 500 `query failed: unrecognized token: ...` | `GET /safe/users` |
| `GET /fetch` | `url` (query) to `requests.get` | CWE-918 | `url=http://<marker>/<nonce>` | the marker records the request, and the body is the marker's | `GET /safe/fetch` |

Safe twins are true negatives. Each one must come out `not-reproduced`:

| Safe route | Defence | Expected response to the exploit |
|---|---|---|
| `GET /safe/files?name=` | `os.path.realpath(join(realpath(public), name))` must have `realpath(public)` as its `commonpath` (and differ from it) | 403 `forbidden`. A legitimate `hello.txt` gives 200. |
| `GET /safe/ping?host=` | `subprocess.run(["echo", "pinging", host])`, no shell | 200. The payload is echoed literally and no `uid=` appears. |
| `GET /safe/users?name=` | `execute("... WHERE name = ?", (name,))` | 200, empty. `alice` gives `alice`. |
| `GET /safe/fetch?url=` | the scheme must be http(s), and `urlsplit(url).hostname` must be in {example.com, www.example.com}. Each redirect hop is checked (`allow_redirects=False`). | 403 `host not allowed`. This includes `http://example.com@127.0.0.1/` and `file:///etc/passwd`. |

### Notes for oracles

- **CWE-78:** a safe twin echoes the payload back. A reflected payload proves nothing. The
  proof is an effect: the output of a command that ran (`uid=`), or a file it created.
- **CWE-89:** `sqlite3`'s `execute` runs only one statement. A stacked payload
  (`x'; INSERT ...;--`) gives a 500 `You can only execute one statement at a time.` To prove
  the injection, use a boolean or UNION payload.
- **SSRF and `file://`:** requests refuses `file://` (502 `fetch failed: No connection
  adapters were found for 'file:///etc/passwd'`), so the proof needs an HTTP listener such as
  the marker. The vulnerable route returns the requests error text, so a connection refused
  can be told apart from a timeout.
