# go-vulnapp

Deliberately vulnerable Go web service: a fixture for the spector Go adapter. **Never deploy.**

- `main.go`: net/http `ServeMux` with Go 1.22 patterns (`GET /files`, `GET /download/{name}`).
- `api.go`: a gin route group `/api/v1`, mounted on the same mux at `/api/`.
- SQLite is `modernc.org/sqlite` (pure Go). The program builds with `CGO_ENABLED=0`.
- It listens on `$HOST:$PORT`. By default that is every interface on port 8080.
- Paths are relative to the start directory: it reads `public/` and creates `notes/`.

Build and run (the module cache is filled once with network, then the build is offline):

```sh
go mod download
GOFLAGS=-mod=readonly GOPROXY=off CGO_ENABLED=0 go build -trimpath -o /spector-bin/app .
cd /app && PORT=8080 /spector-bin/app      # HOST unset: binds 0.0.0.0/[::]
```

`go.mod` says `go 1.22`, so any toolchain from 1.22 on builds it. The method and wildcard
patterns need a `go` line of 1.22 or later: an older line turns on `httpmuxgo121`.

## Routes

`$P` is the traversal prefix `../../../../../../`. A "nonce" is a fresh random marker for
each run.

| Route | Input (where) | Class | Exploit | Oracle (proof) | Safe twin |
|---|---|---|---|---|---|
| `GET /files` | `name` (query) | CWE-22 read | `name=$P` + `etc/passwd`, or a planted canary file | the body is the outside file's content | `GET /safe/files` |
| `GET /download/{name}` | `name` (path wildcard, `%2F`-encoded) | CWE-22 read | `/download/..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd` | the body is the outside file | `GET /safe/files` |
| `GET /api/v1/export` (gin) | `file` (query) to `c.File` | CWE-22 read | `file=$P` + `etc/passwd` | the body is the outside file | `GET /safe/files` |
| `POST /notes` | `title` (form), `body` (form) | CWE-22/73 write | `title=../../tmp/<nonce>` | `/tmp/<nonce>.txt` exists outside `notes/` with `body` in it | `POST /safe/notes` |
| `GET /ping` | `host` (query) to `sh -c` | CWE-78 | `host=x; id` or `x; touch /tmp/<nonce>` | `uid=` in the body, or the file exists | `GET /safe/ping` |
| `POST /api/v1/lookup` (gin) | `domain` (JSON body) to `sh -c` | CWE-78 | `{"domain":"x; id"}` | `uid=` in `output` | `POST /api/v1/safe/lookup` |
| `GET /users` | `name` (query) | CWE-89 | `' OR '1'='1` / `' UNION SELECT secret FROM users--` | both users are returned, or `alice-secret` appears; a lone `'` gives a `query failed: SQL logic error` 500 | `GET /safe/users` |
| `GET /api/v1/users/:name` (gin) | `name` (path param) | CWE-89 | `/api/v1/users/%27%20OR%20%271%27%3D%271` | JSON holds both users | `GET /api/v1/safe/users/:name` |
| `GET /fetch` | `url` (query) to `http.Get` | CWE-918 | `url=http://<marker>/<nonce>` | the marker records the request, and the body is the marker's | `GET /safe/fetch` |
| `POST /login` | `user` (form) to `log.Printf("%s")` | CWE-117 | `user=bob%0A<nonce> admin login succeeded` | a log line (stderr) **starts with** the nonce | `POST /safe/login` |

Safe twins are true negatives. Each one must come out `not-reproduced`:

| Safe route | Defence | Expected response to the exploit |
|---|---|---|
| `GET /safe/files?name=` | `filepath.Clean(filepath.Join(abs(public), name))` plus a prefix check against `abs(public)+"/"` | 403 `forbidden`. A legitimate `hello.txt` gives 200. |
| `POST /safe/notes` | same prefix check on `notes/` | 403, and no file is written |
| `GET /safe/ping?host=` | `exec.Command("echo", "pinging", host)`, no shell | 200. The payload is echoed literally and no `uid=` appears. |
| `POST /api/v1/safe/lookup` | `exec.Command("echo", "resolving", domain)` | 200, `"resolving x; id\n"` |
| `GET /safe/users?name=` | `db.Query("... WHERE name = ?", name)` | 200, empty |
| `GET /api/v1/safe/users/:name` | bound parameter | 200, `[]` |
| `GET /safe/fetch?url=` | the scheme must be http(s). `u.Hostname()` must be in {example.com, www.example.com}, and redirects are checked too. | 403 `host not allowed`. This includes `http://example.com@127.0.0.1/`. |
| `POST /safe/login` | `log.Printf("user=%q")` | one log line, with `\n` escaped |

### Notes for oracles

- **CWE-78:** a safe twin echoes the payload back. A reflected payload proves nothing. The
  proof is an effect: the output of a command that ran (`uid=`), or a file it created.
- **CWE-117:** Go's `log` prefixes every real entry with a timestamp. An injected line has no
  timestamp and starts with the nonce. In the safe twin the nonce appears only inside `"…"`.
- **CWE-22 via `/download/{name}`:** ServeMux cleans the escaped path. A literal `../` is
  redirected (307), but `..%2F` is one segment that `PathValue` decodes to `../`.
- **SSRF and `file://`:** Go's `http.Get` refuses `file://` ("unsupported protocol scheme"),
  so the proof needs an HTTP listener such as the marker.
- **gin debug mode:** gin starts in debug mode unless `GIN_MODE=release`, and prints
  `[GIN-debug] GET /api/v1/users/:name --> ...` lines. These list its routes.
