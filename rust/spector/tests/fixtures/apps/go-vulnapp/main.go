// Command go-vulnapp is a deliberately vulnerable web service used as a spector fixture.
//
// Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the
// correct counterpart of one of them (a true negative): the verifier must answer
// `not-reproduced` for it. The routes are registered on a Go 1.22 net/http ServeMux
// (method and wildcard patterns); /api/v1 is a gin route group mounted on the same mux
// (api.go).
//
// The program listens on $HOST:$PORT (all interfaces, port 8080 by default) and reads its
// files relative to the directory it is started in (public/, notes/).
//
// Never deploy this program.
package main

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go: the program builds with CGO_ENABLED=0
)

const (
	publicDir = "public"
	notesDir  = "notes"
)

// Hosts /safe/fetch may reach.
var allowedFetchHosts = map[string]bool{"example.com": true, "www.example.com": true}

type app struct {
	db *sql.DB
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	host := os.Getenv("HOST") // empty: every interface
	if err := os.MkdirAll(notesDir, 0o755); err != nil {
		log.Fatalf("notes directory: %v", err)
	}
	db, err := openDatabase()
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	a := &app{db: db}
	addr := net.JoinHostPort(host, port)
	server := &http.Server{Addr: addr, Handler: a.routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("go-vulnapp listening on %s", addr)
	log.Fatal(server.ListenAndServe())
}

func (a *app) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", index)
	mux.HandleFunc("GET /health", health)

	mux.HandleFunc("GET /files", readFile)
	mux.HandleFunc("GET /download/{name}", download)
	mux.HandleFunc("POST /notes", saveNote)
	mux.HandleFunc("GET /ping", ping)
	mux.HandleFunc("GET /users", a.findUser)
	mux.HandleFunc("GET /fetch", fetch)
	mux.HandleFunc("POST /login", login)

	mux.HandleFunc("GET /safe/files", safeReadFile)
	mux.HandleFunc("POST /safe/notes", safeSaveNote)
	mux.HandleFunc("GET /safe/ping", safePing)
	mux.HandleFunc("GET /safe/users", a.safeFindUser)
	mux.HandleFunc("GET /safe/fetch", safeFetch)
	mux.HandleFunc("POST /safe/login", safeLogin)

	mux.Handle("/api/", a.apiRouter())
	return mux
}

func index(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "go-vulnapp: see README.md for the routes")
}

func health(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "ok")
}

// CWE-22 (read): the name is joined to the served directory unchecked. filepath.Join
// cleans the result, but a leading run of ../ still climbs out of the directory.
func readFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := os.ReadFile(filepath.Join(publicDir, name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

// CWE-22 (read) through a path wildcard: ServeMux unescapes the segment, so %2F becomes a
// separator after matching (the path itself is cleaned only in its escaped form).
func download(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := os.ReadFile(filepath.Join(publicDir, name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

// The correct version of both: clean, then require the served directory as a prefix.
func safeReadFile(w http.ResponseWriter, r *http.Request) {
	path, ok := within(publicDir, r.URL.Query().Get("name"))
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Write(data)
}

// within resolves name under dir and reports whether the result stays inside dir.
func within(dir, name string) (string, bool) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	path := filepath.Clean(filepath.Join(root, name))
	return path, strings.HasPrefix(path, root+string(os.PathSeparator))
}

// CWE-22 / CWE-73 (write): the title chooses the file that is written.
func saveNote(w http.ResponseWriter, r *http.Request) {
	title, body := r.FormValue("title"), r.FormValue("body")
	path := filepath.Join(notesDir, title+".txt")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	fmt.Fprintln(w, "saved")
}

// The correct version: the file must stay inside the notes directory.
func safeSaveNote(w http.ResponseWriter, r *http.Request) {
	title, body := r.FormValue("title"), r.FormValue("body")
	path, ok := within(notesDir, title+".txt")
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		http.Error(w, "could not save", http.StatusInternalServerError)
		return
	}
	fmt.Fprintln(w, "saved")
}

// CWE-78: the host is spliced into a shell command line.
func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "echo pinging "+host).CombinedOutput()
	w.Write(out)
}

// The correct version: the program is run directly, the host is one argument.
func safePing(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("echo", "pinging", host).CombinedOutput()
	w.Write(out)
}

// CWE-89: the name is concatenated into the statement.
func (a *app) findUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := a.db.Query("SELECT name FROM users WHERE name = '" + name + "' ORDER BY id")
	if err != nil {
		http.Error(w, "query failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeNames(w, rows)
}

// The correct version: a bound parameter.
func (a *app) safeFindUser(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := a.db.Query("SELECT name FROM users WHERE name = ? ORDER BY id", name)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	writeNames(w, rows)
}

func writeNames(w http.ResponseWriter, rows *sql.Rows) {
	defer rows.Close()
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			fmt.Fprintln(w, name)
		}
	}
}

// CWE-918: the server fetches whatever URL it is given and returns the body.
func fetch(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, "fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

// The correct version: only http(s) URLs of allow-listed hosts, redirects included.
func safeFetch(w http.ResponseWriter, r *http.Request) {
	target, err := url.Parse(r.URL.Query().Get("url"))
	if err != nil || !allowedURL(target) {
		http.Error(w, "host not allowed", http.StatusForbidden)
		return
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if !allowedURL(next.URL) {
				return fmt.Errorf("redirect to %s refused", next.URL.Hostname())
			}
			return nil
		},
	}
	resp, err := client.Get(target.String())
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func allowedURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && allowedFetchHosts[strings.ToLower(u.Hostname())]
}

// CWE-117: the user name goes to the log as it came, so a CR/LF in it forges an entry.
func login(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	log.Printf("login attempt user=%s", user)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintln(w, `{"ok":false}`)
}

// The correct version: %q escapes CR and LF.
func safeLogin(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	log.Printf("login attempt user=%q", user)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintln(w, `{"ok":false}`)
}

// openDatabase opens a private in-memory SQLite database and seeds it.
func openDatabase() (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:vulnapp?mode=memory&cache=shared")
	if err != nil {
		return nil, err
	}
	// One connection: an in-memory database lives as long as a connection to it.
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL);
		INSERT INTO users (name, secret) VALUES ('alice', 'alice-secret'), ('bob', 'bob-secret');`)
	return db, err
}
