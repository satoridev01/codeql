"""python-vulnapp-extra: a deliberately vulnerable Flask service used as a spector fixture.

It is python-vulnapp (path traversal, command injection, SQL injection, SSRF) plus the
"extra" families: template injection, XXE, XPath injection, open redirect, header
injection, code injection, unsafe deserialization (pickle, YAML), NoSQL injection, ReDoS,
regex injection, stack-trace exposure and cookies without flags. debug_app.py runs this
same app with Flask's debug mode on.

Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the
correct counterpart of one of them (a true negative): the verifier must answer
`not-reproduced` for it.

The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
relative to the directory it is started in (public/). The NoSQL routes need a MongoDB
server at $MONGO_URL (mongodb://127.0.0.1:27017/ by default); every other route works
without it.

Never deploy this program.
"""

import ast
import base64
import json
import os
import pickle
import re
import secrets
import sqlite3
import subprocess
import threading
import traceback
from urllib.parse import urljoin, urlsplit

import pymongo
import pymongo.errors
import requests
import yaml
from flask import Flask, Response, redirect, render_template_string, request
from jinja2 import Template, TemplateError
from lxml import etree

PUBLIC_DIR = "public"

# Hosts /safe/fetch may reach.
ALLOWED_FETCH_HOSTS = {"example.com", "www.example.com"}

MONGO_URL = os.environ.get("MONGO_URL", "mongodb://127.0.0.1:27017/")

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
    return text("python-vulnapp-extra: see README.md for the routes\n")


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


# ---------------------------------------------------------------------------------------
# The extra families. Same rule: each vulnerable route has a /safe/ twin that refuses the
# same payload.
# ---------------------------------------------------------------------------------------


# CWE-1336 (server-side template injection): the parameter is the template itself.
@app.get("/ssti")
def ssti():
    try:
        return text(render_template_string(request.args.get("tpl", "")))
    except TemplateError as e:
        return text("template error: %s\n" % e, 400)


# The same sink through Jinja2's Template class.
@app.get("/ssti/jinja")
def ssti_jinja():
    try:
        return text(Template(request.args.get("tpl", "")).render())
    except TemplateError as e:
        return text("template error: %s\n" % e, 400)


# The correct version: a constant template, the input is only a variable in it.
@app.get("/safe/ssti")
def safe_ssti():
    return text(render_template_string("{{ tpl }}", tpl=request.args.get("tpl", "")))


# CWE-611 (XXE): the parser substitutes entities (external ones too) and may use the
# network. The document's text is echoed back, so an entity's content is visible.
@app.post("/xxe")
def xxe():
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    try:
        root = etree.fromstring(request.get_data(), parser)
    except etree.XMLSyntaxError as e:
        return text("bad xml: %s\n" % e, 400)
    return text("parsed: %s\n" % "".join(root.itertext()))


# The correct version: no entity substitution, no DTD loading, no network.
@app.post("/safe/xxe")
def safe_xxe():
    parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
    try:
        root = etree.fromstring(request.get_data(), parser)
    except etree.XMLSyntaxError as e:
        return text("bad xml: %s\n" % e, 400)
    return text("parsed: %s\n" % "".join(root.itertext()))


# The directory searched by /xpath. The <secret> element is never meant to be returned.
USERS_XML = etree.fromstring(
    b"""<users>
  <user><name>alice</name><role>user</role></user>
  <user><name>bob</name><role>auditor</role></user>
  <secret>xpath-secret-5150</secret>
</users>"""
)


def node_lines(result):
    """One line per XPath result (elements give their text, other values themselves)."""
    if not isinstance(result, list):
        result = [result]
    return "".join("%s\n" % getattr(n, "text", n) for n in result)


# CWE-643 (XPath injection): the name is concatenated into the expression.
@app.get("/xpath")
def xpath():
    name = request.args.get("name", "")
    try:
        result = USERS_XML.xpath("//user[name='" + name + "']/role")
    except etree.XPathError as e:
        return text("xpath failed: %s\n" % e, 400)
    return text(node_lines(result))


# The correct version: the name is an XPath variable, never part of the expression.
@app.get("/safe/xpath")
def safe_xpath():
    try:
        result = USERS_XML.xpath("//user[name=$name]/role", name=request.args.get("name", ""))
    except etree.XPathError:
        return text("xpath failed\n", 400)
    return text(node_lines(result))


# CWE-601 (open redirect): the target is taken as is.
@app.get("/redirect")
def open_redirect():
    return redirect(request.args.get("next", "/"))


# The correct version: only a path on this site (no scheme, no host, no // or \).
@app.get("/safe/redirect")
def safe_redirect():
    target = request.args.get("next", "/")
    if not local_path(target):
        return text("redirect refused\n", 400)
    return redirect(target)


def local_path(target):
    try:
        parts = urlsplit(target)
    except ValueError:
        return False
    return (
        not parts.scheme
        and not parts.netloc
        and target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
    )


# CWE-113 (header injection), header value. Werkzeug refuses CR and LF in header values
# (ValueError, answered 500), so as shipped this route cannot split the response. CodeQL
# models that check and reports nothing here (see README).
@app.get("/header")
def header_value():
    resp = text("ok\n")
    resp.headers["X-Name"] = request.args.get("v", "")
    return resp


# CWE-113 (header injection), header name. Werkzeug checks header values but not names:
# a name carrying CRLF ends the header line and starts new ones.
@app.get("/header/name")
def header_name():
    resp = text("ok\n")
    resp.headers[request.args.get("name", "X-Custom")] = "1"
    return resp


# The correct version of /header: CR and LF are refused before the header is set.
@app.get("/safe/header")
def safe_header_value():
    value = request.args.get("v", "")
    if "\r" in value or "\n" in value:
        return text("bad header value\n", 400)
    resp = text("ok\n")
    resp.headers["X-Name"] = value
    return resp


HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


# The correct version of /header/name: the name must be a plain token.
@app.get("/safe/header/name")
def safe_header_name():
    name = request.args.get("name", "X-Custom")
    if not HEADER_NAME.fullmatch(name):
        return text("bad header name\n", 400)
    resp = text("ok\n")
    resp.headers[name] = "1"
    return resp


# CWE-94 (code injection): the expression is evaluated as Python.
@app.get("/eval")
def code_eval():
    try:
        value = eval(request.args.get("expr", ""))
    except Exception as e:
        return text("eval failed: %s\n" % e, 400)
    return text("%s\n" % (value,))


# The correct version: only Python literals (numbers, strings, lists, dicts...).
@app.get("/safe/eval")
def safe_code_eval():
    try:
        value = ast.literal_eval(request.args.get("expr", ""))
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return text("not a literal\n", 400)
    return text("%s\n" % (value,))


# CWE-502 (unsafe deserialization): the body is a base64 pickle.
@app.post("/pickle")
def unpickle():
    try:
        obj = pickle.loads(base64.b64decode(request.get_data()))
    except Exception as e:
        return text("unpickle failed: %s\n" % e, 400)
    return text("%r\n" % (obj,))


# The correct version: the same base64 body, read as JSON data.
@app.post("/safe/pickle")
def safe_unpickle():
    try:
        obj = json.loads(base64.b64decode(request.get_data()))
    except ValueError:
        return text("not a base64 JSON document\n", 400)
    return text("%r\n" % (obj,))


# CWE-502 (unsafe deserialization): YAML with the full (unsafe) loader.
@app.post("/yaml")
def unsafe_yaml():
    try:
        obj = yaml.load(request.get_data(), Loader=yaml.Loader)
    except Exception as e:
        return text("yaml failed: %s\n" % e, 400)
    return text("%r\n" % (obj,))


# The correct version: the safe loader builds plain data only.
@app.post("/safe/yaml")
def safe_yaml():
    try:
        obj = yaml.safe_load(request.get_data())
    except yaml.YAMLError as e:
        return text("refused: %s\n" % str(e).splitlines()[0], 400)
    return text("%r\n" % (obj,))


_mongo_users = None
_mongo_lock = threading.Lock()


def mongo_users():
    """The users collection, connected and seeded on first use."""
    global _mongo_users
    with _mongo_lock:
        if _mongo_users is None:
            client = pymongo.MongoClient(MONGO_URL, serverSelectionTimeoutMS=3000)
            users = client["vulnapp"]["users"]
            users.delete_many({})
            users.insert_many(
                [
                    {"name": "alice", "secret": "alice-mongo-secret"},
                    {"name": "bob", "secret": "bob-mongo-secret"},
                ]
            )
            _mongo_users = users
        return _mongo_users


def name_lines(rows):
    return text("".join("%s\n" % row["name"] for row in sorted(rows, key=lambda r: r["name"])))


# CWE-943 (NoSQL injection): the JSON "name" goes into the filter as is, so an object
# such as {"$ne": null} becomes a query operator. (CodeQL does not raise this shape: see
# README; /nosql/raw is the same flaw in the shape it does raise.)
@app.post("/nosql")
def nosql_find():
    try:
        rows = list(mongo_users().find({"name": request.json["name"]}, {"_id": 0, "name": 1}))
    except (KeyError, TypeError):
        return text("expected a JSON object with a name\n", 400)
    except pymongo.errors.PyMongoError as e:
        return text("mongo unavailable: %s\n" % e, 503)
    return name_lines(rows)


# CWE-943 (NoSQL injection): the same flaw, the body decoded with json.loads.
@app.post("/nosql/raw")
def nosql_find_raw():
    try:
        name = json.loads(request.get_data())["name"]
    except (ValueError, KeyError, TypeError):
        return text("expected a JSON object with a name\n", 400)
    try:
        rows = list(mongo_users().find({"name": name}, {"_id": 0, "name": 1}))
    except pymongo.errors.PyMongoError as e:
        return text("mongo unavailable: %s\n" % e, 503)
    return name_lines(rows)


# The correct version (of both): the name must be a string.
@app.post("/safe/nosql")
def safe_nosql_find():
    try:
        name = json.loads(request.get_data())["name"]
    except (ValueError, KeyError, TypeError):
        return text("expected a JSON object with a name\n", 400)
    if not isinstance(name, str):
        return text("name must be a string\n", 400)
    try:
        rows = list(mongo_users().find({"name": name}, {"_id": 0, "name": 1}))
    except pymongo.errors.PyMongoError as e:
        return text("mongo unavailable: %s\n" % e, 503)
    return name_lines(rows)


# CWE-1333 (ReDoS): a nested quantifier backtracks exponentially on "aaaa...!".
@app.get("/redos")
def redos():
    s = request.args.get("s", "")
    return text("match\n" if re.match(r"^(a+)+$", s) else "no match\n")


# The correct version: the same language without the nested quantifier (linear time).
@app.get("/safe/redos")
def safe_redos():
    s = request.args.get("s", "")
    return text("match\n" if re.fullmatch(r"a+", s) else "no match\n")


# The names /regex searches.
NAMES = ["alice", "bob", "carol", "mallory"]


# CWE-730 (regex injection): the search term is compiled as a regular expression.
@app.get("/regex")
def regex_search():
    pattern = request.args.get("pattern", "")
    try:
        found = [n for n in NAMES if re.search(pattern, n)]
    except re.error as e:
        return text("bad pattern: %s\n" % e, 400)
    return text("".join("%s\n" % n for n in found))


# The correct version: the term is escaped, so it only ever matches itself.
@app.get("/safe/regex")
def safe_regex_search():
    pattern = re.escape(request.args.get("pattern", ""))
    return text("".join("%s\n" % n for n in NAMES if re.search(pattern, n)))


# CWE-209 (stack-trace exposure): the traceback is the error response.
@app.get("/trace")
def trace():
    try:
        return text("%d\n" % (100 // int(request.args.get("n", "1"))))
    except Exception:
        # The Response is built here, not through text(): CodeQL reports the sink where
        # the response is made, and this keeps the alert on this route.
        return Response(traceback.format_exc(), status=500, mimetype="text/plain")


# The correct version: the traceback goes to the log, the client gets a generic error.
@app.get("/safe/trace")
def safe_trace():
    try:
        return text("%d\n" % (100 // int(request.args.get("n", "1"))))
    except Exception:
        app.logger.exception("division failed")
        return text("internal error\n", 500)


# CWE-614 / CWE-1004 / CWE-1275: a session cookie without Secure and HttpOnly, and with
# SameSite=None. (CodeQL's cookie rules only report cookies whose name looks sensitive:
# "sessionid" does, "session" does not.)
@app.get("/cookie")
def insecure_cookie():
    resp = text("cookie set\n")
    resp.set_cookie(
        "sessionid", secrets.token_hex(16), secure=False, httponly=False, samesite="None"
    )
    return resp


# The correct version: Secure, HttpOnly, SameSite=Lax.
@app.get("/safe/cookie")
def safe_cookie():
    resp = text("cookie set\n")
    resp.set_cookie(
        "sessionid", secrets.token_hex(16), secure=True, httponly=True, samesite="Lax"
    )
    return resp


# An unhandled error. With debug off (this file) Flask answers a generic 500. Under
# debug_app.py the Werkzeug debugger answers it with the traceback page (CWE-215/489).
@app.get("/crash")
def crash():
    return text("%d\n" % (100 // int(request.args.get("n", "0"))))


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    # debug stays off: the Werkzeug debugger would be a second, unintended RCE.
    # debug_app.py is the variant with it on.
    app.run(host=host, port=port, debug=False, threaded=True)
