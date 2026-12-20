"""A cheap look at a checkout before CodeQL is spent on it.

A scan costs minutes of extraction per repository, and far more repositories are pushed
than a pass can scan. The adapter can only prove a flow that ends in an API it has an
oracle for, so a tree in which none of those APIs is ever named cannot yield a proof,
whatever the analysis says: it is skipped. The others are ranked, so the scan lane takes
the most promising first. The patterns over-approximate on purpose (a name is enough):
this prunes and orders, it never decides that something is vulnerable.

It also recognizes a project that is vulnerable on purpose (a training application, a
CTF): its findings are the point, and nobody is to be told about them.
"""
from __future__ import annotations

import os
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

#: Directories that hold no code of the deployed program.
SKIPPED_DIRECTORIES = frozenset({
    "target", "vendor", "node_modules", "tests", "benches", "examples", "fuzz", "dist", "build", "docs",
    "third_party", "third-party",
})
MAX_FILES = 6000
MAX_FILE_BYTES = 1_500_000

#: One pattern per exploit family the adapter has an oracle for: the APIs whose arguments
#: CodeQL's Rust queries treat as that family's sinks, named loosely.
FAMILIES: Dict[str, "re.Pattern[str]"] = {
    "path": re.compile(
        r"\bfs::(?:read|read_to_string|write|remove_file|remove_dir|remove_dir_all|create_dir|create_dir_all|copy|"
        r"rename|read_dir|metadata|File|OpenOptions|hard_link|symlink)\b|\bFile::(?:open|create|options)\b|"
        r"\bOpenOptions::new\b|\bNamedFile::open\b"),
    "command": re.compile(r"\bCommand::new\b"),
    "sql": re.compile(
        r"\bsqlx::(?:query|query_as|query_scalar|raw_sql)\b|\bsql_query\s*\(|\bquery_as\s*(?:::<[^>]{0,80}>)?\s*\(|"
        r"\.(?:execute|prepare|query_row|query_one|query_opt|query_map|batch_execute|execute_batch|query_raw|"
        r"fetch_all|fetch_one|fetch_optional)\s*\("),
    "ssrf": re.compile(
        r"\breqwest::(?:get|Client|blocking|ClientBuilder)\b|\bhyper::Client\b|\bhyper_util::client\b|\bureq::|"
        r"\bawc::Client\b|\bsurf::|\bisahc::"),
    # HTML written by the handler itself, not by a template engine that escapes.
    "xss": re.compile(r"\bHtml\s*\(\s*format!|\bHtml\s*\(\s*\w+\s*\)|content_type\(\s*\"text/html|\"text/html"),
    "allocation": re.compile(r"\bwith_capacity\s*\(|\bvec!\s*\[[^\]\n]{1,80};|\.reserve\s*\(|\.resize\s*\(|\.repeat\s*\("),
}
#: A statement text assembled with `format!`: the shape an injectable query has.
SQL_FORMAT = re.compile(
    r"format!\s*\(\s*r?#*\"[^\"]{0,400}?\b(?:SELECT\s|INSERT\s+INTO|UPDATE\s|DELETE\s+FROM|WHERE\s)", re.I | re.S)
#: A shell given one string to interpret.
SHELL_STRING = re.compile(r"Command::new\s*\(\s*\"(?:sh|bash|/bin/sh|/bin/bash|cmd|powershell)\"\s*\)", re.S)
#: Evidence that a file serves requests: an extractor type, a route attribute or a registration.
HANDLER = re.compile(
    r"\b(?:Query|Path|Json|Form|Multipart|RawQuery)\s*<|\bweb::(?:Query|Path|Json|Form|Bytes|Payload)\b|"
    r"\bHttpRequest\b|#\[\s*(?:get|post|put|delete|patch|route)\s*\(|\.route\s*\(")

_DELIBERATE = re.compile(
    r"intentionally (?:vulnerable|insecure)|deliberately (?:vulnerable|insecure)|purposely vulnerable|"
    r"vulnerable by design|(?:contains|includes|has) (?:intentional|deliberate) vulnerabilit|"
    r"intentional(?:ly)? (?:security )?(?:flaws|vulnerabilities|bugs)|damn vulnerable|"
    r"vulnerable (?:web )?app(?:lication)? for (?:training|learning|practice|education)|"
    r"for educational purposes only|security training (?:lab|app)|intentionally (?:\w+ ){0,3}insecure|"
    r"\bCTF_FLAG\b|capture the flag challenge|vulnerable (?:rust )?(?:demo|example|playground|lab)\b|"
    r"security (?:scanner|sast|tool) (?:test|benchmark) (?:fixture|target|corpus)",
    re.I)
_DELIBERATE_NAME = re.compile(
    r"(?:^|[-_.])(?:sql[-_]?injection|vuln(?:erable)?|vulnapp|ctf|dvwa|goat|insecure|exploit(?:s|ation)?|"
    r"pentest[-_]?lab|hack[-_]?me)(?:$|[-_.])", re.I)


#: The other languages: their sources, directories of no deployed code, the APIs of each family
#: (named loosely, as for Rust) and what shows that a file serves requests. A file holding a
#: family's API within a few lines after a handler's mark is the closest these get to Rust's
#: `direct` (a handler's parameter reaching the API).
@dataclass(frozen=True)
class Dialect:
    extensions: Tuple[str, ...]
    skipped: frozenset
    families: Dict[str, "re.Pattern[str]"]
    handler: "re.Pattern[str]"


_COMMON_SKIPPED = frozenset({"node_modules", "vendor", "test", "tests", "spec", "__tests__", "testdata", "examples",
                             "_examples", "samples", "demos", "benchmarks",
                             "docs", "dist", "build", "third_party", "third-party", "migrations", "fixtures"})

#: What starts a program in each language, the counterpart of Rust's `main.rs`: a tree that
#: serves requests without one is a framework or a library, and nothing in it can be driven.
PROGRAMS: Dict[str, "re.Pattern[str]"] = {
    "go": re.compile(r"^package\s+main\b", re.M),
    "javascript": re.compile(r"\.listen\s*\(|\bNestFactory\.create\b|\bcreateServer\s*\(|\bBun\.serve\s*\(|\bDeno\.serve\s*\(|"
                             r"\bserve\s*\(\s*\{[^}]*\bfetch\b|\bexport\s+(?:async\s+)?function\s+(?:GET|POST)\b"),
    # A Plone add-on (`Products.CMFPlone` among its requirements, a buildout's Zope instance) and
    # a Tryton module run in their server's process: the server is the program.
    "python": re.compile(r"=\s*(?:Flask|FastAPI|Quart|Sanic|Starlette|Bottle|falcon\.(?:App|API))\s*\(|\bget_[wa]sgi_application\s*\(|"
                         r"\buvicorn\.run\s*\(|\bweb\.run_app\s*\(|\bexecute_from_command_line\s*\(|\bProducts\.CMFPlone\b|"
                         r"\bplone\.recipe\.zope2instance\b|\bConfigurator\s*\(|\btornado\.web\.Application\s*\(|\bbottle\.run\s*\(|"
                         r"\bcherrypy\.quickstart\s*\(|\bfrom\s+trytond\b|\bimport\s+trytond\b"),
    "java": re.compile(r"\bSpringApplication\.run\b|\bpublic\s+static\s+void\s+main\s*\(|\bQuarkus\.run\b|\bMicronaut\.run\b"),
    "ruby": re.compile(r"\bRails\.application\b|<\s*Sinatra::Base\b|^\s*require\s+['\"]sinatra['\"]|\bRack::Builder\b|"
                       r"\bRoda\b|\bHanami::App\b", re.M),
    "csharp": re.compile(r"\bWebApplication\.Create(?:Slim)?Builder\b|\bCreateHostBuilder\b|\bUseStartup<|\bstatic\s+(?:async\s+\w+\s+|void\s+)Main\s*\("),
    # C and C++: a program's entry point.
    "cpp": re.compile(r"^\s*(?:int|void)\s+w?main\s*\(", re.M),
}

DIALECTS: Dict[str, Dialect] = {
    # C and C++: what a native program serves requests with (sockets, the common HTTP libraries)
    # and the APIs the sanitizers and the oracles prove (memory, commands, files, SQL).
    "cpp": Dialect(
        (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"),
        _COMMON_SKIPPED | {"3rdparty", "thirdparty", "external", "extern", "deps", "contrib", "Resources"},
        {
            "memory": re.compile(r"\b(?:memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|vsprintf|gets|sscanf|alloca)\s*\("),
            "command": re.compile(r"\b(?:system|popen|execl|execlp|execle|execv|execvp|execve)\s*\("),
            "path": re.compile(r"\b(?:fopen|open|unlink|remove|rename|mkdir|opendir)\s*\(|\bstd::(?:ifstream|ofstream|fstream)\b"),
            "sql": re.compile(r"\b(?:sqlite3_exec|sqlite3_prepare(?:_v2)?|mysql_query|mysql_real_query|PQexec)\s*\("),
        },
        re.compile(r"\b(?:accept|recv|recvfrom|listen)\s*\(|\bmg_\w+\s*\(|\bMHD_\w+\s*\(|\bevhttp_\w+\s*\(|"
                   r"\b(?:boost::)?asio::|\bhttplib::|\bcrow::|\bdrogon::|\bPistache::|\bcivetweb\b"),
    ),
    "go": Dialect(
        (".go",), _COMMON_SKIPPED,
        {
            "path": re.compile(r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|Mkdir|MkdirAll|Rename)\(|"
                               r"\bioutil\.(?:ReadFile|WriteFile)\(|\bhttp\.ServeFile\(|\.(?:File|Attachment|SendFile)\("),
            "command": re.compile(r"\bexec\.Command(?:Context)?\("),
            "sql": re.compile(r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext|Raw)\(\s*(?:ctx,\s*)?(?:fmt\.Sprintf|\"[^\"]*\"\s*\+)"),
            "ssrf": re.compile(r"\bhttp\.(?:Get|Post|Head|NewRequest|NewRequestWithContext)\(|\bresty\.|\.R\(\)\.(?:Get|Post)\("),
            "xss": re.compile(r"\btemplate\.HTML\(|\bw\.Write\(\[\]byte\(|\bfmt\.Fprintf\(\s*w\s*,|\.(?:HTML|Data)\(\s*(?:http\.)?\w+,"),
        },
        re.compile(r"\bhttp\.HandleFunc\(|\.HandleFunc\(|\*gin\.Context\b|\becho\.Context\b|\*fiber\.Ctx\b|"
                   r"\bhttp\.ResponseWriter\b|\.(?:GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch)\(\s*\"/")),
    "javascript": Dialect(
        (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"), _COMMON_SKIPPED | {"public", "static", "coverage", ".next", "out"},
        {
            "path": re.compile(r"\bfs(?:/promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|"
                               r"unlink|unlinkSync|readdir|readdirSync|rm|rmSync|mkdir|mkdirSync|appendFile|rename)\b|"
                               r"\bres\.(?:sendFile|download)\(|\b(?:readFile|writeFile|unlink|readdir)\s*\("),
            "command": re.compile(r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("),
            "sql": re.compile(r"\.(?:query|execute|raw|run|all|get)\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)|\$queryRawUnsafe|\$executeRawUnsafe|"
                              r"\bsequelize\.query\(|\bknex\.raw\("),
            "ssrf": re.compile(r"\bfetch\s*\(|\baxios(?:\.(?:get|post|put|request|head))?\s*\(|\bgot(?:\.\w+)?\s*\(|"
                               r"\bhttps?\.(?:get|request)\s*\(|\bneedle\s*\(|\bsuperagent\b|\bundici\b"),
            "xss": re.compile(r"\bres\.(?:send|write|end)\(\s*(?:`[^`]*\$\{|[\"'][^\"']*<[^\"']*[\"']\s*\+)|\.innerHTML\s*=|dangerouslySetInnerHTML"),
            "code": re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runIn\w*|Script)\b|\bunserialize\s*\(|\bejs\.render\("),
            "nosql": re.compile(r"\.(?:find|findOne|updateOne|deleteOne|aggregate)\(\s*(?:req\.|\{[^}]*req\.)|\$where"),
            "redirect": re.compile(r"\bres\.redirect\(\s*req\."),
        },
        re.compile(r"\b(?:app|router|server|api|routes?)\.(?:get|post|put|delete|patch|all|use|route)\s*\(|"
                   r"\bfastify\.(?:get|post|put|delete|route)\b|@(?:Get|Post|Put|Delete|Patch|Controller)\s*\(|"
                   r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b|\breq\.(?:query|body|params)\b|"
                   r"\bctx\.(?:query|request|params)\b"),
    ),
    "python": Dialect(
        (".py",), _COMMON_SKIPPED | {"venv", ".venv", "env", "site-packages", "__pycache__", "notebooks"},
        {
            "path": re.compile(r"\bopen\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bFileResponse\s*\(|"
                               r"\bos\.(?:remove|unlink|makedirs|listdir|rename)\s*\(|\bshutil\.\w+\s*\(|\.(?:read_text|write_text|read_bytes|write_bytes|unlink)\s*\("),
            "command": re.compile(r"\bsubprocess\.\w+\s*\(|\bos\.(?:system|popen)\s*\(|\bcreate_subprocess_(?:shell|exec)\b"),
            "sql": re.compile(r"\.(?:execute|executemany|executescript|raw)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\+|\.format))|"
                              r"\btext\s*\(\s*f[\"']"),
            "ssrf": re.compile(r"\brequests\.(?:get|post|put|head|request|Session)\b|\bhttpx\.|\burllib\.request\b|\burlopen\s*\(|"
                               r"\baiohttp\.ClientSession\b"),
            "xss": re.compile(r"\brender_template_string\s*\(|\bMarkup\s*\(|\bmark_safe\s*\(|\bHTMLResponse\s*\(\s*(?:f[\"']|content\s*=\s*f)|"
                              r"\bHttpResponse\s*\(\s*f[\"']|\|\s*safe\b"),
            "code": re.compile(r"\beval\s*\(|\bexec\s*\(|\bpickle\.loads?\s*\(|\byaml\.(?:load|unsafe_load)\s*\(|\bjsonpickle\.decode\b"),
            "redirect": re.compile(r"\bredirect\s*\(\s*request\.|\bRedirectResponse\s*\(\s*(?:url\s*=\s*)?\w+\s*\)"),
        },
        re.compile(r"@\w+(?:\.\w+)*\.(?:route|get|post|put|delete|patch|api_route|websocket)\s*\(|"
                   r"\brequest\.(?:args|form|json|files|values|GET|POST|query_params|data)\b|\bAPIRouter\s*\(|\bBlueprint\s*\(|"
                   r"\bdef\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b|@api_view\b|\burlpatterns\b"),
    ),
    "java": Dialect(
        (".java",), _COMMON_SKIPPED | {"target", "generated", "out", ".gradle", ".mvn"},
        {
            "path": re.compile(r"\bnew\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|\bFiles\.(?:read\w*|write\w*|new\w+|delete\w*|copy|move|lines|list)\s*\(|"
                               r"\bPaths?\.(?:get|of)\s*\("),
            "command": re.compile(r"\bRuntime\.getRuntime\(\)\.exec\b|\bnew\s+ProcessBuilder\b"),
            "sql": re.compile(r"\bcreateStatement\s*\(|\.execute(?:Query|Update)?\s*\(\s*(?:\"[^\"]*\"\s*\+|\w+\s*\+|String\.format)|"
                              r"\bcreate(?:Native)?Query\s*\(\s*(?:\"[^\"]*\"\s*\+|\w+\s*\+)|\bjdbcTemplate\.\w+\s*\(\s*\"[^\"]*\"\s*\+"),
            "ssrf": re.compile(r"\bnew\s+URL\s*\(|\bRestTemplate\b|\bWebClient\b|\bHttpClient\b|\.openConnection\s*\(|\bOkHttpClient\b"),
            "xss": re.compile(r"\bgetWriter\(\)\.(?:print|println|write)\s*\(|\bResponseEntity\.ok\(\)\.contentType\(\s*MediaType\.TEXT_HTML"),
            "code": re.compile(r"\bScriptEngine\b|\bSpelExpressionParser\b|\bparseExpression\s*\(|\bObjectInputStream\b|\bXStream\b|"
                               r"\bGroovyShell\b|\bOgnl\.|\bMVEL\.|\bJexl"),
            "xxe": re.compile(r"\bDocumentBuilderFactory\b|\bSAXParserFactory\b|\bXMLInputFactory\b|\bSAXReader\b|\bSAXBuilder\b"),
            "redirect": re.compile(r"\bsendRedirect\s*\(|\"redirect:\"\s*\+"),
        },
        re.compile(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|@RestController\b|@Controller\b|\bHttpServletRequest\b|"
                   r"@(?:GET|POST|PUT|DELETE|Path)\b|@RequestParam\b|@PathVariable\b|@RequestBody\b"),
    ),
    "ruby": Dialect(
        (".rb",), _COMMON_SKIPPED | {"db", "spec", "test", "log", "tmp", "public"},
        {
            "path": re.compile(r"\bFile\.(?:read|open|write|delete|binread|readlines|unlink)\b|\bIO\.read\b|\bsend_file\b|\bFileUtils\.\w+|\bDir\.(?:glob|entries|mkdir)\b"),
            "command": re.compile(r"`[^`\n]*#\{|\bsystem\s*\(|\bexec\s*\(|%x[\(\{\[]|\bOpen3\.\w+|\bIO\.popen\b|\bspawn\s*\("),
            "sql": re.compile(r"\.(?:where|order|select|group|having|joins|pluck|find_by_sql|exists\?)\s*\(\s*\"[^\"]*#\{|\.execute\s*\(\s*\"[^\"]*#\{|"
                              r"\bfind_by_sql\b|\.order\s*\(\s*params"),
            "ssrf": re.compile(r"\bNet::HTTP\b|\bopen-uri\b|\bURI\.open\b|\bHTTParty\b|\bFaraday\b|\bRestClient\b|\bHTTP\.(?:get|post)\b"),
            "xss": re.compile(r"\.html_safe\b|\braw\s*\(|\brender\s+(?:inline|html):"),
            "code": re.compile(r"\beval\s*\(|\binstance_eval\b|\bMarshal\.load\b|\bYAML\.(?:load|unsafe_load)\b|\.constantize\b|\.send\s*\(\s*params|\bERB\.new\b"),
            "redirect": re.compile(r"\bredirect_to\s+params\b|\bredirect_to\s*\(\s*params"),
        },
        re.compile(r"\bparams\[|\bclass\s+\w+\s*<\s*(?:ApplicationController|ActionController::\w+|Sinatra::Base|Grape::API)|"
                   r"^\s*(?:get|post|put|patch|delete)\s+['\"]/", re.M),
    ),
    "csharp": Dialect(
        (".cs",), _COMMON_SKIPPED | {"bin", "obj", "wwwroot", "Migrations"},
        {
            "path": re.compile(r"\bFile\.(?:ReadAll\w*|WriteAll\w*|Open\w*|Delete|Copy|Move|Create|AppendAll\w*)\s*\(|\bnew\s+FileStream\s*\(|"
                               r"\bPhysicalFile\s*\(|\bDirectory\.(?:Delete|GetFiles|CreateDirectory)\s*\("),
            "command": re.compile(r"\bProcess\.Start\s*\(|\bProcessStartInfo\b"),
            "sql": re.compile(r"\bnew\s+Sql(?:ite)?Command\s*\(|\bFromSqlRaw\b|\bExecuteSqlRaw\b|\.ExecuteReader\s*\(|\.ExecuteNonQuery\s*\(|"
                              r"\.(?:Query|Execute)(?:<\w+>)?\s*\(\s*(?:\$\"|\"[^\"]*\"\s*\+)"),
            "ssrf": re.compile(r"\bHttpClient\b|\bWebClient\b|\bHttpWebRequest\b|\.Get(?:String)?Async\s*\("),
            "xss": re.compile(r"\bHtml\.Raw\s*\(|\bContent\s*\([^;]*text/html|\bnew\s+HtmlString\s*\("),
            "code": re.compile(r"\bBinaryFormatter\b|\bTypeNameHandling\.(?:All|Auto|Objects)\b|\bJavaScriptSerializer\b|\bCSharpScript\b|\bLosFormatter\b"),
            "xxe": re.compile(r"\bXmlDocument\b|\bXmlReaderSettings\b|DtdProcessing\.Parse"),
            "redirect": re.compile(r"\bRedirect\s*\(\s*(?:returnUrl|url|redirect\w*)\s*\)"),
        },
        re.compile(r"\[Http(?:Get|Post|Put|Delete|Patch)\b|\bControllerBase\b|\bController\b\s*\{|\.Map(?:Get|Post|Put|Delete|Patch)\s*\(|"
                   r"\[From(?:Query|Body|Route|Form)\]|\[Route\s*\(|\bHttpContext\b"),
    ),
}

#: Lines after a handler's mark in which a family's API counts as reached by it.
_HANDLER_REACH_LINES = 40

#: A statement assembled from pieces in any of these languages (an f-string, a template, an
#: interpolation, a concatenation), wherever it is executed afterwards.
_STATEMENT = r"\s*(?:SELECT\s{body}{{0,200}}?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)"
_SQL_ASSEMBLED = re.compile(
    "|".join(
        quote + _STATEMENT.format(body=body) + body + "{0,300}?" + end
        for quote, body, end in (
            (r"\"", r"[^\"\n]", r"(?:\$?\{|#\{|\"\s*(?:\+|%\s*[\(\w]|\.format\s*\())"),
            (r"'", r"[^'\n]", r"(?:\{|'\s*(?:\+|%\s*[\(\w]|\.format\s*\())"),
            (r"`", r"[^`]", r"\$\{"),
        )
    ),
    re.I)


def _names(dialect: "Dialect", family: str, text: str) -> bool:
    return bool(dialect.families[family].search(text) or (family == "sql" and _SQL_ASSEMBLED.search(text)))


@dataclass
class Screen:
    files: int = 0
    #: family -> number of files that name one of its APIs
    families: Dict[str, int] = field(default_factory=dict)
    #: families named in a file that also serves requests
    with_handlers: Tuple[str, ...] = ()
    handler_files: int = 0
    sql_format: int = 0
    shell_string: int = 0
    #: `main.rs` files and files of a `src/bin` directory: programs that can be started.
    binaries: int = 0
    #: families named in the body of a function that takes a request extractor: the shape
    #: of the flows the adapter proves (a parameter of a handler reaching the API directly)
    direct: Tuple[str, ...] = ()

    @property
    def score(self) -> int:
        """How promising the tree is; 0 means no API of any driven family is named."""
        if not self.families:
            return 0
        near = set(self.with_handlers)
        total = sum(3 if family in near else 1 for family in self.families)
        total += 4 * len(self.direct)
        if self.sql_format and "sql" in self.families:
            total += 2
        if self.shell_string and "command" in self.families:
            total += 2
        return total

    def to_dict(self) -> Dict[str, object]:
        return {"files": self.files, "families": dict(self.families), "with_handlers": list(self.with_handlers),
                "handler_files": self.handler_files, "sql_format": self.sql_format,
                "shell_string": self.shell_string, "binaries": self.binaries, "direct": list(self.direct),
                "score": self.score}


def source_files(root: Path) -> List[Path]:
    """The `.rs` files of the deployed program, bounded."""
    found: List[Path] = []
    for directory, names, files in os.walk(str(root)):
        names[:] = sorted(name for name in names if name not in SKIPPED_DIRECTORIES and not name.startswith("."))
        for name in sorted(files):
            if name.endswith(".rs"):
                found.append(Path(directory) / name)
                if len(found) >= MAX_FILES:
                    return found
    return found


_FUNCTION = re.compile(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^(){};]{0,300}>)?\s*\(")
#: A parameter that is a request extractor.
_EXTRACTOR = re.compile(
    r"\b(?:Query|Path|Json|Form|Multipart|RawQuery)\s*<|\bMultipart\b|\bweb::(?:Query|Path|Json|Form|Bytes|Payload)\b|"
    r"\bHttpRequest\b")
MAX_BODY_CHARS = 20000


def _closing(text: str, start: int, opening: str, closing: str, limit: int) -> int:
    """The index of the bracket that closes the one at `start`, or -1 within `limit` characters.
    Brackets inside strings and comments are counted too: this ranks, it does not parse."""
    depth = 0
    for index in range(start, min(len(text), start + limit)):
        character = text[index]
        if character == opening:
            depth += 1
        elif character == closing:
            depth -= 1
            if depth == 0:
                return index
    return -1


def handler_bodies(text: str) -> List[str]:
    """The bodies of the functions whose parameters include a request extractor."""
    bodies: List[str] = []
    for found in _FUNCTION.finditer(text):
        parameters_end = _closing(text, found.end() - 1, "(", ")", 4000)
        if parameters_end < 0 or not _EXTRACTOR.search(text, found.end(), parameters_end):
            continue
        brace = text.find("{", parameters_end)
        semicolon = text.find(";", parameters_end)
        if brace < 0 or (0 <= semicolon < brace):
            continue
        body_end = _closing(text, brace, "{", "}", MAX_BODY_CHARS)
        bodies.append(text[brace:body_end + 1] if body_end > 0 else text[brace:brace + MAX_BODY_CHARS])
    return bodies


def screen(root: Path, language: str = "rust") -> Screen:
    """What the tree of `root` shows, read in `language` (the adapter's name, or GitHub's)."""
    key = {"c#": "csharp", "typescript": "javascript", "c++": "cpp", "c": "cpp"}.get(language.lower(), language.lower())
    dialect = DIALECTS.get(key)
    if dialect is not None:
        return _screen_dialect(root, dialect, PROGRAMS[key], go_modules=key == "go")
    result = Screen()
    near: set = set()
    direct: set = set()
    for path in source_files(root):
        try:
            if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files += 1
        if path.name == "main.rs" or path.parent.name == "bin":
            result.binaries += 1
        serves = bool(HANDLER.search(text))
        result.handler_files += serves
        named = [family for family, pattern in FAMILIES.items() if pattern.search(text)]
        for family in named:
            result.families[family] = result.families.get(family, 0) + 1
            if serves:
                near.add(family)
        if serves and named and len(direct) < len(FAMILIES):
            for body in handler_bodies(text):
                direct.update(family for family in named if FAMILIES[family].search(body))
        result.sql_format += bool(SQL_FORMAT.search(text))
        result.shell_string += bool(SHELL_STRING.search(text))
    result.with_handlers = tuple(sorted(near))
    result.direct = tuple(sorted(direct))
    return result


def _dialect_files(root: Path, dialect: Dialect) -> List[Path]:
    found: List[Path] = []
    for directory, names, files in os.walk(str(root)):
        names[:] = sorted(name for name in names if name not in dialect.skipped and not name.startswith("."))
        for name in sorted(files):
            if name.endswith(dialect.extensions) and not name.endswith((".min.js", ".d.ts", ".test.js", ".test.ts", ".spec.ts", ".spec.js", "_test.go")):
                found.append(Path(directory) / name)
                if len(found) >= MAX_FILES:
                    return found
    return found


def _go_module_of(root: Path, path: Path, known: Dict[Path, Optional[str]]) -> Path:
    """The directory of the Go module `path` belongs to: the nearest `go.mod` above it (the
    tree's root when there is none). `known` keeps each module's path (`module x/y`)."""
    directory = path.parent
    while True:
        if directory in known:
            return directory
        manifest = directory / "go.mod"
        if manifest.is_file():
            try:
                text = manifest.read_text(encoding="utf-8", errors="replace")[:200_000]
            except OSError:
                text = ""
            found = re.search(r"^module\s+(\S+)", text, re.M)
            known[directory] = found.group(1) if found else None
            return directory
        if directory == root or root not in directory.parents:
            known.setdefault(root, None)
            return root
        directory = directory.parent


def _go_serving_mains(root: Path, mains: Dict[Path, int], handlers: set, known: Dict[Path, Optional[str]]) -> int:
    """The `package main` files of the modules that can serve the handlers: a module whose own
    files handle requests, or whose `go.mod` requires or replaces a module that does. A CLI or
    an example in a module of its own (`cmd/x/go.mod`) does not start the library's handlers:
    the verifier finds no program for the module the findings are in."""
    if not handlers:
        # No handler the screen recognizes (a framework it does not know): any program counts.
        return sum(mains.values())
    handler_paths = {known.get(module) for module in handlers} - {None}
    count = 0
    for module, files in mains.items():
        if module in handlers:
            count += files
            continue
        try:
            text = (module / "go.mod").read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            text = ""
        if any(re.search(r"(?:^|\s)%s(?:\s|$)" % re.escape(path), text, re.M) for path in handler_paths):
            count += files
    return count


def _screen_dialect(root: Path, dialect: Dialect, program: "re.Pattern[str]", go_modules: bool = False) -> Screen:
    """The screen of another language: `binaries` counts the files that start a program
    (`PROGRAMS`), and a Rack `config.ru` or a Django `manage.py` is one too. For Go
    (`go_modules`), only the `package main` files of a module that can serve the handlers count."""
    result = Screen()
    near: set = set()
    direct: set = set()
    modules: Dict[Path, Optional[str]] = {}
    mains_by_module: Dict[Path, int] = {}
    handler_modules: set = set()
    for path in _dialect_files(root, dialect):
        try:
            if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result.files += 1
        starts = bool(program.search(text))
        marks = [match.start() for match in dialect.handler.finditer(text)]
        serves = bool(marks)
        if go_modules:
            module = _go_module_of(root, path, modules)
            if starts:
                mains_by_module[module] = mains_by_module.get(module, 0) + 1
            if serves:
                handler_modules.add(module)
        else:
            result.binaries += starts
        result.handler_files += serves
        named = [family for family in dialect.families if _names(dialect, family, text)]
        for family in named:
            result.families[family] = result.families.get(family, 0) + 1
            if serves:
                near.add(family)
        if serves and named:
            lines = text.split("\n")
            starts = sorted({text.count("\n", 0, mark) for mark in marks[:200]})
            for first in starts:
                window = "\n".join(lines[first:first + _HANDLER_REACH_LINES])
                direct.update(family for family in named if _names(dialect, family, window))
                if len(direct) == len(named):
                    break
    if go_modules:
        result.binaries += _go_serving_mains(root, mains_by_module, handler_modules, modules)
    result.binaries += sum(1 for name in ("config.ru", "manage.py") if (root / name).is_file())
    if dialect is DIALECTS["javascript"] and result.binaries == 0 and _single_page_application(root):
        # A single-page application is a program too: served from its build, its own scripts
        # read the page's URL in a browser (Bahmni's and OHIF's web clients).
        result.binaries += 1
    result.with_handlers = tuple(sorted(near))
    result.direct = tuple(sorted(direct))
    return result


#: The frameworks a single-page application is built with, as its `package.json` names them.
_SPA_FRAMEWORKS = ("react", "react-dom", "vue", "@angular/core", "angular", "svelte", "preact", "solid-js", "ember-source", "backbone")


def _single_page_application(root: Path) -> bool:
    """Whether the tree is a web client that a static server serves: a `package.json` (at the
    root or one level down) whose scripts build or serve it and whose dependencies name a
    front-end framework, with an `index.html` beside it, in `public/` or in `src/`."""
    for directory in [root] + [entry for entry in sorted(root.iterdir()) if entry.is_dir() and not entry.name.startswith(".")
                               and entry.name not in ("node_modules", "test", "tests")][:40]:
        manifest = directory / "package.json"
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        dependencies = {}
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            if isinstance(data.get(key), dict):
                dependencies.update(data[key])
        builds = any(name in scripts for name in ("build", "start", "serve", "dev"))
        framework = any(name in dependencies for name in _SPA_FRAMEWORKS)
        page = any((directory / place / "index.html").is_file() for place in ("", "public", "src", "app", "platform/app/public"))
        if builds and framework and page:
            return True
    return False


def skip_reason(found: Screen) -> Optional[str]:
    if found.files == 0:
        return "empty"
    if found.binaries == 0:
        # A library has no program to start: nothing can be driven, whatever a scan reports.
        return "library"
    if not found.families:
        return "no-sink-apis"
    return None


def intentionally_vulnerable(root: Path, repository: str = "", description: str = "") -> Optional[str]:
    """Why the project is vulnerable on purpose: its name, its description, or what its
    root README or security policy says. `None` otherwise."""
    owner, _, name = repository.rpartition("/")
    if name and _DELIBERATE_NAME.search(name):
        return "its name %r presents it as a vulnerable target" % name
    # An account that publishes vulnerable targets (`…-Vuln-Lab`, `dvwa`): its projects are its labs.
    if owner and _DELIBERATE_NAME.search(owner):
        return "its owner %r presents its projects as vulnerable targets" % owner
    said = _DELIBERATE.search(description or "")
    if said:
        return "its description says %r" % said.group(0)
    try:
        entries = sorted(os.listdir(str(root)))
    except OSError:
        return None
    for entry in entries:
        if not entry.casefold().startswith(("readme", "security")):
            continue
        path = root / entry
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 512 * 1024:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        said = _DELIBERATE.search(text)
        if said:
            return "%s says %r" % (entry, said.group(0))
    return None
