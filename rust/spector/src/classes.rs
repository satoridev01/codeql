//! The catalog that maps a CodeQL Rust query to a spector vulnerability class.
//!
//! Every security query the Rust pack ships is listed, so nothing the analyzer reports is
//! dropped: a class the verifier cannot drive is reported with the reason instead.

use crate::model::Severity;

/// What the verifier can do with a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drive {
    /// An oracle exists and the exploit stage drives it.
    Driven(Family),
    /// The weakness is a property of the code, not an effect a request can produce, so no
    /// runtime oracle can demonstrate it.
    StaticOnly(&'static str),
    /// A runtime effect exists but this adapter has no oracle for it yet.
    NotYet(&'static str),
}

/// The exploit families with an oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    PathTraversal,
    CommandInjection,
    SqlInjection,
    Ssrf,
    LogInjection,
    Xss,
    Allocation,
    /// A hard-coded key that signs the program's tokens: a token minted with it is accepted.
    Credential,
    /// A document whose aliases expand beyond any memory: the program dies parsing it.
    Deserialization,
    /// A value evaluated as code in the program's own language (`eval`, `exec`, `Function`,
    /// `instance_eval`, a SpEL expression): code that writes a computed value runs.
    CodeInjection,
    /// A value that names where the response redirects: a 3xx to a host minted for the run.
    Redirect,
    /// A value written into a response header: a line break starts a header of its own.
    HeaderInjection,
    /// An error's stack trace returned to the client.
    StackTrace,
    /// A cross-origin policy that echoes any origin (with credentials, any site reads the
    /// signed-in user's answers).
    Cors,
    /// A value rendered as a template: an expression in the engine's syntax is evaluated.
    TemplateInjection,
    /// An XML document whose external entities are resolved: a planted file comes back.
    Xxe,
    /// A value spliced into an XPath query: always-true and always-false predicates split.
    XPath,
    /// A token decoded without its signature checked: one signed with any key is accepted.
    JwtUnverified,
    /// A regular expression a backtracking engine evaluates on (or compiles from) a request
    /// value: a value built on its ambiguous part keeps the program busy.
    Redos,
    /// A value placed in a document query as an operator object (`{"$ne": …}`): match-all and
    /// match-none operators are answered differently.
    NoSql,
    /// Memory a native program reads or writes out of bounds, frees twice or uses after freeing,
    /// an integer that overflows, a format string from the request: built with AddressSanitizer
    /// and UndefinedBehaviorSanitizer, the program reports the error with the stack that reached
    /// it, and the report names the planned sink.
    MemoryCorruption,
    /// A count, a size or a nesting depth from the request drives work the program does:
    /// a large one keeps it busy or ends it.
    Exhaustion,
    /// A cookie the response sets without an attribute that protects it (`Secure`,
    /// `HttpOnly`), or with `SameSite=None`.
    CookieFlags,
    /// A debugger, management endpoints, a directory listing or the project's own files the
    /// program serves to anyone.
    Exposure,
    /// A merge or an assignment that writes a request's `__proto__` into Object.prototype: a
    /// gadget of the framework then shows the polluted property.
    PrototypePollution,
}

#[derive(Debug, Clone, Copy)]
pub struct ClassInfo {
    pub rule: &'static str,
    pub class: &'static str,
    pub cwe: &'static str,
    /// Used when the analyzer gives no score.
    pub severity: Severity,
    /// The human name used in titles.
    pub name: &'static str,
    pub drive: Drive,
    pub description: &'static str,
    pub remediation: &'static str,
    /// CVSS 4.0 impact metrics for a verified, unauthenticated, network-reachable finding.
    pub cvss_impact: &'static str,
}

const NO_IMPACT: &str = "VC:L/VI:L/VA:N/SC:N/SI:N/SA:N";

pub const CATALOG: &[ClassInfo] = &[
    ClassInfo {
        rule: "rust/path-injection",
        class: "path-traversal",
        cwe: "CWE-22",
        severity: Severity::High,
        name: "Path traversal",
        drive: Drive::Driven(Family::PathTraversal),
        description: "A value an attacker controls is used to build a filesystem path without being confined to the intended directory. `..` segments or an absolute path make the program read, write or delete files outside it.",
        remediation: "Resolve the final path (`std::fs::canonicalize`) and require the intended directory as its prefix before using it, or accept only a file name with no separators. Note that `Path::join` with an absolute path discards the base.",
        cvss_impact: "VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/command-line-injection",
        class: "command-injection",
        cwe: "CWE-78",
        severity: Severity::Critical,
        name: "Command injection",
        drive: Drive::Driven(Family::CommandInjection),
        description: "A value an attacker controls reaches a process invocation. Interpolated into a shell command line, or used as the program itself, it lets the attacker run commands with the service's privileges.",
        remediation: "Run a fixed program with `Command::new` and pass the value as a separate argument, never through `sh -c`. Validate it against an allow-list when it selects a program or an option.",
        cvss_impact: "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        // No Rust query reports it; the other languages' (`py/code-injection`, `js/code-injection`,
        // `rb/code-injection`, `cs/code-injection`, `java/spel-expression-injection`) map here.
        rule: "rust/code-injection",
        class: "code-injection",
        cwe: "CWE-94",
        severity: Severity::Critical,
        name: "Code injection",
        drive: Drive::Driven(Family::CodeInjection),
        description: "A value an attacker controls is evaluated as code in the program's own language (`eval`, `exec`, `new Function`, `instance_eval`, an expression language), so the attacker runs code with the service's privileges.",
        remediation: "Never evaluate a request value as code: parse it as data (JSON, a literal-only parser such as `ast.literal_eval`), map it to an allow-listed operation, or pass it to fixed code as a parameter instead of building the code from it.",
        cvss_impact: "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/url-redirection",
        class: "url-redirection",
        cwe: "CWE-601",
        severity: Severity::Medium,
        name: "Open redirect",
        drive: Drive::Driven(Family::Redirect),
        description: "A value an attacker controls decides where the response redirects, so a link to the trusted site sends its visitors to any other site (phishing, token theft through the redirect).",
        remediation: "Redirect only to a relative path that starts with a single `/` (not `//` or `/\\`), or to a host on an allow-list; otherwise redirect to a fixed page.",
        cvss_impact: "VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    },
    ClassInfo {
        rule: "rust/header-injection",
        class: "header-injection",
        cwe: "CWE-113",
        severity: Severity::Medium,
        name: "HTTP header injection",
        drive: Drive::Driven(Family::HeaderInjection),
        description: "A value an attacker controls is written into a response header with its line breaks, so it adds headers of its own (a cookie, a redirect) or splits the response.",
        remediation: "Refuse or strip CR and LF in any value written into a header, or use a header API that rejects them.",
        cvss_impact: "VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    },
    ClassInfo {
        rule: "rust/stack-trace-exposure",
        class: "stack-trace-exposure",
        cwe: "CWE-209",
        severity: Severity::Medium,
        name: "Stack trace exposure",
        drive: Drive::Driven(Family::StackTrace),
        description: "An error's stack trace is returned to the client: file paths, library versions and internals that guide further attacks.",
        remediation: "Log the error with its trace on the server and answer the client a generic message with a reference.",
        cvss_impact: "VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/cors-misconfiguration",
        class: "cors-misconfiguration",
        cwe: "CWE-942",
        severity: Severity::High,
        name: "Permissive cross-origin policy",
        drive: Drive::Driven(Family::Cors),
        description: "The cross-origin policy allows any origin: it echoes the request's `Origin` in `Access-Control-Allow-Origin`, and with `Access-Control-Allow-Credentials: true` any web site a signed-in user visits can read the application's answers as that user.",
        remediation: "Allow only a fixed list of trusted origins, compared exactly, and never reflect the request's `Origin` or allow `null` together with credentials.",
        cvss_impact: "VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/template-injection",
        class: "template-injection",
        cwe: "CWE-1336",
        severity: Severity::Critical,
        name: "Server-side template injection",
        drive: Drive::Driven(Family::TemplateInjection),
        description: "A value an attacker controls is rendered as a template, so expressions in the engine's syntax are evaluated on the server; in most engines that reaches arbitrary code.",
        remediation: "Render a fixed template and pass the value to it as data; never compile a template from a request value. Where users must write templates, use a sandboxed engine with no access to objects or functions.",
        cvss_impact: "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/xxe",
        class: "xxe",
        cwe: "CWE-611",
        severity: Severity::High,
        name: "XML external entity expansion",
        drive: Drive::Driven(Family::Xxe),
        description: "An XML document an attacker sends is parsed with external entities resolved, so it can include the server's files in the parsed result or make the server fetch URLs.",
        remediation: "Disable DTDs and external entities in the parser (no DOCTYPE, no entity resolution, no network), or use a parser that never resolves them.",
        cvss_impact: "VC:H/VI:N/VA:L/SC:L/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/xpath-injection",
        class: "xpath-injection",
        cwe: "CWE-643",
        severity: Severity::High,
        name: "XPath injection",
        drive: Drive::Driven(Family::XPath),
        description: "A value an attacker controls is spliced into an XPath query, so it can change the query's predicates and read nodes it should not (another user's record, a secret).",
        remediation: "Pass the value as an XPath variable (a bound parameter) instead of building the expression, or refuse quotes and brackets in it.",
        cvss_impact: "VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/jwt-unverified",
        class: "jwt-unverified",
        cwe: "CWE-347",
        severity: Severity::High,
        name: "JWT signature not verified",
        drive: Drive::Driven(Family::JwtUnverified),
        description: "A JSON Web Token is decoded without its signature being checked, so a token anyone writes, with any claims, is accepted as genuine.",
        remediation: "Verify the token with the issuer's key and an explicit algorithm (`jwt.verify` with `algorithms`, a parser built with a signing key) before trusting any claim.",
        cvss_impact: "VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/redos",
        class: "redos",
        cwe: "CWE-1333",
        severity: Severity::High,
        name: "Regular expression denial of service",
        drive: Drive::Driven(Family::Redos),
        description: "A regular expression with ambiguous repetition is matched against a value an attacker controls with a backtracking engine: a value that repeats the ambiguous part and then fails to match keeps the program busy for seconds to hours.",
        remediation: "Rewrite the pattern without nested or overlapping repetition, bound the input's length before matching, or use a linear-time engine (RE2, Rust's regex).",
        cvss_impact: "VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/nosql-injection",
        class: "nosql-injection",
        cwe: "CWE-943",
        severity: Severity::High,
        name: "NoSQL injection",
        drive: Drive::Driven(Family::NoSql),
        description: "A request value is placed in a document database query as it was parsed, so an object such as `{\"$ne\": null}` in place of a string turns a match into a match-all (a login without the password, another user's records).",
        remediation: "Require the value to be a string (or the expected scalar) before it reaches the query, or wrap it in `$eq`; turn on the driver's filter sanitization (mongoose `sanitizeFilter`).",
        cvss_impact: "VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/resource-exhaustion",
        class: "resource-exhaustion",
        cwe: "CWE-400",
        severity: Severity::High,
        name: "Uncontrolled resource consumption",
        drive: Drive::Driven(Family::Exhaustion),
        description: "A count, a size, a nesting depth or an entity expansion taken from the request drives the work the program does, so one request keeps it busy or ends it for everyone.",
        remediation: "Bound every count, size and depth taken from a request before it drives a loop, an allocation or a parse, and refuse documents with entity expansion or excessive nesting.",
        cvss_impact: "VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/debug-exposure",
        class: "debug-exposure",
        cwe: "CWE-215",
        severity: Severity::High,
        name: "Debug or management interface exposed",
        drive: Drive::Driven(Family::Exposure),
        description: "The program serves to anyone what is meant for its developers or operators: an interactive debugger, management endpoints that read its settings and change its behaviour, a listing of its directories, or the project's own files.",
        remediation: "Turn the debugger off outside development, expose management endpoints only on a private port or behind authentication and only those needed, disable directory browsing, and serve a dedicated public directory rather than the project's root.",
        cvss_impact: "VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/prototype-pollution",
        class: "prototype-pollution",
        cwe: "CWE-1321",
        severity: Severity::Medium,
        name: "Prototype pollution",
        drive: Drive::Driven(Family::PrototypePollution),
        description: "A request's `__proto__` (or `constructor.prototype`) is merged or assigned into an object, which writes the properties into Object.prototype: every object of the program inherits them, which changes how the framework answers, bypasses checks that read a missing property, and in some programs reaches code execution.",
        remediation: "Skip `__proto__`, `constructor` and `prototype` keys in merges and dynamic assignments, merge into objects created with `Object.create(null)`, or use a `Map` for keys a request chooses.",
        cvss_impact: "VC:L/VI:H/VA:L/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/sql-injection",
        class: "sql-injection",
        cwe: "CWE-89",
        severity: Severity::High,
        name: "SQL injection",
        drive: Drive::Driven(Family::SqlInjection),
        description: "A value an attacker controls is concatenated into a SQL statement, so it can change the statement's structure and read or modify data the query was never meant to touch.",
        remediation: "Keep the statement constant and bind the value as a parameter (`?`/`$1` placeholders with the driver's parameter API). Allow-list identifiers that cannot be bound.",
        cvss_impact: "VC:H/VI:H/VA:L/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/request-forgery",
        class: "ssrf",
        cwe: "CWE-918",
        severity: Severity::Critical,
        name: "Server-side request forgery",
        drive: Drive::Driven(Family::Ssrf),
        description: "A value an attacker controls chooses the destination of a request the server makes, so the server can be pointed at internal services and cloud metadata endpoints that the attacker cannot reach directly.",
        remediation: "Resolve the host and refuse loopback, private, link-local and metadata addresses before connecting, pin the connection to the address that was checked, and prefer an allow-list of destinations.",
        cvss_impact: "VC:L/VI:L/VA:N/SC:H/SI:L/SA:N",
    },
    ClassInfo {
        rule: "rust/xss",
        class: "xss",
        cwe: "CWE-79",
        severity: Severity::High,
        name: "Cross-site scripting",
        drive: Drive::Driven(Family::Xss),
        description: "A value an attacker controls is written into an HTML response without escaping, so a crafted link makes the victim's browser run the attacker's script in the application's origin.",
        remediation: "Escape the value for its HTML context, or render it through a template engine with auto-escaping enabled.",
        cvss_impact: "VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
    },
    ClassInfo {
        rule: "rust/regex-injection",
        class: "regex-injection",
        cwe: "CWE-730",
        severity: Severity::High,
        name: "Regular expression injection",
        // Rust's `regex` crate matches in linear time: its attack is refused for Rust sources.
        drive: Drive::Driven(Family::Redos),
        description: "A value an attacker controls is compiled as a regular expression, so the attacker chooses what the pattern matches and, with a backtracking engine, how long matching takes.",
        remediation: "Escape the value before embedding it in a pattern (`re.escape`, `Regex.Escape`, `Pattern.quote`, `regex::escape`, an escape function in JavaScript), or match it as a literal.",
        cvss_impact: "VC:N/VI:L/VA:L/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/log-injection",
        class: "log-injection",
        cwe: "CWE-117",
        severity: Severity::Medium,
        name: "Log injection",
        drive: Drive::Driven(Family::LogInjection),
        description: "A value an attacker controls is written to a log unmodified, so line breaks in it forge log entries.",
        remediation: "Strip or escape CR and LF before logging, or log the value as a structured field.",
        cvss_impact: "VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/unsafe-deserialization",
        class: "deserialization",
        cwe: "CWE-502",
        severity: Severity::High,
        name: "Deserialization of untrusted data",
        drive: Drive::Driven(Family::Deserialization),
        description: "Data an attacker controls is deserialized without a bound on what it expands to: a YAML document a few kilobytes long whose anchors are referenced through aliases expands into millions of nodes when it is parsed into an untyped value, and the program exhausts its memory and stops serving everyone.",
        remediation: "Parse untrusted YAML into a narrow typed structure (aliases under fields it does not have are not followed), or walk the document once with a node budget before the real parse; a size cap on the request does not help, since the expansion comes from a small document.",
        cvss_impact: "VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/uncontrolled-allocation-size",
        class: "uncontrolled-allocation",
        cwe: "CWE-770",
        severity: Severity::High,
        name: "Uncontrolled allocation size",
        drive: Drive::Driven(Family::Allocation),
        description: "A value an attacker controls chooses the size of an allocation, so one request can exhaust the process's memory.",
        remediation: "Check the size against an upper bound before allocating.",
        cvss_impact: "VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "cpp/overflow-buffer",
        class: "memory-corruption",
        cwe: "CWE-787",
        severity: Severity::Critical,
        name: "Memory corruption",
        drive: Drive::Driven(Family::MemoryCorruption),
        description: "A value an attacker controls makes the program read or write memory it does not own (past a buffer's end, after it was freed, twice freed), which can crash it or let the attacker run code in it.",
        remediation: "Check every length and index taken from input against the buffer it addresses, and give each allocation one owner that frees it once.",
        cvss_impact: "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "cpp/tainted-format-string",
        class: "format-string",
        cwe: "CWE-134",
        severity: Severity::Critical,
        name: "Externally controlled format string",
        drive: Drive::Driven(Family::MemoryCorruption),
        description: "A value an attacker controls is used as a format string: its conversions read the stack and `%n` writes to memory, which can leak the program's memory or let the attacker run code in it.",
        remediation: "Pass the value as an argument of a constant format string (`printf(\"%s\", value)`).",
        cvss_impact: "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "cpp/tainted-arithmetic",
        class: "integer-overflow",
        cwe: "CWE-190",
        severity: Severity::High,
        name: "Integer overflow from input",
        drive: Drive::Driven(Family::MemoryCorruption),
        description: "Arithmetic on a value an attacker controls overflows, so a size or an index the program computes wraps around and the memory it then addresses is not what it checked.",
        remediation: "Check the operands against the type's range before the arithmetic, or use checked arithmetic.",
        cvss_impact: "VC:L/VI:L/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/access-invalid-pointer",
        class: "invalid-pointer-access",
        cwe: "CWE-825",
        severity: Severity::High,
        name: "Access of an invalid pointer",
        drive: Drive::NotYet("no oracle yet: memory-safety findings need a sanitizer or Miri report whose stack matches the planned sink"),
        description: "A pointer that may be null or dangling is dereferenced in unsafe code.",
        remediation: "Check the pointer before the access and keep the unsafe block's safety contract in a comment next to it.",
        cvss_impact: "VC:L/VI:L/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/access-after-lifetime-ended",
        class: "use-after-lifetime",
        cwe: "CWE-825",
        severity: Severity::High,
        name: "Access of a pointer after its lifetime has ended",
        drive: Drive::NotYet("no oracle yet: memory-safety findings need a sanitizer or Miri report whose stack matches the planned sink"),
        description: "A pointer is used after the value it points to has gone out of scope.",
        remediation: "Keep the owner alive for as long as the pointer is used, or pass ownership instead of a raw pointer.",
        cvss_impact: "VC:L/VI:L/VA:H/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/cleartext-transmission",
        class: "cleartext-transmission",
        cwe: "CWE-319",
        severity: Severity::High,
        name: "Cleartext transmission of sensitive information",
        drive: Drive::StaticOnly("sending sensitive data over an unencrypted channel is a property of the code; no request to the application demonstrates it"),
        description: "Sensitive data is sent over a channel that is not encrypted.",
        remediation: "Send it over TLS.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/cleartext-logging",
        class: "cleartext-logging",
        cwe: "CWE-312",
        severity: Severity::High,
        name: "Cleartext logging of sensitive information",
        drive: Drive::StaticOnly("writing sensitive data to a log is a property of the code; no request to the application demonstrates it"),
        description: "Sensitive data is written to a log in clear text.",
        remediation: "Leave the value out of the log, or log a redacted form.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/cleartext-storage-database",
        class: "cleartext-storage",
        cwe: "CWE-312",
        severity: Severity::High,
        name: "Cleartext storage of sensitive information",
        drive: Drive::StaticOnly("storing sensitive data unencrypted is a property of the code; no request to the application demonstrates it"),
        description: "Sensitive data is stored in a database in clear text.",
        remediation: "Hash passwords with a password hashing function and encrypt other secrets before storing them.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/non-https-url",
        class: "insecure-transport",
        cwe: "CWE-319",
        severity: Severity::High,
        name: "Request over plain HTTP",
        drive: Drive::StaticOnly("a hard-coded `http://` URL is a property of the code; no request to the application demonstrates it"),
        description: "A request is made to a hard-coded `http://` URL, so its content can be read and altered in transit.",
        remediation: "Use the `https://` URL.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/weak-cryptographic-algorithm",
        class: "weak-cryptography",
        cwe: "CWE-327",
        severity: Severity::High,
        name: "Broken or weak cryptographic algorithm",
        drive: Drive::StaticOnly("the choice of algorithm is a property of the code; no request to the application demonstrates it"),
        description: "A cryptographic algorithm that is known to be weak is used.",
        remediation: "Use a current algorithm: AES-GCM or ChaCha20-Poly1305 for encryption, SHA-256 or better for hashing.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/weak-sensitive-data-hashing",
        class: "weak-hashing",
        cwe: "CWE-328",
        severity: Severity::High,
        name: "Weak hashing of sensitive data",
        drive: Drive::StaticOnly("the choice of hash is a property of the code; no request to the application demonstrates it"),
        description: "Sensitive data is hashed with an algorithm that is too fast or broken for that purpose.",
        remediation: "Hash passwords with Argon2, scrypt or bcrypt; use SHA-256 or better for other sensitive data.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/disabled-certificate-check",
        class: "disabled-certificate-check",
        cwe: "CWE-295",
        severity: Severity::High,
        name: "Disabled TLS certificate check",
        drive: Drive::StaticOnly("accepting any certificate is a property of the client configuration; proving it needs a man-in-the-middle position, not a request to the application"),
        description: "A TLS client is configured to accept invalid certificates or host names.",
        remediation: "Remove the `danger_accept_invalid_*` call; trust a private CA explicitly when one is needed.",
        cvss_impact: NO_IMPACT,
    },
    ClassInfo {
        rule: "rust/insecure-cookie",
        class: "insecure-cookie",
        cwe: "CWE-614",
        severity: Severity::Medium,
        name: "Cookie without a protecting attribute",
        // The response itself shows it: the `Set-Cookie` the route answers with.
        drive: Drive::Driven(Family::CookieFlags),
        description: "A cookie that carries a session or a credential is set without an attribute that protects it: without `Secure` it is also sent over plain HTTP, without `HttpOnly` any script on the page can read it, and with `SameSite=None` other sites' requests carry it.",
        remediation: "Set the cookie with `Secure`, `HttpOnly` and `SameSite=Lax` (or `Strict`), unless a script must read it, which a session cookie never needs.",
        cvss_impact: "VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/hard-coded-cryptographic-value",
        class: "hardcoded-cryptographic-value",
        cwe: "CWE-798",
        severity: Severity::High,
        name: "Hard-coded cryptographic value",
        drive: Drive::Driven(Family::Credential),
        description: "A key, initialization vector, nonce or salt is hard-coded. When the key signs the program's tokens, anyone who reads the source can mint a token the program accepts, without an account.",
        remediation: "Read the key from configuration (an environment variable or a secret store) and refuse to start without it; never ship a default key. Generate nonces, IVs and salts randomly.",
        cvss_impact: "VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    },
    ClassInfo {
        rule: "rust/ctor-initialization",
        class: "bad-ctor-initialization",
        cwe: "CWE-696",
        severity: Severity::Medium,
        name: "Bad `ctor` initialization",
        drive: Drive::StaticOnly("code that runs before `main` uses the standard library; it is a correctness hazard, not an effect a request can produce"),
        description: "A function that runs before `main` calls into parts of the standard library that are not initialized yet.",
        remediation: "Move the work out of the constructor and into `main` or a lazily initialized static.",
        cvss_impact: NO_IMPACT,
    },
];

/// The catalog entry for a CodeQL rule of any language: the rule itself (`rust/path-injection`),
/// or the class its name stands for in another language's queries (`go/path-injection`,
/// `py/tarslip`, `java/command-line-injection`, `js/reflected-xss`).
pub fn by_rule(rule: &str) -> Option<&'static ClassInfo> {
    if let Some(info) = CATALOG.iter().find(|info| info.rule == rule) {
        return Some(info);
    }
    let name = rule.split_once('/').map(|(_, name)| name).unwrap_or(rule);
    let class = RULE_ALIASES.iter().find(|(alias, _)| *alias == name).map(|(_, class)| *class)?;
    by_class(class)
}

/// What the security queries of CodeQL's other languages are named, by the class they report.
const RULE_ALIASES: &[(&str, &str)] = &[
    ("path-injection", "path-traversal"),
    ("tainted-path", "path-traversal"),
    ("zipslip", "path-traversal"),
    ("tarslip", "path-traversal"),
    ("command-injection", "command-injection"),
    ("command-line-injection", "command-injection"),
    ("indirect-command-line-injection", "command-injection"),
    ("shell-command-constructed-from-input", "command-injection"),
    ("concatenated-command-line", "command-injection"),
    ("stored-command", "command-injection"),
    ("sql-injection", "sql-injection"),
    ("concatenated-sql-query", "sql-injection"),
    ("unsafe-quoting", "sql-injection"),
    ("request-forgery", "ssrf"),
    ("client-side-request-forgery", "ssrf"),
    ("full-ssrf", "ssrf"),
    ("partial-ssrf", "ssrf"),
    ("server-side-request-forgery", "ssrf"),
    ("ssrf", "ssrf"),
    ("xss", "xss"),
    ("reflected-xss", "xss"),
    ("reflective-xss", "xss"),
    ("stored-xss", "xss"),
    ("html-template-escaping-bypass-xss", "xss"),
    ("log-injection", "log-injection"),
    ("uncontrolled-allocation-size", "uncontrolled-allocation"),
    ("allocation-size-overflow", "uncontrolled-allocation"),
    ("unsafe-deserialization", "deserialization"),
    ("code-injection", "code-injection"),
    ("spel-expression-injection", "code-injection"),
    ("groovy-injection", "code-injection"),
    ("ognl-injection", "code-injection"),
    ("mvel-expression-injection", "code-injection"),
    ("jexl-expression-injection", "code-injection"),
    // Python 2's `input()` evaluates what it reads.
    ("use-of-input", "code-injection"),
    // The same classes under other languages' names.
    ("web/xss", "xss"),
    ("xss-through-exception", "xss"),
    ("log-forging", "log-injection"),
    ("kernel-open", "command-injection"),
    ("non-constant-kernel-open", "command-injection"),
    ("second-order-command-line-injection", "command-injection"),
    ("partial-path-traversal-from-remote", "path-traversal"),
    ("url-redirection", "url-redirection"),
    ("unvalidated-url-redirection", "url-redirection"),
    ("server-side-unvalidated-url-redirection", "url-redirection"),
    ("web/unvalidated-url-redirection", "url-redirection"),
    ("bad-redirect-check", "url-redirection"),
    ("http-response-splitting", "header-injection"),
    ("netty-http-request-or-response-splitting", "header-injection"),
    ("web/disabled-header-checking", "header-injection"),
    ("stack-trace-exposure", "stack-trace-exposure"),
    ("error-message-exposure", "stack-trace-exposure"),
    ("information-exposure-through-exception", "stack-trace-exposure"),
    ("cors-misconfiguration-for-credentials", "cors-misconfiguration"),
    ("cors-permissive-configuration", "cors-misconfiguration"),
    ("template-injection", "template-injection"),
    ("server-side-template-injection", "template-injection"),
    ("xxe", "xxe"),
    // C and C++: an entity-expanding XML parser, and the memory errors a sanitizer reports.
    ("external-entity-expansion", "xxe"),
    ("unbounded-write", "memory-corruption"),
    ("very-likely-overrunning-write", "memory-corruption"),
    ("overrunning-write", "memory-corruption"),
    ("overrunning-write-with-float", "memory-corruption"),
    ("static-buffer-overflow", "memory-corruption"),
    ("badly-bounded-write", "memory-corruption"),
    ("use-after-free", "memory-corruption"),
    ("double-free", "memory-corruption"),
    ("invalid-pointer-deref", "memory-corruption"),
    ("user-controlled-null-termination-tainted", "memory-corruption"),
    ("overflow-destination", "memory-corruption"),
    ("tainted-format-string-through-global", "format-string"),
    ("uncontrolled-arithmetic", "integer-overflow"),
    ("arithmetic-with-extreme-values", "integer-overflow"),
    ("integer-overflow-tainted", "integer-overflow"),
    ("xml/insecure-dtd-handling", "xxe"),
    ("xpath-injection", "xpath-injection"),
    ("xml/xpath-injection", "xpath-injection"),
    ("missing-jwt-signature-check", "jwt-unverified"),
    ("nosql-injection", "nosql-injection"),
    ("loop-bound-injection", "resource-exhaustion"),
    ("resource-exhaustion", "resource-exhaustion"),
    ("resource-exhaustion-from-deep-object-traversal", "resource-exhaustion"),
    ("xml-bomb", "resource-exhaustion"),
    ("server-crash", "resource-exhaustion"),
    ("redos", "redos"),
    ("polynomial-redos", "redos"),
    ("regexp-injection", "regex-injection"),
    ("jwt-missing-verification", "jwt-unverified"),
    ("hardcoded-credentials", "hardcoded-cryptographic-value"),
    ("hard-coded-cryptographic-value", "hardcoded-cryptographic-value"),
    ("disabled-certificate-check", "disabled-certificate-check"),
    ("disabling-certificate-validation", "disabled-certificate-check"),
    ("request-without-cert-validation", "disabled-certificate-check"),
    ("insecure-tls", "disabled-certificate-check"),
    ("regex-injection", "regex-injection"),
    ("clear-text-logging", "cleartext-logging"),
    ("clear-text-logging-sensitive-data", "cleartext-logging"),
    ("weak-cryptographic-algorithm", "weak-cryptography"),
    ("weak-sensitive-data-hashing", "weak-hashing"),
    ("insecure-cookie", "insecure-cookie"),
    ("cookie-secure-not-set", "insecure-cookie"),
    ("web/cookie-secure-not-set", "insecure-cookie"),
    ("clear-text-cookie", "insecure-cookie"),
    ("client-exposed-cookie", "insecure-cookie"),
    ("cookie-httponly-not-set", "insecure-cookie"),
    ("web/cookie-httponly-not-set", "insecure-cookie"),
    ("sensitive-cookie-not-httponly", "insecure-cookie"),
    ("samesite-none-cookie", "insecure-cookie"),
    ("prototype-pollution", "prototype-pollution"),
    ("prototype-pollution-utility", "prototype-pollution"),
    ("prototype-polluting-assignment", "prototype-pollution"),
    ("flask-debug", "debug-exposure"),
    ("spring-boot-exposed-actuators", "debug-exposure"),
    ("spring-boot-exposed-actuators-config", "debug-exposure"),
    ("web/directory-browse-enabled", "debug-exposure"),
    ("exposure-of-private-files", "debug-exposure"),
];

pub fn by_class(class: &str) -> Option<&'static ClassInfo> {
    CATALOG.iter().find(|info| info.class == class)
}

/// CVSS 4.0 vector for a verified finding reached over the network, with the privileges the
/// verified request needed (`low`, `high`; none without a session).
pub fn cvss_vector(class: &str, privileges: Option<&str>) -> Option<String> {
    let info = by_class(class)?;
    let required = match privileges {
        Some("high") => "H",
        Some(_) => "L",
        None => "N",
    };
    Some(format!("CVSS:4.0/AV:N/AC:L/AT:N/PR:{required}/UI:N/{}", info.cvss_impact))
}

/// What a filesystem sink does with the path it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEffect {
    Read,
    Write,
    Delete,
    Other,
}

/// Classifies a filesystem API by its last path segment (`read_to_string`, `File::create`).
pub fn path_effect(api: &str) -> PathEffect {
    let name = api.trim_end_matches("()").rsplit("::").next().unwrap_or(api);
    let name = name.rsplit('.').next().unwrap_or(name);
    match name {
        "read" | "read_to_string" | "open" | "read_dir" | "read_link" | "metadata"
        | "symlink_metadata" | "exists" | "try_exists" | "canonicalize" | "new" | "from_file"
        | "open_file" | "sendfile" => PathEffect::Read,
        "write" | "create" | "create_new" | "create_dir" | "create_dir_all" | "copy" | "rename"
        | "hard_link" | "symlink" | "set_permissions" | "append" => PathEffect::Write,
        "remove_file" | "remove_dir" | "remove_dir_all" => PathEffect::Delete,
        _ => PathEffect::Other,
    }
}

/// What a filesystem sink that only works on a directory does with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryOp {
    /// Lists it, or tells whether it is one (`read_dir`, `is_dir`, `os.listdir`).
    List,
    /// Deletes it with everything in it (`remove_dir_all`, `shutil.rmtree`).
    Delete,
    /// Deletes it only when it is empty (`remove_dir`, `os.rmdir`).
    DeleteEmpty,
}

/// The directory operation of a filesystem API, by its last path segment; `None` for one that
/// takes a file (or either). Given a file, such a sink fails and leaves it as it was.
pub fn directory_op(api: &str) -> Option<DirectoryOp> {
    let name = api.trim_end_matches("()").rsplit("::").next().unwrap_or(api);
    let name = name.rsplit('.').next().unwrap_or(name);
    match name {
        "read_dir" | "is_dir" | "listdir" | "scandir" | "readdir" | "readdirSync" | "ReadDir" | "isdir" | "isDirectory" => {
            Some(DirectoryOp::List)
        }
        "remove_dir_all" | "rmtree" => Some(DirectoryOp::Delete),
        "remove_dir" | "rmdir" | "rmdirSync" => Some(DirectoryOp::DeleteEmpty),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_languages_rules_map_to_the_same_classes() {
        assert_eq!(by_rule("go/path-injection").map(|info| info.class), Some("path-traversal"));
        assert_eq!(by_rule("py/tarslip").map(|info| info.class), Some("path-traversal"));
        assert_eq!(by_rule("java/command-line-injection").map(|info| info.class), Some("command-injection"));
        assert_eq!(by_rule("go/reflected-xss").map(|info| info.class), Some("xss"));
        assert_eq!(by_rule("py/full-ssrf").map(|info| info.class), Some("ssrf"));
        assert_eq!(by_rule("rust/path-injection").map(|info| info.rule), Some("rust/path-injection"));
        assert!(by_rule("go/incomplete-hostname-regexp").is_none(), "a query without a class of the catalog");
    }

    #[test]
    fn every_rule_is_unique_and_well_formed() {
        for (index, info) in CATALOG.iter().enumerate() {
            // The catalog's rules are Rust's; a class only C and C++ report has its `cpp/` rule.
            assert!(info.rule.starts_with("rust/") || info.rule.starts_with("cpp/"), "{}", info.rule);
            assert!(info.cwe.starts_with("CWE-"), "{}", info.cwe);
            assert!(CATALOG.iter().skip(index + 1).all(|other| other.rule != info.rule));
            assert!(CATALOG.iter().skip(index + 1).all(|other| other.class != info.class));
        }
    }

    #[test]
    fn path_effects() {
        assert_eq!(path_effect("std::fs::read_to_string"), PathEffect::Read);
        assert_eq!(path_effect("<std::fs::File>::create"), PathEffect::Write);
        assert_eq!(path_effect("tokio::fs::remove_file::remove_file"), PathEffect::Delete);
        assert_eq!(path_effect("std::fs::write"), PathEffect::Write);
        assert_eq!(path_effect("something::else"), PathEffect::Other);
    }

    #[test]
    fn directory_sinks_are_told_apart_from_file_sinks() {
        assert_eq!(directory_op("std::fs::read_dir"), Some(DirectoryOp::List));
        assert_eq!(directory_op("tokio::fs::read_dir::read_dir"), Some(DirectoryOp::List));
        assert_eq!(directory_op("<std::path::Path>::is_dir"), Some(DirectoryOp::List));
        assert_eq!(directory_op("tokio::fs::remove_dir_all::remove_dir_all"), Some(DirectoryOp::Delete));
        assert_eq!(directory_op("std::fs::remove_dir"), Some(DirectoryOp::DeleteEmpty));
        assert_eq!(directory_op("shutil.rmtree"), Some(DirectoryOp::Delete));
        assert_eq!(directory_op("std::fs::remove_file"), None);
        assert_eq!(directory_op("std::fs::read_to_string"), None);
        assert_eq!(directory_op("<std::path::Path>::exists"), None, "exists takes a file as well");
    }

    #[test]
    fn verified_findings_get_a_vector() {
        assert!(cvss_vector("path-traversal", Some("high")).unwrap().contains("/PR:H/"));
        assert!(cvss_vector("path-traversal", Some("low")).unwrap().contains("/PR:L/"));
        let vector = cvss_vector("command-injection", None).unwrap();
        assert!(vector.starts_with("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H"));
    }
}
