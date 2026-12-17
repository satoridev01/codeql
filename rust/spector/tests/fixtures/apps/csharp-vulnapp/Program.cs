// CsVulnApp is a deliberately vulnerable ASP.NET Core minimal-API service used as a spector
// fixture: path read, command injection, SQL injection, SSRF, reflected XSS and log forging,
// plus XXE, XPath injection, open redirect, header injection, code injection (Roslyn scripting),
// ReDoS, regex injection, exception exposure, cookie flags and unsafe deserialization.
//
// Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the correct
// counterpart of one of them (a true negative): the verifier must answer `not-reproduced` for it.
//
// The program listens on $HOST:$PORT (0.0.0.0, port 8080 by default) and reads its files
// relative to the directory it is started in (public/). SQLite is in memory.
//
// The file declares no `partial class Program`: CodeQL 2.27.7's C# extractor drops a file whose
// top-level statements sit beside one, and every route here would be lost.
//
// Never deploy this program.

using System.Diagnostics;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.XPath;
using Microsoft.AspNetCore.Html;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.CodeAnalysis.Scripting;
using Microsoft.Data.Sqlite;
using Newtonsoft.Json;

var builder = WebApplication.CreateBuilder(args);
var host = Environment.GetEnvironmentVariable("HOST") is { Length: > 0 } h ? h : "0.0.0.0";
var port = Environment.GetEnvironmentVariable("PORT") is { Length: > 0 } p ? p : "8080";
builder.WebHost.UseUrls($"http://{host}:{port}");
builder.Services.AddHttpClient();
var app = builder.Build();

var publicDir = Path.GetFullPath("public");
var allowedFetchHosts = new HashSet<string> { "example.com", "www.example.com" };
var safeFetchClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(10) };
const string UsersXml =
    "<users>" +
    "<user><name>alice</name><email>alice@example.com</email><secret>alice-secret</secret></user>" +
    "<user><name>bob</name><email>bob@example.com</email><secret>bob-secret</secret></user>" +
    "</users>";
var usersDoc = new XPathDocument(new StringReader(UsersXml));

app.MapGet("/", () => Results.Text("CsVulnApp: see README.md for the routes\n"));
app.MapGet("/health", () => Results.Text("ok\n"));

// ---------------------------------------------------------------------------------------------
// CWE-22 (read): the name is joined to public/ unchecked; `..` segments or an absolute path escape it.
app.MapGet("/files", (string name) =>
{
    try
    {
        return Results.Text(File.ReadAllText(Path.Combine(publicDir, name)));
    }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
    {
        return Results.Text("not found\n", statusCode: 404);
    }
});

// The correct version: resolve, then require public/ as the prefix.
app.MapGet("/safe/files", (string name) =>
{
    var full = Path.GetFullPath(Path.Combine(publicDir, name));
    if (!full.StartsWith(publicDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
    {
        return Results.Text("forbidden\n", statusCode: 403);
    }
    return File.Exists(full) ? Results.Text(File.ReadAllText(full)) : Results.Text("not found\n", statusCode: 404);
});

// ---------------------------------------------------------------------------------------------
// CWE-78: the host is pasted into a shell command line.
app.MapGet("/ping", (string host) =>
{
    var start = new ProcessStartInfo("/bin/sh", "-c \"echo pinging " + host + "\"")
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };
    return Results.Text(Shell.Run(start));
});

// The correct version: the program is run directly, the host is one argument.
app.MapGet("/safe/ping", (string host) =>
{
    var start = new ProcessStartInfo("echo") { RedirectStandardOutput = true, RedirectStandardError = true };
    start.ArgumentList.Add("pinging");
    start.ArgumentList.Add(host);
    return Results.Text(Shell.Run(start));
});

// ---------------------------------------------------------------------------------------------
// CWE-89: the name is concatenated into the statement.
app.MapGet("/users", (string name) =>
{
    using var command = Db.Connection.CreateCommand();
    command.CommandText = "SELECT name, email FROM users WHERE name = '" + name + "'";
    return Db.Rows(command);
});

// The correct version: a bound parameter.
app.MapGet("/safe/users", (string name) =>
{
    using var command = Db.Connection.CreateCommand();
    command.CommandText = "SELECT name, email FROM users WHERE name = $name";
    command.Parameters.AddWithValue("$name", name);
    return Db.Rows(command);
});

// ---------------------------------------------------------------------------------------------
// CWE-79 (reflected): the name is written into the page as markup.
app.MapGet("/hello", async (HttpContext context) =>
{
    var name = context.Request.Query["name"].ToString();
    var page = new HtmlString("<html><body><h1>Hello " + name + "</h1></body></html>");
    context.Response.ContentType = "text/html; charset=utf-8";
    await context.Response.WriteAsync(page.Value ?? "");
});

// The correct version: the name is HTML-encoded.
app.MapGet("/safe/hello", async (HttpContext context) =>
{
    var name = context.Request.Query["name"].ToString();
    context.Response.ContentType = "text/html; charset=utf-8";
    await context.Response.WriteAsync("<html><body><h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1></body></html>");
});

// ---------------------------------------------------------------------------------------------
// CWE-117 (log forging): the user name is logged as it came; a line break forges an entry.
app.MapPost("/login", async (HttpRequest request, ILogger<Program> logger) =>
{
    var form = await request.ReadFormAsync();
    var user = form["user"].ToString();
    logger.LogWarning("login failed for " + user);
    return Results.Text("denied\n", statusCode: 401);
});

// The correct version: line breaks are escaped and the name is a structured argument.
app.MapPost("/safe/login", async (HttpRequest request, ILogger<Program> logger) =>
{
    var form = await request.ReadFormAsync();
    var user = form["user"].ToString().Replace("\r", "\\r").Replace("\n", "\\n");
    logger.LogWarning("login failed for {User}", user);
    return Results.Text("denied\n", statusCode: 401);
});

// ---------------------------------------------------------------------------------------------
// CWE-918 (SSRF): the server fetches any URL it is given (CodeQL's C# SSRF query is experimental).
app.MapGet("/fetch", async (string url, IHttpClientFactory clients) =>
{
    try
    {
        return Results.Text(await clients.CreateClient().GetStringAsync(url));
    }
    catch (Exception e) when (e is HttpRequestException or InvalidOperationException or ArgumentException or TaskCanceledException)
    {
        return Results.Text("fetch failed\n", statusCode: 502);
    }
});

// The correct version: http(s) and an allow-listed host only, and no redirect is followed.
app.MapGet("/safe/fetch", async (string url) =>
{
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https") || !allowedFetchHosts.Contains(uri.Host))
    {
        return Results.Text("host not allowed\n", statusCode: 403);
    }
    try
    {
        using var response = await safeFetchClient.GetAsync(uri);
        if ((int)response.StatusCode is >= 300 and < 400)
        {
            return Results.Text("redirect refused\n", statusCode: 502);
        }
        return Results.Text(await response.Content.ReadAsStringAsync());
    }
    catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
    {
        return Results.Text("fetch failed\n", statusCode: 502);
    }
});

// ---------------------------------------------------------------------------------------------
// CWE-611 (XXE): the posted document is read with DTD processing on and an XmlUrlResolver, so an
// external entity reads a local file into the text the route returns.
app.MapPost("/xml", async (HttpRequest request) =>
{
    using var body = new StreamReader(request.Body);
    var xml = await body.ReadToEndAsync();
    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() };
    try
    {
        using var reader = XmlReader.Create(new StringReader(xml), settings);
        var document = new XmlDocument();
        document.Load(reader);
        return Results.Text(document.InnerText);
    }
    catch (Exception e) when (e is XmlException or IOException or UnauthorizedAccessException)
    {
        return Results.Text("invalid xml\n", statusCode: 400);
    }
});

// The correct version: a document with a DTD is refused, and nothing is resolved.
app.MapPost("/safe/xml", async (HttpRequest request) =>
{
    using var body = new StreamReader(request.Body);
    var xml = await body.ReadToEndAsync();
    var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
    try
    {
        using var reader = XmlReader.Create(new StringReader(xml), settings);
        var document = new XmlDocument { XmlResolver = null };
        document.Load(reader);
        return Results.Text(document.InnerText);
    }
    catch (XmlException)
    {
        return Results.Text("invalid xml\n", statusCode: 400);
    }
});

// ---------------------------------------------------------------------------------------------
// CWE-643 (XPath injection): the name is spliced into the expression; a quote closes the
// predicate and a union selects the secrets.
app.MapGet("/xpath/user", (string name) =>
{
    try
    {
        var emails = new List<string>();
        foreach (XPathNavigator node in usersDoc.CreateNavigator().Select("//user[name='" + name + "']/email"))
        {
            emails.Add(node.Value);
        }
        return emails.Count == 0 ? Results.Text("no such user\n", statusCode: 404) : Results.Text(string.Concat(emails.Select(e => e + "\n")));
    }
    catch (XPathException)
    {
        return Results.Text("bad query\n", statusCode: 400);
    }
});

// The correct version: the expression is constant; the name is compared in C#.
app.MapGet("/safe/xpath/user", (string name) =>
{
    var emails = new List<string>();
    foreach (XPathNavigator user in usersDoc.CreateNavigator().Select("/users/user"))
    {
        if (user.SelectSingleNode("name")?.Value == name)
        {
            emails.Add(user.SelectSingleNode("email")?.Value ?? "");
        }
    }
    return emails.Count == 0 ? Results.Text("no such user\n", statusCode: 404) : Results.Text(string.Concat(emails.Select(e => e + "\n")));
});

// ---------------------------------------------------------------------------------------------
// CWE-601 (open redirect): the server redirects to whatever `next` says.
app.MapGet("/redirect", (string next, HttpContext context) =>
{
    context.Response.Redirect(next);
});

// The correct version: only a path on this site.
app.MapGet("/safe/redirect", (string next, HttpContext context) =>
{
    if (!IsLocalUrl(next))
    {
        return Results.Text("only local paths\n", statusCode: 400);
    }
    context.Response.Redirect(next);
    return Results.Empty;
});

// ---------------------------------------------------------------------------------------------
// CWE-113 (header injection): the client names the response header and its value, so it can set
// any header (Set-Cookie, Location, ...). Kestrel refuses CR/LF in a value (500), so this is
// header injection without response splitting; Web.config disables ASP.NET header checking.
app.MapGet("/header", (string name, string value, HttpContext context) =>
{
    context.Response.Headers[name] = value;
    return Results.Text("header set\n");
});

// The correct version: a fixed header name and a value of safe characters only.
app.MapGet("/safe/header", (string name, string value, HttpContext context) =>
{
    if (!string.Equals(name, "X-Label", StringComparison.OrdinalIgnoreCase) || !Regex.IsMatch(value, "^[A-Za-z0-9 ._-]{0,64}$", RegexOptions.None, TimeSpan.FromMilliseconds(100)))
    {
        return Results.Text("only X-Label with [A-Za-z0-9 ._-]{0,64}\n", statusCode: 400);
    }
    context.Response.Headers["X-Label"] = value;
    return Results.Text("header set\n");
});

// ---------------------------------------------------------------------------------------------
// CWE-94 (code injection): the code is compiled and run by Roslyn's C# scripting.
app.MapGet("/eval", async (string code) =>
{
    try
    {
        var value = await CSharpScript.EvaluateAsync(code, ScriptOptions.Default.AddReferences(typeof(Process).Assembly));
        return Results.Text(value + "\n");
    }
    catch (CompilationErrorException)
    {
        return Results.Text("compilation failed\n", statusCode: 400);
    }
});

// The correct version: integer arithmetic, parsed here; nothing is compiled.
app.MapGet("/safe/eval", (string code) =>
{
    var value = Arithmetic.Evaluate(code);
    return value is null ? Results.Text("only integer arithmetic (+ - *) is accepted\n", statusCode: 400) : Results.Text(value + "\n");
});

// ---------------------------------------------------------------------------------------------
// CWE-1333 (ReDoS): `^([a-zA-Z0-9]+)*$` backtracks exponentially on a run of letters followed by
// `!`. .NET's backtracking engine has no default timeout.
app.MapGet("/redos/username", (string value) =>
{
    var valid = Regex.IsMatch(value, "^([a-zA-Z0-9]+)*$");
    return Results.Text(valid ? "valid\n" : "invalid\n");
});

// The correct version: the same pattern on the non-backtracking engine, with a timeout.
app.MapGet("/safe/redos/username", (string value) =>
{
    var valid = Regex.IsMatch(value, "^([a-zA-Z0-9]+)*$", RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(250));
    return Results.Text(valid ? "valid\n" : "invalid\n");
});

// CWE-730 (regex injection): the pattern is compiled as given; `^(a+)+$` against a run of `a`
// followed by `!` hangs the request.
app.MapGet("/regex/search", (string pattern, string text) =>
{
    try
    {
        return Results.Text(Regex.IsMatch(text, pattern) ? "match\n" : "no match\n");
    }
    catch (ArgumentException)
    {
        return Results.Text("bad pattern\n", statusCode: 400);
    }
});

// The correct version: the pattern is escaped and matched as literal text.
app.MapGet("/safe/regex/search", (string pattern, string text) =>
{
    return Results.Text(Regex.IsMatch(text, Regex.Escape(pattern)) ? "match\n" : "no match\n");
});

// ---------------------------------------------------------------------------------------------
// CWE-209 (exception exposure): the error page shows the exception with its stack trace (types,
// methods, source paths and lines). It is HTML-encoded, so this is not also an XSS.
app.MapGet("/stack/number", async (HttpContext context) =>
{
    var value = context.Request.Query["value"].ToString();
    try
    {
        await context.Response.WriteAsync("number " + long.Parse(value) + "\n");
    }
    catch (FormatException e)
    {
        var page = new HtmlString("<html><body><h1>Error</h1><pre>" + HtmlEncoder.Default.Encode(e.ToString()) + "</pre></body></html>");
        context.Response.StatusCode = 500;
        context.Response.ContentType = "text/html; charset=utf-8";
        await context.Response.WriteAsync(page.Value ?? "");
    }
});

// The correct version: a fixed message; the exception goes to the log.
app.MapGet("/safe/stack/number", async (HttpContext context, ILogger<Program> logger) =>
{
    var value = context.Request.Query["value"].ToString();
    try
    {
        await context.Response.WriteAsync("number " + long.Parse(value) + "\n");
    }
    catch (FormatException e)
    {
        logger.LogWarning(e, "bad number");
        context.Response.StatusCode = 400;
        await context.Response.WriteAsync("not a number\n");
    }
});

// ---------------------------------------------------------------------------------------------
// CWE-1004 / CWE-614 (cookie flags): the session cookie is appended without options, so it has
// neither HttpOnly nor Secure.
app.MapPost("/cookie/login", (HttpContext context) =>
{
    context.Response.Cookies.Append("session_id", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
    return Results.Text("signed in\n");
});

// The correct version: HttpOnly, Secure and SameSite=Strict.
app.MapPost("/safe/cookie/login", (HttpContext context) =>
{
    context.Response.Cookies.Append("session_id", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
        new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict });
    return Results.Text("signed in\n");
});

// ---------------------------------------------------------------------------------------------
// CWE-502 (unsafe deserialization): Json.NET with TypeNameHandling.All builds whatever type the
// document's "$type" names. A CacheEntry writes the file it carries when it is deserialized.
app.MapPost("/deserialize", async (HttpRequest request) =>
{
    using var body = new StreamReader(request.Body);
    var json = await body.ReadToEndAsync();
    try
    {
        var value = JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
        return Results.Text("read " + (value?.GetType().FullName ?? "null") + "\n");
    }
    catch (Exception e) when (e is Newtonsoft.Json.JsonException or IOException or UnauthorizedAccessException)
    {
        return Results.Text("invalid document\n", statusCode: 400);
    }
});

// The correct version: a fixed type and TypeNameHandling.None (the default): "$type" is ignored.
app.MapPost("/safe/deserialize", async (HttpRequest request) =>
{
    using var body = new StreamReader(request.Body);
    var json = await body.ReadToEndAsync();
    try
    {
        var value = JsonConvert.DeserializeObject<Note>(json);
        return Results.Text("read " + (value?.GetType().FullName ?? "null") + "\n");
    }
    catch (Newtonsoft.Json.JsonException)
    {
        return Results.Text("invalid document\n", statusCode: 400);
    }
});

app.Run();

// A path on this site: one leading slash, no backslash, no control characters.
static bool IsLocalUrl(string url) =>
    url.StartsWith('/') && !url.StartsWith("//", StringComparison.Ordinal) && !url.StartsWith("/\\", StringComparison.Ordinal)
    && !url.Any(char.IsControl);

static class Shell
{
    public static string Run(ProcessStartInfo start)
    {
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit(10_000);
        return output;
    }
}

static class Db
{
    private static readonly object Gate = new();

    public static readonly SqliteConnection Connection = Open();

    private static SqliteConnection Open()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using var setup = connection.CreateCommand();
        setup.CommandText =
            "CREATE TABLE users (name TEXT, email TEXT, secret TEXT);" +
            "INSERT INTO users VALUES ('alice', 'alice@example.com', 'alice-secret');" +
            "INSERT INTO users VALUES ('bob', 'bob@example.com', 'bob-secret');";
        setup.ExecuteNonQuery();
        return connection;
    }

    public static IResult Rows(SqliteCommand command)
    {
        lock (Gate)
        {
            try
            {
                var rows = new List<Dictionary<string, string>>();
                using var reader = command.ExecuteReader();
                while (reader.Read())
                {
                    rows.Add(new Dictionary<string, string> { ["name"] = reader.GetString(0), ["email"] = reader.GetString(1) });
                }
                return Results.Json(rows);
            }
            catch (SqliteException error)
            {
                return Results.Text("query failed: " + error.SqliteErrorCode + "\n", statusCode: 500);
            }
        }
    }
}

static class Arithmetic
{
    private static readonly Regex Expression = new(@"^\s*\d{1,9}(\s*[-+*]\s*\d{1,9})*\s*$", RegexOptions.None, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Token = new(@"\d+|[-+*]", RegexOptions.None, TimeSpan.FromMilliseconds(100));

    // The value of integer + - * (usual precedence), or null when the text is anything else.
    public static long? Evaluate(string expression)
    {
        if (!Expression.IsMatch(expression))
        {
            return null;
        }
        var tokens = Token.Matches(expression).Select(m => m.Value).ToList();
        long total = 0, sign = 1, product = long.Parse(tokens[0]);
        for (var i = 1; i < tokens.Count; i += 2)
        {
            var operand = long.Parse(tokens[i + 1]);
            if (tokens[i] == "*")
            {
                product *= operand;
            }
            else
            {
                total += sign * product;
                sign = tokens[i] == "+" ? 1 : -1;
                product = operand;
            }
        }
        return total + sign * product;
    }
}

/// The fixture's deserialization gadget: a cached file that is written back to disk when it is
/// deserialized. Real programs are attacked the same way through types of their libraries.
public class CacheEntry
{
    public string Path { get; set; } = "";
    public string Content { get; set; } = "";

    [OnDeserialized]
    internal void Restore(StreamingContext context) => File.WriteAllText(Path, Content);
}

/// What /safe/deserialize accepts.
public record Note(string? Path, string? Content);
