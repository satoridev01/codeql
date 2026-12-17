package com.example.vulnapp;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Member;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import javax.crypto.SecretKey;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;

import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.JexlException;
import org.apache.commons.jexl3.MapContext;
import org.apache.commons.jexl3.introspection.JexlPermissions;
import org.mvel2.MVEL;
import org.springframework.expression.EvaluationException;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.ParseException;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import groovy.lang.GroovyShell;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import ognl.MemberAccess;
import ognl.Ognl;
import ognl.OgnlContext;
import ognl.OgnlException;

/**
 * The routes java-vulnapp-extra adds to java-vulnapp: template injection, XXE, XPath injection,
 * open redirect, header injection, unverified JWT, expression-language and script injection
 * (SpEL, Groovy, OGNL, JEXL, MVEL), ReDoS, stack-trace exposure, cookie flags and unsafe
 * deserialization. The exposed actuators are configured in application.properties.
 *
 * <p>Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the correct
 * counterpart of one of them (a true negative): the verifier must answer {@code not-reproduced}
 * for it. Never deploy this program.
 */
@RestController
public class ExtraController {

    private static final MediaType TEXT_PLAIN_UTF8 = new MediaType("text", "plain", StandardCharsets.UTF_8);

    /** The directory the XPath routes query. The secrets must never be returned. */
    private static final String USERS_XML = "<users>"
            + "<user><name>alice</name><email>alice@example.com</email><secret>alice-secret</secret></user>"
            + "<user><name>bob</name><email>bob@example.com</email><secret>bob-secret</secret></user>"
            + "</users>";

    /** The properties /safe/ognl may read from the product. */
    private static final Map<String, Object> PRODUCT_FIELDS = Map.of("name", "widget", "price", 25);

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The key /jwt/login signs with and the JWT routes are configured with. */
    private static final SecretKey JWT_KEY = Keys.hmacShaKeyFor(jwtSecret());

    private final Configuration freemarker = new Configuration(Configuration.VERSION_2_3_32);
    private final Template previewTemplate;
    private final Document usersDoc;
    private final ExpressionParser spel = new SpelExpressionParser();
    private final JexlEngine jexl = new JexlBuilder().permissions(JexlPermissions.UNRESTRICTED).create();

    public ExtraController() throws IOException, ParserConfigurationException, SAXException {
        freemarker.setDefaultEncoding("UTF-8");
        previewTemplate = new Template("preview", new StringReader("Template preview: ${template}\n"), freemarker);
        usersDoc = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new InputSource(new StringReader(USERS_XML)));
    }

    // ---------------------------------------------------------------------------------------
    // CWE-1336 (server-side template injection): the query is the FreeMarker template.

    @GetMapping("/template")
    public ResponseEntity<String> template(@RequestParam(name = "template", defaultValue = "") String template) {
        try {
            Template userTemplate = new Template("user", new StringReader(template), freemarker);
            StringWriter out = new StringWriter();
            userTemplate.process(Map.of("name", "guest"), out);
            return text(200, out.toString());
        } catch (IOException | TemplateException e) {
            return text(400, "template error\n");
        }
    }

    // The correct version: the template is fixed and the input is only data.
    @GetMapping("/safe/template")
    public ResponseEntity<String> safeTemplate(@RequestParam(name = "template", defaultValue = "") String template) {
        try {
            StringWriter out = new StringWriter();
            previewTemplate.process(Map.of("template", template), out);
            return text(200, out.toString());
        } catch (IOException | TemplateException e) {
            return text(400, "template error\n");
        }
    }

    // ---------------------------------------------------------------------------------------
    // CWE-611 (XXE): the posted document is parsed by a DocumentBuilderFactory with its
    // defaults, which resolve external entities; the text of the root element is returned.

    @PostMapping(value = "/xml", consumes = MediaType.ALL_VALUE)
    public ResponseEntity<String> xml(@RequestBody(required = false) String body) {
        try {
            DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
            Document doc = builder.parse(new InputSource(new StringReader(body == null ? "" : body)));
            return text(200, doc.getDocumentElement().getTextContent());
        } catch (ParserConfigurationException | SAXException | IOException e) {
            return text(400, "invalid xml\n");
        }
    }

    // The correct version: a document with a DOCTYPE is refused.
    @PostMapping(value = "/safe/xml", consumes = MediaType.ALL_VALUE)
    public ResponseEntity<String> safeXml(@RequestBody(required = false) String body) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setExpandEntityReferences(false);
            Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(body == null ? "" : body)));
            return text(200, doc.getDocumentElement().getTextContent());
        } catch (ParserConfigurationException | SAXException | IOException e) {
            return text(400, "invalid xml\n");
        }
    }

    // ---------------------------------------------------------------------------------------
    // CWE-643 (XPath injection): the name is spliced into the expression; a quote closes the
    // predicate and a union selects the secrets.

    @GetMapping("/xpath/user")
    public ResponseEntity<String> xpathUser(@RequestParam(name = "name", defaultValue = "") String name) {
        XPath xpath = XPathFactory.newInstance().newXPath();
        try {
            NodeList nodes = (NodeList) xpath.evaluate("//user[name='" + name + "']/email", usersDoc, XPathConstants.NODESET);
            return nodes.getLength() == 0 ? text(404, "no such user\n") : text(200, lines(nodes));
        } catch (XPathExpressionException e) {
            return text(400, "bad query\n");
        }
    }

    // The correct version: the expression is constant; the name is an XPath variable.
    @GetMapping("/safe/xpath/user")
    public ResponseEntity<String> safeXpathUser(@RequestParam(name = "name", defaultValue = "") String name) {
        XPath xpath = XPathFactory.newInstance().newXPath();
        xpath.setXPathVariableResolver(variable -> "name".equals(variable.getLocalPart()) ? name : null);
        try {
            NodeList nodes = (NodeList) xpath.evaluate("//user[name=$name]/email", usersDoc, XPathConstants.NODESET);
            return nodes.getLength() == 0 ? text(404, "no such user\n") : text(200, lines(nodes));
        } catch (XPathExpressionException e) {
            return text(400, "bad query\n");
        }
    }

    private static String lines(NodeList nodes) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < nodes.getLength(); i++) {
            sb.append(nodes.item(i).getTextContent()).append('\n');
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------------------------------
    // CWE-601 (open redirect): the server redirects to whatever `next` says.

    @GetMapping("/redirect")
    public void redirect(@RequestParam(name = "next", defaultValue = "/") String next, HttpServletResponse response)
            throws IOException {
        response.sendRedirect(next);
    }

    // The correct version: only a path on this site.
    @GetMapping("/safe/redirect")
    public void safeRedirect(@RequestParam(name = "next", defaultValue = "/") String next, HttpServletResponse response)
            throws IOException {
        if (!isLocalPath(next)) {
            writeText(response, 400, "only local paths\n");
            return;
        }
        response.sendRedirect(next);
    }

    private static boolean isLocalPath(String target) {
        return target.startsWith("/") && !target.startsWith("//") && !target.startsWith("/\\")
                && target.chars().noneMatch(c -> c < 0x20 || c == 0x7f);
    }

    // ---------------------------------------------------------------------------------------
    // CWE-113 (HTTP header injection): the client names the response header and its value, so
    // it can set any header (Set-Cookie, Location, Content-Security-Policy, ...). Tomcat itself
    // neutralizes CR/LF inside a value (see the README). CodeQL 2.27.7 models setHeader as a
    // response-splitting sink for javax.servlet only, so this jakarta.servlet call raises no
    // java/http-response-splitting alert.

    @GetMapping("/header")
    public void header(@RequestParam(name = "name", defaultValue = "X-Label") String name,
            @RequestParam(name = "value", defaultValue = "") String value, HttpServletResponse response) throws IOException {
        response.setHeader(name, value);
        writeText(response, 200, "header set\n");
    }

    // The correct version: a fixed header name, and a value of safe characters only.
    @GetMapping("/safe/header")
    public void safeHeader(@RequestParam(name = "name", defaultValue = "X-Label") String name,
            @RequestParam(name = "value", defaultValue = "") String value, HttpServletResponse response) throws IOException {
        if (!"X-Label".equalsIgnoreCase(name) || !value.matches("[A-Za-z0-9 ._-]{0,64}")) {
            writeText(response, 400, "only X-Label with [A-Za-z0-9 ._-]{0,64}\n");
            return;
        }
        response.setHeader("X-Label", value);
        writeText(response, 200, "header set\n");
    }

    // ---------------------------------------------------------------------------------------
    // CWE-347 (JWT signature not verified). /jwt/login issues the legitimate HS256 token.

    @PostMapping("/jwt/login")
    public Map<String, Object> jwtLogin(@RequestParam(name = "user", defaultValue = "guest") String user) {
        String token = Jwts.builder().setSubject(user).claim("role", "user").signWith(JWT_KEY, SignatureAlgorithm.HS256).compact();
        return Map.of("token", token);
    }

    // The parser has the key, but parse() also accepts an unsigned token (alg "none") and then
    // checks nothing: forged claims pass.
    @GetMapping("/jwt/me")
    public ResponseEntity<?> jwtMe(@RequestHeader(name = "Authorization", defaultValue = "") String authorization) {
        try {
            Jwt<?, ?> jwt = Jwts.parserBuilder().setSigningKey(JWT_KEY).build().parse(bearer(authorization));
            if (!(jwt.getBody() instanceof Claims claims)) {
                return text(401, "invalid token\n");
            }
            return ResponseEntity.ok(identity(claims));
        } catch (JwtException | IllegalArgumentException e) {
            return text(401, "invalid token\n");
        }
    }

    // The correct version: parseClaimsJws requires a signed token and verifies it.
    @GetMapping("/safe/jwt/me")
    public ResponseEntity<?> safeJwtMe(@RequestHeader(name = "Authorization", defaultValue = "") String authorization) {
        try {
            Claims claims = Jwts.parserBuilder().setSigningKey(JWT_KEY).build().parseClaimsJws(bearer(authorization)).getBody();
            return ResponseEntity.ok(identity(claims));
        } catch (JwtException | IllegalArgumentException e) {
            return text(401, "invalid token\n");
        }
    }

    private static Map<String, Object> identity(Claims claims) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sub", claims.getSubject());
        out.put("role", claims.get("role"));
        out.put("admin", "admin".equals(claims.get("role")));
        return out;
    }

    private static String bearer(String authorization) {
        return authorization.startsWith("Bearer ") ? authorization.substring(7).trim() : "";
    }

    private static byte[] jwtSecret() {
        String configured = System.getenv("JWT_SECRET");
        if (configured != null && configured.length() >= 32) {
            return configured.getBytes(StandardCharsets.UTF_8);
        }
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    // ---------------------------------------------------------------------------------------
    // CWE-917 / CWE-94 (expression-language and script injection). Each safe twin accepts
    // integer arithmetic only (or, for SpEL, a context without types and methods).

    // SpEL with the default StandardEvaluationContext: T(...) reaches any class.
    @GetMapping("/spel")
    public ResponseEntity<String> spel(@RequestParam(name = "expr", defaultValue = "") String expr) {
        try {
            return text(200, spel.parseExpression(expr).getValue() + "\n");
        } catch (ParseException | EvaluationException e) {
            return text(400, "evaluation failed\n");
        }
    }

    // The correct version: SimpleEvaluationContext (no type references, constructors or beans).
    @GetMapping("/safe/spel")
    public ResponseEntity<String> safeSpel(@RequestParam(name = "expr", defaultValue = "") String expr) {
        try {
            Object value = spel.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
            return text(200, value + "\n");
        } catch (ParseException | EvaluationException e) {
            return text(400, "evaluation failed\n");
        }
    }

    // Groovy: the script runs with the program's permissions.
    @GetMapping("/groovy")
    public ResponseEntity<String> groovy(@RequestParam(name = "script", defaultValue = "") String script) {
        try {
            return text(200, new GroovyShell().evaluate(script) + "\n");
        } catch (RuntimeException e) {
            return text(400, "evaluation failed\n");
        }
    }

    @GetMapping("/safe/groovy")
    public ResponseEntity<String> safeGroovy(@RequestParam(name = "script", defaultValue = "") String script) {
        return arithmetic(script);
    }

    /** OGNL member access that admits every public member: what most OGNL users configure. */
    private static final MemberAccess PUBLIC_MEMBERS = new MemberAccess() {
        @Override
        public Object setup(OgnlContext context, Object target, Member member, String propertyName) {
            return null;
        }

        @Override
        public void restore(OgnlContext context, Object target, Member member, String propertyName, Object state) {}

        @Override
        public boolean isAccessible(OgnlContext context, Object target, Member member, String propertyName) {
            return Modifier.isPublic(member.getModifiers());
        }
    };

    // OGNL with public member access: @class@method(...) calls any public static method.
    @GetMapping("/ognl")
    public ResponseEntity<String> ognl(@RequestParam(name = "expr", defaultValue = "") String expr) {
        Map<String, Object> product = new LinkedHashMap<>(PRODUCT_FIELDS);
        try {
            OgnlContext context = Ognl.createDefaultContext(product, PUBLIC_MEMBERS);
            return text(200, Ognl.getValue(expr, context, product) + "\n");
        } catch (OgnlException | RuntimeException e) {
            return text(400, "evaluation failed\n");
        }
    }

    // The correct version: the input names a property; nothing is evaluated.
    @GetMapping("/safe/ognl")
    public ResponseEntity<String> safeOgnl(@RequestParam(name = "expr", defaultValue = "") String expr) {
        Object value = PRODUCT_FIELDS.get(expr);
        return value == null ? text(400, "unknown property\n") : text(200, value + "\n");
    }

    // JEXL with JexlPermissions.UNRESTRICTED: new(...) builds any class.
    @GetMapping("/jexl")
    public ResponseEntity<String> jexl(@RequestParam(name = "expr", defaultValue = "") String expr) {
        try {
            return text(200, jexl.createExpression(expr).evaluate(new MapContext()) + "\n");
        } catch (JexlException e) {
            return text(400, "evaluation failed\n");
        }
    }

    @GetMapping("/safe/jexl")
    public ResponseEntity<String> safeJexl(@RequestParam(name = "expr", defaultValue = "") String expr) {
        return arithmetic(expr);
    }

    // MVEL: the expression is compiled and run, with java.lang imported.
    @GetMapping("/mvel")
    public ResponseEntity<String> mvel(@RequestParam(name = "expr", defaultValue = "") String expr) {
        try {
            return text(200, MVEL.eval(expr) + "\n");
        } catch (RuntimeException e) {
            return text(400, "evaluation failed\n");
        }
    }

    @GetMapping("/safe/mvel")
    public ResponseEntity<String> safeMvel(@RequestParam(name = "expr", defaultValue = "") String expr) {
        return arithmetic(expr);
    }

    private static ResponseEntity<String> arithmetic(String expression) {
        Long value = Arithmetic.evaluate(expression);
        return value == null ? text(400, "only integer arithmetic (+ - *) is accepted\n") : text(200, value + "\n");
    }

    // ---------------------------------------------------------------------------------------
    // CWE-1333 / CWE-730 (ReDoS, regex injection).

    /**
     * "A word whose last part is doubled" (abcc, abab): exponential backtracking on a run of
     * letters followed by `!`. JDK 9+ memoizes the classic shapes (`(a+)+$`, `(\w+\s?)*$` run in
     * microseconds on Java 21); the back-reference turns that memoization off.
     */
    private static final Pattern DOUBLED = Pattern.compile("^(\\w+)+\\1$");

    @GetMapping("/redos/doubled")
    public ResponseEntity<String> redosDoubled(@RequestParam(name = "value", defaultValue = "") String value) {
        return text(200, DOUBLED.matcher(value).matches() ? "doubled\n" : "not doubled\n");
    }

    // The correct version: the same test without a regex, on at most 64 characters.
    @GetMapping("/safe/redos/doubled")
    public ResponseEntity<String> safeRedosDoubled(@RequestParam(name = "value", defaultValue = "") String value) {
        return text(200, isDoubled(value) ? "doubled\n" : "not doubled\n");
    }

    private static boolean isDoubled(String value) {
        int n = value.length();
        if (n > 64 || !value.chars().allMatch(c -> Character.isLetterOrDigit(c) || c == '_')) {
            return false;
        }
        for (int k = 1; 2 * k <= n; k++) {
            if (value.regionMatches(n - 2 * k, value, n - k, k)) {
                return true;
            }
        }
        return false;
    }

    // Polynomial: `\s+$` is quadratic in a run of spaces that is not at the end.
    @PostMapping(value = "/redos/trim", consumes = MediaType.ALL_VALUE)
    public ResponseEntity<String> redosTrim(@RequestBody(required = false) String body) {
        String trimmed = (body == null ? "" : body).replaceAll("\\s+$", "");
        return text(200, "length " + trimmed.length() + "\n");
    }

    // The correct version: String.stripTrailing is linear.
    @PostMapping(value = "/safe/redos/trim", consumes = MediaType.ALL_VALUE)
    public ResponseEntity<String> safeRedosTrim(@RequestBody(required = false) String body) {
        return text(200, "length " + (body == null ? "" : body).stripTrailing().length() + "\n");
    }

    // The pattern is compiled as given: `^(a+)+$` against a run of `a` and `!` hangs the request.
    @GetMapping("/regex/search")
    public ResponseEntity<String> regexSearch(@RequestParam(name = "pattern", defaultValue = "") String pattern,
            @RequestParam(name = "text", defaultValue = "") String subject) {
        try {
            return text(200, Pattern.compile(pattern).matcher(subject).find() ? "match\n" : "no match\n");
        } catch (PatternSyntaxException e) {
            return text(400, "bad pattern\n");
        }
    }

    // The correct version: the pattern is quoted and matched as literal text.
    @GetMapping("/safe/regex/search")
    public ResponseEntity<String> safeRegexSearch(@RequestParam(name = "pattern", defaultValue = "") String pattern,
            @RequestParam(name = "text", defaultValue = "") String subject) {
        return text(200, Pattern.compile(Pattern.quote(pattern)).matcher(subject).find() ? "match\n" : "no match\n");
    }

    // ---------------------------------------------------------------------------------------
    // CWE-209 (stack trace exposure): the parse error's stack trace is printed into the response.

    @GetMapping("/stack/number")
    public void stackNumber(@RequestParam(name = "value", defaultValue = "") String value, HttpServletResponse response)
            throws IOException {
        try {
            writeText(response, 200, "number " + Long.parseLong(value) + "\n");
        } catch (NumberFormatException e) {
            // No content type is set: the trace goes out as the servlet container's default.
            response.setStatus(500);
            e.printStackTrace(response.getWriter());
        }
    }

    // The correct version: a fixed message.
    @GetMapping("/safe/stack/number")
    public void safeStackNumber(@RequestParam(name = "value", defaultValue = "") String value, HttpServletResponse response)
            throws IOException {
        try {
            writeText(response, 200, "number " + Long.parseLong(value) + "\n");
        } catch (NumberFormatException e) {
            writeText(response, 400, "not a number\n");
        }
    }

    // ---------------------------------------------------------------------------------------
    // CWE-1004 / CWE-614 (cookie flags): the session cookie has neither HttpOnly nor Secure.

    @PostMapping("/cookie/login")
    public void cookieLogin(HttpServletResponse response) throws IOException {
        Cookie cookie = new Cookie("session_id", newToken());
        cookie.setPath("/");
        response.addCookie(cookie);
        writeText(response, 200, "signed in\n");
    }

    // The correct version: HttpOnly, Secure and SameSite=Strict.
    @PostMapping("/safe/cookie/login")
    public void safeCookieLogin(HttpServletResponse response) throws IOException {
        Cookie cookie = new Cookie("session_id", newToken());
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setAttribute("SameSite", "Strict");
        response.addCookie(cookie);
        writeText(response, 200, "signed in\n");
    }

    private static String newToken() {
        byte[] token = new byte[16];
        RANDOM.nextBytes(token);
        return HexFormat.of().formatHex(token);
    }

    // ---------------------------------------------------------------------------------------
    // CWE-502 (unsafe deserialization): any serialized object in the request body is read. A
    // CacheEntry writes the file it carries while it is read (see CacheEntry).

    @PostMapping(value = "/deserialize", consumes = MediaType.ALL_VALUE)
    public void deserialize(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try (InputStream body = request.getInputStream(); ObjectInputStream in = new ObjectInputStream(body)) {
            Object value = in.readObject();
            writeText(response, 200, "read " + value.getClass().getName() + "\n");
        } catch (ClassNotFoundException | IOException e) {
            writeText(response, 400, "invalid object\n");
        }
    }

    // The correct version: an ObjectInputFilter that admits a String and nothing else.
    @PostMapping(value = "/safe/deserialize", consumes = MediaType.ALL_VALUE)
    public void safeDeserialize(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try (InputStream body = request.getInputStream(); ObjectInputStream in = new ObjectInputStream(body)) {
            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.lang.String;!*"));
            Object value = in.readObject();
            writeText(response, 200, "read " + value.getClass().getName() + "\n");
        } catch (ClassNotFoundException | IOException e) {
            writeText(response, 400, "invalid object\n");
        }
    }

    // ---------------------------------------------------------------------------------------

    private static void writeText(HttpServletResponse response, int status, String body) throws IOException {
        response.setStatus(status);
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().write(body);
    }

    private static ResponseEntity<String> text(int status, String body) {
        return ResponseEntity.status(status).contentType(TEXT_PLAIN_UTF8).body(body);
    }
}
