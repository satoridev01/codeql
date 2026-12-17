package com.example.vulnapp;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

/**
 * Every route outside /safe/ carries one vulnerability class. Each /safe/ route is the correct
 * counterpart of one of them (a true negative): the verifier must answer {@code not-reproduced}
 * for it.
 */
@RestController
public class VulnController {

    private static final Path PUBLIC_DIR = Path.of("public");
    private static final MediaType TEXT_PLAIN_UTF8 = new MediaType("text", "plain", StandardCharsets.UTF_8);

    /** Hosts /safe/fetch may reach. */
    private static final Set<String> ALLOWED_FETCH_HOSTS = Set.of("example.com", "www.example.com");

    private final JdbcTemplate jdbc;
    private final RestTemplate rest = new RestTemplate();
    private final HttpClient safeClient = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    public VulnController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/")
    public ResponseEntity<String> index() {
        return text(200, "java-vulnapp: see README.md for the routes\n");
    }

    @GetMapping("/health")
    public ResponseEntity<String> health() {
        return text(200, "ok\n");
    }

    // CWE-22 (read): the name is resolved against the served directory unchecked. A run of
    // ../ climbs out of it, and Path.resolve returns an absolute name as it is.
    @GetMapping("/files")
    public ResponseEntity<String> readFile(@RequestParam(name = "name", defaultValue = "") String name) {
        try {
            return text(200, Files.readString(PUBLIC_DIR.resolve(name)));
        } catch (IOException | InvalidPathException e) {
            return text(404, "not found\n");
        }
    }

    // The correct version: normalize, then require the served directory as the parent.
    @GetMapping("/safe/files")
    public ResponseEntity<String> safeReadFile(@RequestParam(name = "name", defaultValue = "") String name) {
        Path root = PUBLIC_DIR.toAbsolutePath().normalize();
        Path file;
        try {
            file = root.resolve(name).normalize();
        } catch (InvalidPathException e) {
            return text(403, "forbidden\n");
        }
        if (!file.startsWith(root) || file.equals(root)) {
            return text(403, "forbidden\n");
        }
        try {
            return text(200, Files.readString(file));
        } catch (IOException e) {
            return text(404, "not found\n");
        }
    }

    // CWE-78: the host is spliced into a shell command line.
    @GetMapping("/ping")
    public ResponseEntity<String> ping(@RequestParam(name = "host", defaultValue = "") String host)
            throws IOException, InterruptedException {
        Process process = Runtime.getRuntime().exec(new String[] {"sh", "-c", "echo pinging " + host});
        return text(200, output(process));
    }

    // The correct version: the program is run directly, the host is one argument.
    @GetMapping("/safe/ping")
    public ResponseEntity<String> safePing(@RequestParam(name = "host", defaultValue = "") String host)
            throws IOException, InterruptedException {
        Process process = new ProcessBuilder("echo", "pinging", host).start();
        return text(200, output(process));
    }

    private static String output(Process process) throws IOException, InterruptedException {
        process.getOutputStream().close();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String err = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly();
        }
        return out + err;
    }

    // CWE-89: the name is concatenated into the statement.
    @GetMapping("/users")
    public ResponseEntity<String> findUser(@RequestParam(name = "name", defaultValue = "") String name) {
        try {
            List<String> names = jdbc.queryForList(
                    "SELECT name FROM users WHERE name = '" + name + "' ORDER BY id", String.class);
            return text(200, lines(names));
        } catch (DataAccessException e) {
            return text(500, "query failed: " + e.getMostSpecificCause().getMessage() + "\n");
        }
    }

    // The correct version: a bound parameter.
    @GetMapping("/safe/users")
    public ResponseEntity<String> safeFindUser(@RequestParam(name = "name", defaultValue = "") String name) {
        try {
            List<String> names = jdbc.queryForList(
                    "SELECT name FROM users WHERE name = ? ORDER BY id", String.class, name);
            return text(200, lines(names));
        } catch (DataAccessException e) {
            return text(500, "query failed\n");
        }
    }

    private static String lines(List<String> names) {
        StringBuilder sb = new StringBuilder();
        for (String name : names) {
            sb.append(name).append('\n');
        }
        return sb.toString();
    }

    // CWE-918: the server fetches whatever URL it is given and returns the body.
    @GetMapping("/fetch")
    public ResponseEntity<String> fetch(@RequestParam(name = "url", defaultValue = "") String url) {
        try {
            String body = rest.getForObject(url, String.class);
            return text(200, body == null ? "" : body);
        } catch (RestClientException | IllegalArgumentException | IllegalStateException e) {
            // IllegalStateException: a file: URL (RestTemplate needs an HttpURLConnection).
            return text(502, "fetch failed: " + e.getMessage() + "\n");
        }
    }

    // The correct version: only http(s) URLs of allow-listed hosts, redirects included.
    @GetMapping("/safe/fetch")
    public ResponseEntity<String> safeFetch(@RequestParam(name = "url", defaultValue = "") String url)
            throws InterruptedException {
        URI target;
        try {
            target = new URI(url);
        } catch (Exception e) {
            return text(403, "host not allowed\n");
        }
        if (!allowedUrl(target)) {
            return text(403, "host not allowed\n");
        }
        try {
            for (int hop = 0; hop < 5; hop++) {
                HttpRequest request = HttpRequest.newBuilder(target).timeout(Duration.ofSeconds(10)).GET().build();
                HttpResponse<String> resp = safeClient.send(request, HttpResponse.BodyHandlers.ofString());
                var location = resp.headers().firstValue("location");
                if (resp.statusCode() < 300 || resp.statusCode() >= 400 || location.isEmpty()) {
                    return text(200, resp.body());
                }
                target = target.resolve(location.get());
                if (!allowedUrl(target)) {
                    return text(502, "redirect refused\n");
                }
            }
            return text(502, "too many redirects\n");
        } catch (IOException | IllegalArgumentException e) {
            return text(502, "fetch failed\n");
        }
    }

    private static boolean allowedUrl(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        return (scheme.equals("http") || scheme.equals("https")) && ALLOWED_FETCH_HOSTS.contains(host);
    }

    private static ResponseEntity<String> text(int status, String body) {
        return ResponseEntity.status(status).contentType(TEXT_PLAIN_UTF8).body(body);
    }
}
