package org.stir.identity.keys;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import javax.net.ssl.*;

/**
 * The few calls STIR makes to OpenBao: an AppRole login for a short token kept only in memory, and requests to one mount.
 * TLS always, against the CA given and the host name asked for; there is no way to turn that off. One retry, short timeouts
 * and a circuit breaker, so a service that is down is asked again now and then instead of by everybody at once. What OpenBao
 * answers when it refuses is never logged or relayed.
 */
final class OpenBaoClient {
    record Config(String address, String authMount, String namespace, Path roleId, Path secretId, Path ca, Duration timeout) {}

    /** The request itself was refused (a ciphertext that does not open, a version no longer allowed): asking again is useless. */
    static final class Refused extends IllegalStateException {
        Refused() { super("The key service refused the operation"); }
    }

    static final int FAILURES_TO_OPEN = 3;
    static final Duration FIRST_PAUSE = Duration.ofSeconds(5), LONGEST_PAUSE = Duration.ofMinutes(1);
    private static final Duration FRESH = Duration.ofSeconds(20);
    private static final ObjectMapper JSON = new ObjectMapper();
    private record Token(String value, long obtained, long renewAt) {}

    private final Config config;
    private final MeterRegistry meters;
    private final HttpClient http;
    private Token token;                    // guarded by this
    private int failures;                   // guarded by this
    private long closedUntil;               // guarded by this; System.nanoTime
    private boolean open;                   // guarded by this
    private volatile String state = "UNKNOWN";

    OpenBaoClient(Config config, MeterRegistry meters) {
        this.config = config; this.meters = meters;
        URI address;
        try { address = URI.create(config.address()); } catch (IllegalArgumentException e) { address = URI.create(""); }
        if (!"https".equals(address.getScheme()) || address.getHost() == null || address.getUserInfo() != null)
            throw new IllegalStateException("stir.identity.keys.openbao.address must be an https:// address");
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(config.timeout()).followRedirects(HttpClient.Redirect.NEVER).sslContext(tls(config.ca())).build();
        meters.gauge("stir.identity.keyservice.open", this, c -> c.paused() ? 1 : 0);
    }

    /** Trusts the given CA and nothing else, or the platform's authorities when none is given. */
    private static SSLContext tls(Path ca) {
        try {
            var context = SSLContext.getInstance("TLS");
            TrustManager[] trust = null;
            if (ca != null) {
                var store = KeyStore.getInstance(KeyStore.getDefaultType());
                store.load(null, null);
                int n = 0;
                for (var certificate : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(Files.readAllBytes(ca)))) store.setCertificateEntry("ca" + n++, certificate);
                if (n == 0) throw new IOException("empty");
                var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init(store);
                trust = factory.getTrustManagers();
            }
            context.init(null, trust, null);
            return context;
        } catch (Exception e) { throw new IllegalStateException("The OpenBao CA certificate cannot be read (secret openbao_ca)"); }
    }

    /** What the last answer was, for the dashboard: UP, or why not. */
    String state() { return state; }
    synchronized boolean failing() { return failures > 0; }
    synchronized boolean paused() { return open && System.nanoTime() - closedUntil < 0; }

    JsonNode get(String operation, String path) { return call(operation, "GET", path, null); }
    JsonNode post(String operation, String path, Map<String, ?> body) { return call(operation, "POST", path, body); }

    private JsonNode call(String operation, String method, String path, Map<String, ?> body) {
        long started = System.nanoTime();
        String outcome = "ok";
        try {
            pass();
            JsonNode answer = authenticated(method, path, body);
            succeeded();
            return answer;
        } catch (KeyServiceUnavailable e) { outcome = e.code(); throw e; }
        catch (Refused e) { outcome = "REFUSED"; succeeded(); throw e; }
        finally { meters.timer("stir.identity.keyservice", "operation", operation, "outcome", outcome).record(Duration.ofNanos(System.nanoTime() - started)); }
    }

    private JsonNode authenticated(String method, String path, Map<String, ?> body) {
        Token used = login(null);
        try { return send(method, path, body, used.value()); }
        catch (Denied denied) {
            // A token revoked before its time looks the same as a policy that forbids: one new login tells them apart, unless this one is new.
            if (System.nanoTime() - used.obtained() < FRESH.toNanos()) throw denied();
            try { return send(method, path, body, login(used).value()); } catch (Denied again) { throw denied(); }
        }
    }
    /** Not a failure of the service: the breaker stays closed, so forbidding one operation does not stop the others. */
    private KeyServiceUnavailable denied() { state = "DENIED"; return new KeyServiceUnavailable("KEY_SERVICE_DENIED"); }

    /** A token for a fraction of its life; then a new login. There is no permission to renew because none is needed. */
    private synchronized Token login(Token rejected) {
        if (token != null && token != rejected && System.nanoTime() - token.renewAt() < 0) return token;
        token = null;
        JsonNode auth;
        try { auth = send("POST", "auth/" + config.authMount() + "/login", Map.of("role_id", secret(config.roleId()), "secret_id", secret(config.secretId())), null).path("auth"); }
        catch (Denied | Refused wrong) { throw failed("KEY_SERVICE_LOGIN_REFUSED"); }
        String value = auth.path("client_token").asText("");
        if (value.isEmpty()) throw failed("KEY_SERVICE_LOGIN_REFUSED");
        long now = System.nanoTime();
        return token = new Token(value, now, now + Duration.ofSeconds(Math.max(auth.path("lease_duration").asLong(), 1)).toNanos() * 2 / 3);
    }
    /** Read at every login, so a new SecretID needs no restart. */
    private String secret(Path file) {
        try { return Files.readString(file).strip(); } catch (IOException e) { throw failed("KEY_SERVICE_NOT_CONFIGURED"); }
    }

    private static final class Denied extends RuntimeException { Denied() { super(null, null, false, false); } }

    private JsonNode send(String method, String path, Map<String, ?> body, String token) {
        HttpResponse<byte[]> response = null;
        for (int attempt = 1; response == null; attempt++) {
            try {
                var request = HttpRequest.newBuilder(URI.create(config.address() + "/v1/" + path)).timeout(config.timeout()).header("X-Vault-Request", "true")
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(body)));
                if (token != null) request.header("X-Vault-Token", token);
                if (!config.namespace().isBlank()) request.header("X-Vault-Namespace", config.namespace());
                response = http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
                if (response.statusCode() == 429 && attempt == 1) { response = null; Thread.sleep(1000 + ThreadLocalRandom.current().nextInt(250)); }
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw failed("KEY_SERVICE_INTERRUPTED"); }
            catch (SSLException e) { throw failed("KEY_SERVICE_TLS"); }  // never retried, never worked around
            catch (HttpTimeoutException e) { throw failed("KEY_SERVICE_TIMEOUT"); }  // waiting twice would only hold the caller longer
            catch (IOException e) {
                if (attempt == 2) throw failed("KEY_SERVICE_UNREACHABLE");
                try { Thread.sleep(100 + ThreadLocalRandom.current().nextInt(150)); } catch (InterruptedException i) { Thread.currentThread().interrupt(); throw failed("KEY_SERVICE_INTERRUPTED"); }
            }
        }
        int status = response.statusCode();
        if (status == 403) throw new Denied();
        if (status == 400) throw new Refused();
        if (status == 404) throw failed("KEY_SERVICE_NOT_CONFIGURED");
        if (status == 429) throw failed("KEY_SERVICE_BUSY");
        if (status == 503) throw failed("KEY_SERVICE_SEALED");
        if (status != 200) throw failed("KEY_SERVICE_ERROR");
        try { return JSON.readTree(response.body()); } catch (IOException e) { throw failed("KEY_SERVICE_ERROR"); }
    }

    // --- circuit breaker ---
    /** While open, one caller per pause goes through to look. */
    private synchronized void pass() {
        if (!open) return;
        if (System.nanoTime() - closedUntil < 0) throw new KeyServiceUnavailable("KEY_SERVICE_PAUSED");
        closedUntil = System.nanoTime() + pause();
    }
    private long pause() {
        long nanos = FIRST_PAUSE.toNanos() << Math.min(Math.max(failures - FAILURES_TO_OPEN, 0), 6);
        return Math.min(nanos, LONGEST_PAUSE.toNanos()) * ThreadLocalRandom.current().nextInt(80, 121) / 100;
    }
    private synchronized void succeeded() { failures = 0; open = false; state = "UP"; }
    private synchronized KeyServiceUnavailable failed(String code) {
        failures++; state = code;
        if (failures >= FAILURES_TO_OPEN) { open = true; closedUntil = System.nanoTime() + pause(); }
        return new KeyServiceUnavailable(code);
    }
}
