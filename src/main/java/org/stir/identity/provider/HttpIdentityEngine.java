package org.stir.identity.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.*;
import org.stir.identity.IdentityProperties;
import org.stir.identity.evidence.EvidenceKind;

/** The address is configuration, never input; redirects are not followed; an error body is never logged or relayed. */
public final class HttpIdentityEngine implements IdentityEngine {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Map<EvidenceKind, String> FIELDS = Map.of(EvidenceKind.DOCUMENT_FRONT, "front", EvidenceKind.DOCUMENT_BACK, "back",
        EvidenceKind.SELFIE, "selfie", EvidenceKind.SELFIE_CHALLENGE, "challenge");
    private final IdentityProperties.Engine config;
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(3))
        .followRedirects(HttpClient.Redirect.NEVER).build();

    public HttpIdentityEngine(IdentityProperties.Engine config) { this.config = config; }

    private JsonNode call(String path, Map<String, String> pictures) {
        HttpResponse<byte[]> response;
        try {
            var request = HttpRequest.newBuilder(URI.create(config.url() + path)).timeout(config.timeout()).header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + config.token()).POST(HttpRequest.BodyPublishers.ofByteArray(JSON.writeValueAsBytes(pictures))).build();
            response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IdentityVerificationProvider.Unavailable("ENGINE_INTERRUPTED");
        } catch (Exception e) { throw new IdentityVerificationProvider.Unavailable("ENGINE_UNREACHABLE"); }
        JsonNode body;
        try { body = JSON.readTree(response.body()); }
        catch (Exception e) { throw new IdentityVerificationProvider.Unavailable("ENGINE_ANSWER_INVALID"); }
        String code = body.path("code").asText("");
        if (response.statusCode() == 422 && Set.of("IMAGE_UNREADABLE", "IMAGE_TOO_SMALL").contains(code)) throw new PictureRefused(code);
        if (response.statusCode() != 200 || !body.path("ok").asBoolean()) throw new IdentityVerificationProvider.Unavailable("ENGINE_REFUSED");
        return body;
    }
    private static String b64(byte[] picture) { return Base64.getEncoder().encodeToString(picture); }

    @Override public byte[] sanitize(byte[] picture) {
        try { return Base64.getDecoder().decode(call("/v1/sanitize", Map.of("image", b64(picture))).path("image").asText()); }
        catch (IllegalArgumentException e) { throw new IdentityVerificationProvider.Unavailable("ENGINE_ANSWER_INVALID"); }
    }

    @Override public Reading analyze(Map<EvidenceKind, byte[]> pictures) {
        var body = new HashMap<String, String>();
        pictures.forEach((kind, picture) -> body.put(FIELDS.get(kind), b64(picture)));
        JsonNode r = call("/v1/analyze", body), document = r.path("document");
        // Read field by field with bounds: the answer comes from a process that handled hostile input.
        var mrz = new ArrayList<List<String>>();
        for (JsonNode lines : document.path("mrz")) if (mrz.size() < 12) mrz.add(texts(lines, 8, 60, "[A-Z0-9<]+"));
        return new Reading(document.path("faces").asInt(), mrz, texts(document.path("tokens"), 200, 14, "[A-Z0-9]+"),
            integer(r.path("selfie").path("faces")), number(r.path("selfie").path("yaw")), integer(r.path("challenge").path("faces")),
            number(r.path("challenge").path("yaw")), number(r.path("documentSelfie")), number(r.path("selfieChallenge")),
            label(r.path("detector")), label(r.path("recognizer")));
    }
    private static List<String> texts(JsonNode node, int count, int length, String pattern) {
        var out = new ArrayList<String>();
        for (JsonNode item : node)
            if (out.size() < count && item.isTextual() && item.asText().length() <= length && item.asText().matches(pattern)) out.add(item.asText());
        return out;
    }
    private static Integer integer(JsonNode n) { return n.isInt() ? n.asInt() : null; }
    private static Double number(JsonNode n) { return n.isNumber() && Math.abs(n.asDouble()) <= 10 ? n.asDouble() : null; }
    private static String label(JsonNode n) { return n.asText("").matches("[a-z0-9.-]{1,40}") ? n.asText() : "unknown"; }

    @Override public Map<String, Object> versions() {
        try {
            var response = http.send(HttpRequest.newBuilder(URI.create(config.url() + "/health")).timeout(Duration.ofSeconds(3)).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray());
            JsonNode body = JSON.readTree(response.body());
            return response.statusCode() != 200 ? null : Map.of("engine", label(body.path("engine")), "detector", label(body.path("detector")),
                "recognizer", label(body.path("recognizer")), "ocr", label(body.path("ocr")));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) { return null; }
    }
}
