package org.stir.identity.credential;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.stir.identity.AssuranceLevel;
import org.stir.identity.keys.KeyManagementService;
import org.stir.negotiation.CanonicalJson;

/** Signs identity credentials. The random nonce makes the digest useless for guessing what was signed. */
public final class CredentialIssuer {
    public static final String SCHEMA = "STIR-IDENTITY-CREDENTIAL-1";
    public static final int VERSION = 1;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final KeyManagementService keys;
    private final String issuer;
    public CredentialIssuer(KeyManagementService keys, String issuer) { this.keys = keys; this.issuer = issuer; }

    public String issuer() { return issuer; }

    public IdentityCredential issue(UUID tenant, UUID subject, AssuranceLevel assurance, Map<String, Object> claims, String method, Instant issued, Instant expires) {
        UUID id = UUID.randomUUID();
        Instant from = issued.truncatedTo(ChronoUnit.SECONDS), until = expires.truncatedTo(ChronoUnit.SECONDS);
        byte[] nonce = new byte[32]; RANDOM.nextBytes(nonce);
        var fields = new LinkedHashMap<String, Object>();
        fields.put("schema", SCHEMA); fields.put("credentialId", id.toString()); fields.put("issuer", issuer); fields.put("tenant", tenant.toString());
        fields.put("subject", subject.toString()); fields.put("assurance", assurance.name()); fields.put("claims", claims); fields.put("verificationMethod", method);
        fields.put("issuedAt", from.toString()); fields.put("expiresAt", until.toString()); fields.put("credentialVersion", VERSION);
        fields.put("nonce", Base64.getUrlEncoder().withoutPadding().encodeToString(nonce));
        byte[] canonical = CanonicalJson.canonicalBytes(fields);
        var signature = keys.sign(canonical);
        return new IdentityCredential(id, tenant, subject, assurance, claims, method, VERSION, from, until, new String(canonical, StandardCharsets.UTF_8),
            CanonicalJson.sha256Hex(canonical), signature.value(), signature.version());
    }
}
