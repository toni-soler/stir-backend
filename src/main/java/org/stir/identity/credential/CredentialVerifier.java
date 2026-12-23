package org.stir.identity.credential;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import org.stir.identity.AssuranceLevel;
import org.stir.identity.keys.KeyManagementService;

/**
 * Trusts the signature, not the row: a credential written or edited straight in the database, without the signing key,
 * counts for nothing. Revocation is the store's to know; this answers whether the statement itself is genuine and in date.
 */
public final class CredentialVerifier {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final KeyManagementService keys;
    public CredentialVerifier(KeyManagementService keys) { this.keys = keys; }

    public record Verified(AssuranceLevel assurance, Map<String, Object> claims, Instant issuedAt, Instant expiresAt) {}

    public Optional<Verified> verify(String canonicalJson, String signature, int keyVersion, UUID tenant, UUID subject, UUID account, Instant now) {
        if (canonicalJson == null || account == null || !keys.verify(keyVersion, canonicalJson.getBytes(StandardCharsets.UTF_8), signature)) return Optional.empty();
        try {
            Map<String, Object> fields = JSON.readValue(canonicalJson, new TypeReference<>() {});
            Instant issued = Instant.parse((String) fields.get("issuedAt")), expires = Instant.parse((String) fields.get("expiresAt"));
            boolean valid = CredentialIssuer.SCHEMA.equals(fields.get("schema")) && tenant.toString().equals(fields.get("tenant"))
                && subject.toString().equals(fields.get("subject"))
                && CredentialIssuer.holder(tenant, subject, account, String.valueOf(fields.get("nonce"))).equals(fields.get("holder")) && expires.isAfter(now);
            @SuppressWarnings("unchecked") var claims = (Map<String, Object>) fields.get("claims");
            return valid ? Optional.of(new Verified(AssuranceLevel.valueOf((String) fields.get("assurance")), Map.copyOf(claims), issued, expires)) : Optional.empty();
        } catch (Exception malformed) { return Optional.empty(); }
    }
}
