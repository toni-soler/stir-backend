package org.stir.identity.credential;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.stir.identity.AssuranceLevel;

/**
 * The lasting result of a verification: a signed statement about an opaque subject. The fields map one to one onto a
 * W3C Verifiable Credential (issuer, credentialSubject, validFrom, validUntil, proof), so an export can be added without
 * changing what is stored. {@code canonicalJson} is RFC 8785 and is exactly what was signed.
 */
public record IdentityCredential(UUID id, UUID tenant, UUID subject, AssuranceLevel assurance, Map<String, Object> claims, String verificationMethod,
        int credentialVersion, Instant issuedAt, Instant expiresAt, String canonicalJson, String digest, String signature, int signingKeyVersion) {}
