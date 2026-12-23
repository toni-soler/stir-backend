package org.stir.identity.credential;

import java.time.Instant;

/**
 * The only door from identity verification to a ledger, and nothing passes it but digests. STIR ships with none
 * connected: verification never waits for, or depends on, a ledger. An implementation is a Spring bean of this type.
 */
public interface IdentityProofPublisher {
    /**
     * Digests of documents that carry a 256-bit random nonce, so they reveal nothing and cannot be guessed. There is no
     * subject, tenant or free-text field on purpose; the constructor refuses anything that is not a digest.
     */
    record IdentityProof(Event event, String credentialDigest, String verificationDigest, String issuer, int version, Instant timestamp) {
        public enum Event { ISSUED, ENDED }
        public IdentityProof {
            for (String digest : new String[] {credentialDigest, verificationDigest})
                if (digest == null || !digest.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Only SHA-256 digests may leave identity verification");
        }
    }

    void publish(IdentityProof proof);

    IdentityProofPublisher DISABLED = proof -> { };
}
