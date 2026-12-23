package org.stir.identity;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Instance configuration of identity verification (application.yml, stir.identity.*). Off by default. */
@ConfigurationProperties("stir.identity")
public record IdentityProperties(
        @DefaultValue("false") boolean enabled,
        @DefaultValue("osTRIS Identity") String issuer,
        @DefaultValue("") String keyring,
        @DefaultValue Keys keys,
        @DefaultValue("/var/lib/stir/identity-evidence") String evidenceDir,
        @DefaultValue Engine engine,
        @DefaultValue Retention retention,
        @DefaultValue Session session,
        @DefaultValue Upload upload,
        @DefaultValue Decision decision,
        @DefaultValue Simulator simulator) {

    /**
     * KEYRING: a mounted file, for development and small installations. OPENBAO: keys that cannot be exported; the keyring, if
     * there is still one, only reads what it made before. Explicit on purpose: neither is ever a fallback for the other.
     */
    public enum KeyMode { KEYRING, OPENBAO }
    public record Keys(@DefaultValue("KEYRING") KeyMode mode, @DefaultValue OpenBao openbao) {}
    /** Names and places only. The AppRole's RoleID and SecretID are read from their files at each login (stir-doc OPENBAO_KYC_INTEGRATION.md). */
    public record OpenBao(@DefaultValue("") String address, @DefaultValue("") String namespace, @DefaultValue("approle-stir-kyc") String authMount, @DefaultValue("transit-stir-kyc") String mount,
            @DefaultValue("stir-kyc-evidence") String evidenceKey, @DefaultValue("stir-kyc-document-fingerprint") String fingerprintKey,
            @DefaultValue("stir-kyc-credential-signing") String signingKey, @DefaultValue("/run/secrets/openbao_role_id") String roleIdFile,
            @DefaultValue("/run/secrets/openbao_secret_id") String secretIdFile, @DefaultValue("/run/secrets/openbao_ca") String caFile, @DefaultValue("2s") Duration timeout) {}

    public record Engine(@DefaultValue("http://identity-engine:8097") String url, @DefaultValue("") String token, @DefaultValue("60s") Duration timeout) {}

    /**
     * evidence: a picture that is being collected or processed. manualReview: while a person decides. failedEvidence:
     * after a rejection. credentials: how long a verification is valid. endedCredentials, replay, failedFingerprint and
     * erasedFingerprint: how long the non-personal remains are kept. audit: never under a year (the database refuses).
     */
    public record Retention(@DefaultValue("2h") Duration evidence, @DefaultValue("0s") Duration failedEvidence, @DefaultValue("3d") Duration manualReview,
            @DefaultValue("730d") Duration audit, @DefaultValue("365d") Duration credentials, @DefaultValue("730d") Duration endedCredentials,
            @DefaultValue("180d") Duration replay, @DefaultValue("90d") Duration failedFingerprint, @DefaultValue("180d") Duration erasedFingerprint) {
        /** No picture may outlive this, whatever its row says. */
        public Duration longestEvidence() { return evidence.compareTo(manualReview) > 0 ? evidence : manualReview; }
    }

    public record Session(@DefaultValue("20m") Duration duration, @DefaultValue("5m") Duration uploadSlot, @DefaultValue("30m") Duration reviewLock,
            @DefaultValue("10") int maxPerDay, @DefaultValue("4") int highVelocityPerDay) {}

    public record Upload(@DefaultValue("8388608") int maxBytes, @DefaultValue("8000") int maxSide, @DefaultValue("40000000") long maxPixels, @DefaultValue("300") int minSide) {}

    /**
     * Cosine similarity of the SFace model, whose published same-person threshold is 0.363. Above accept: a match;
     * under reject: another person; in between a human looks. thresholdVersion travels with every stored score.
     */
    public record Decision(@DefaultValue("sface-cos-2026.1") String thresholdVersion, @DefaultValue("0.42") double faceAccept, @DefaultValue("0.25") double faceReject,
            @DefaultValue("0.15") double poseDelta, @DefaultValue("3") int maxAttempts) {}

    /** A stand-in for an external provider, for tests and drills only: refused when production checks are on. */
    public record Simulator(@DefaultValue("false") boolean enabled, @DefaultValue("VERIFIED") String outcome) {}
}
