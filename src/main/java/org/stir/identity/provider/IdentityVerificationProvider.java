package org.stir.identity.provider;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.stir.identity.AssuranceLevel;
import org.stir.identity.evidence.EvidenceKind;

/**
 * Whoever checks an identity. STIR only ever learns a {@link ProviderOutcome}; which engine or company produced it is
 * not visible outside this package. An outcome is evidence for the decision engine, never the decision.
 */
public interface IdentityVerificationProvider {
    enum Kind { INTERNAL, EXTERNAL_PROVIDER, EID, NFC, VIDEO }

    /** What a provider does and what it does with the evidence: the facts needed to judge its risk before using it. */
    record Descriptor(String key, Kind kind, boolean collectsEvidenceInStir, boolean storesEvidence, int retentionDays, boolean supportsDeletion,
            boolean supportsNfc, boolean supportsLiveness, boolean supportsDocumentVerification, boolean supportsFaceMatch, List<AssuranceLevel> assurance) {}

    record Start(UUID verificationId, AssuranceLevel requested) {}
    /** Decrypted pictures in memory. Never log or keep; the caller wipes them. */
    record Evidence(UUID verificationId, String reference, AssuranceLevel requested, String declaredType, String declaredCountry, String challenge,
            Map<EvidenceKind, byte[]> pictures) {
        @Override public String toString() { return "Evidence[" + verificationId + "]"; }
    }

    Descriptor descriptor();
    /** Opens the verification at the provider; returns its opaque reference, or null when there is none. */
    default String startVerification(Start start) { return null; }
    /** The outcome now, or null when the provider will answer later: getResult is then asked. */
    ProviderOutcome processEvidence(Evidence evidence);
    default ProviderOutcome getResult(String reference) { return null; }
    /** Asks the provider to stop and delete what it holds. */
    default void cancel(String reference) {}

    /** The provider could not answer. Says nothing about the person; the verification is retried, never rejected for it. */
    class Unavailable extends RuntimeException {
        public Unavailable(String code) { super(code); }
    }
}
