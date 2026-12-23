package org.stir.identity.provider;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.stir.identity.RiskSignal;

/**
 * What a provider found, normalised. {@code document} holds personal data in memory only for as long as the fingerprint
 * and the claims are derived; its toString says nothing, so a stray log line cannot print it.
 */
public record ProviderOutcome(Document document, Face face, Boolean livenessPassed, List<RiskSignal> signals, List<Step> steps) {

    public record Document(String type, String country, LocalDate expiresOn, Boolean ageOver18, String number, String nationalId) {
        @Override public String toString() { return "Document[" + type + "," + country + "]"; }
    }
    public record Face(String algorithm, String modelVersion, Double score) {}
    public record Step(String step, String status, String resultCode, Instant startedAt, Instant completedAt) {}
}
