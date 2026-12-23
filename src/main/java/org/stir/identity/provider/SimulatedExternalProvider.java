package org.stir.identity.provider;

import java.time.*;
import java.util.List;
import java.util.UUID;
import org.stir.identity.AssuranceLevel;
import org.stir.identity.RiskSignal;

/**
 * Stands in for a company that collects the evidence itself (its pictures never reach STIR), so that the provider
 * boundary, a provider outage and a provider breach can be exercised. Never a real verification: it exists only with
 * stir.identity.simulator.enabled, which production checks refuse.
 */
public final class SimulatedExternalProvider implements IdentityVerificationProvider {
    public static final String KEY = "EXTERNAL_SIMULATOR";
    private final String outcome;
    private final Clock clock;
    public SimulatedExternalProvider(String outcome, Clock clock) { this.outcome = outcome; this.clock = clock; }

    @Override public Descriptor descriptor() {
        return new Descriptor(KEY, Kind.EXTERNAL_PROVIDER, false, true, 30, true, false, true, true, true, List.of(AssuranceLevel.IA2, AssuranceLevel.IA3));
    }
    @Override public String startVerification(Start start) { return "sim-" + UUID.randomUUID(); }
    /** Answers later, like a real one: the result is fetched by reference. */
    @Override public ProviderOutcome processEvidence(Evidence e) { return null; }
    @Override public ProviderOutcome getResult(String reference) {
        if ("UNAVAILABLE".equals(outcome)) throw new Unavailable("SIMULATED_OUTAGE");
        Instant now = clock.instant();
        boolean verified = "VERIFIED".equals(outcome);
        var document = new ProviderOutcome.Document("PASSPORT", "ES", LocalDate.ofInstant(now, ZoneOffset.UTC).plusYears(5), true, null, null);
        return new ProviderOutcome(verified ? document : null, null, verified,
            verified ? List.of() : List.of(RiskSignal.blocking(RiskSignal.Code.PROVIDER_REJECTED, KEY)),
            List.of(new ProviderOutcome.Step("EXTRACTION", verified ? "PASSED" : "FAILED", "PROVIDER_ANSWERED", now, now)));
    }
}
