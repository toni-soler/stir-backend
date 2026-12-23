package org.stir.identity;

import java.util.List;
import org.stir.identity.RiskSignal.Code;
import org.stir.identity.RiskSignal.Severity;
import org.stir.identity.provider.ProviderOutcome;

/**
 * The one place where findings become a decision. In order: anything blocking rejects; anything worth a look, or a
 * community that wants a person to confirm every result, goes to a reviewer; the rest is verified at the level asked
 * for. The level never exceeds what the findings support, whatever was requested.
 */
public final class IdentityVerificationDecisionEngine {
    public enum Result { VERIFIED, REVIEW, REJECTED }
    /** outcomeCode is what the person is told; it never names an anti-fraud signal. */
    public record Decision(Result result, AssuranceLevel assurance, String outcomeCode) {}

    public Decision decide(AssuranceLevel requested, ProviderOutcome outcome, List<RiskSignal> signals, boolean automaticApproval) {
        var blocking = signals.stream().filter(s -> s.severity() == Severity.BLOCKING).map(RiskSignal::code).toList();
        if (!blocking.isEmpty() || outcome.document() == null) return new Decision(Result.REJECTED, null, publicReason(blocking));
        boolean toReview = !automaticApproval || !supported(outcome).atLeast(requested) || signals.stream().anyMatch(s -> s.severity() == Severity.REVIEW);
        return toReview ? new Decision(Result.REVIEW, null, "IN_REVIEW") : new Decision(Result.VERIFIED, requested, "VERIFIED");
    }

    /** Document alone: IA2. Document, matching face and live pose: IA3. IA4 needs a provider built for it. */
    static AssuranceLevel supported(ProviderOutcome outcome) {
        if (outcome.document() == null) return AssuranceLevel.IA0;
        return Boolean.TRUE.equals(outcome.livenessPassed()) ? AssuranceLevel.IA3 : AssuranceLevel.IA2;
    }

    /** Only what the person can fix by taking better pictures or using another document is said plainly. */
    private static String publicReason(List<Code> blocking) {
        if (blocking.contains(Code.DOCUMENT_EXPIRED)) return "DOCUMENT_EXPIRED";
        if (blocking.contains(Code.DOCUMENT_UNREADABLE)) return "DOCUMENT_UNREADABLE";
        if (blocking.contains(Code.FACE_NOT_FOUND)) return "FACE_NOT_VISIBLE";
        return "NOT_CONFIRMED";
    }
}
