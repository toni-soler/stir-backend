package org.stir.identity.provider;

import static org.stir.identity.RiskSignal.blocking;
import static org.stir.identity.RiskSignal.review;
import static org.stir.identity.evidence.EvidenceKind.*;

import java.time.*;
import java.util.*;
import org.stir.identity.AssuranceLevel;
import org.stir.identity.IdentityProperties;
import org.stir.identity.RiskSignal;
import org.stir.identity.RiskSignal.Code;
import org.stir.identity.evidence.EvidenceKind;

/**
 * STIR's own checks on pictures: the machine-readable zone and its check digits, expiry, the printed number against the
 * coded one, the portrait against the selfie, and a second selfie with the head turned to the side asked for.
 *
 * <p>What it does not do: prove a document genuine (no chip, no security features) or resist a prepared video or mask
 * (the pose is a barrier to replaying one stolen picture, not certified liveness). That is why a community starts with a
 * human confirming every result, and why it can never reach IA4.
 */
public final class InternalIdentityProvider implements IdentityVerificationProvider {
    public static final String KEY = "INTERNAL";
    private final IdentityEngine engine;
    private final IdentityProperties.Decision thresholds;
    private final Clock clock;

    public InternalIdentityProvider(IdentityEngine engine, IdentityProperties.Decision thresholds, Clock clock) {
        this.engine = engine; this.thresholds = thresholds; this.clock = clock;
    }

    @Override public Descriptor descriptor() {
        return new Descriptor(KEY, Kind.INTERNAL, true, false, 0, true, false, true, true, true, List.of(AssuranceLevel.IA2, AssuranceLevel.IA3));
    }

    public static Set<EvidenceKind> required(String documentType, AssuranceLevel requested) {
        var kinds = EnumSet.of(DOCUMENT_FRONT);
        if (!"PASSPORT".equals(documentType)) kinds.add(DOCUMENT_BACK);
        if (requested.atLeast(AssuranceLevel.IA3)) { kinds.add(SELFIE); kinds.add(SELFIE_CHALLENGE); }
        return kinds;
    }

    @Override public ProviderOutcome processEvidence(Evidence e) {
        var signals = new ArrayList<RiskSignal>();
        var steps = new ArrayList<ProviderOutcome.Step>();
        Instant started = clock.instant();
        IdentityEngine.Reading r;
        try { r = engine.analyze(e.pictures()); }
        catch (IdentityEngine.PictureRefused refused) {
            steps.add(new ProviderOutcome.Step("EXTRACTION", "FAILED", refused.getMessage(), started, clock.instant()));
            return new ProviderOutcome(null, null, null, List.of(blocking(Code.DOCUMENT_UNREADABLE, KEY)), steps);
        }
        Instant read = clock.instant();
        LocalDate today = LocalDate.ofInstant(read, ZoneOffset.UTC);
        var mrz = MrzParser.parse(r.mrz(), today).orElse(null);
        steps.add(new ProviderOutcome.Step("EXTRACTION", mrz == null ? "FAILED" : "PASSED", mrz == null ? "MRZ_NOT_READ" : "MRZ_READ", started, read));

        ProviderOutcome.Document document = null;
        if (mrz == null) signals.add(blocking(Code.DOCUMENT_UNREADABLE, KEY));
        else {
            document = new ProviderOutcome.Document(mrz.type(), mrz.country(), mrz.expiry(), !mrz.birth().plusYears(18).isAfter(today), mrz.number(), mrz.nationalId());
            if (mrz.expiry().isBefore(today)) signals.add(blocking(Code.DOCUMENT_EXPIRED, KEY));
            if (!mrz.country().equals(e.declaredCountry())) signals.add(review(Code.COUNTRY_MISMATCH, KEY));
            if (mrz.type().equals("PASSPORT") != "PASSPORT".equals(e.declaredType())) signals.add(review(Code.TYPE_MISMATCH, KEY));
            // The letter of a DNI is often misread in print; the coded one was already checked against its digits.
            boolean printed = r.tokens().stream().anyMatch(t -> t.contains(mrz.number()) || mrz.nationalId() != null && t.contains(mrz.nationalId().substring(0, 8)));
            boolean idMissing = "ES".equals(mrz.country()) && !"RESIDENCE_PERMIT".equals(mrz.type()) && mrz.nationalId() == null;
            if (!printed || idMissing || !mrz.compositeVerified() && mrz.nationalId() == null) signals.add(review(Code.OCR_MISMATCH, KEY));
            steps.add(step("DOCUMENT_CHECKS", signals, read));
        }

        if (!e.requested().atLeast(AssuranceLevel.IA3)) return new ProviderOutcome(document, null, null, signals, steps);
        return faces(r, e.challenge(), document, signals, steps, read);
    }

    private ProviderOutcome faces(IdentityEngine.Reading r, String challenge, ProviderOutcome.Document document, List<RiskSignal> signals,
            List<ProviderOutcome.Step> steps, Instant at) {
        boolean usable = r.documentFaces() > 0 && Integer.valueOf(1).equals(r.selfieFaces()) && Integer.valueOf(1).equals(r.challengeFaces())
            && r.documentSelfie() != null && r.selfieChallenge() != null && r.selfieYaw() != null && r.challengeYaw() != null;
        steps.add(new ProviderOutcome.Step("SELFIE_VALIDATION", usable ? "PASSED" : "FAILED", usable ? "ONE_FACE" : "FACE_NOT_USABLE", at, clock.instant()));
        if (!usable) {
            signals.add(blocking(Code.FACE_NOT_FOUND, KEY));
            return new ProviderOutcome(document, null, null, signals, steps);
        }
        double score = r.documentSelfie();
        List<RiskSignal> match = score < thresholds.faceReject() ? List.of(blocking(Code.FACE_MISMATCH, KEY))
            : score < thresholds.faceAccept() ? List.of(review(Code.FACE_UNCERTAIN, KEY)) : List.of();
        signals.addAll(match);
        steps.add(step("FACE_MATCH", match, at));
        boolean live = live(r, challenge);
        List<RiskSignal> pose = live ? List.of() : List.of(review(Code.LIVENESS_FAILED, KEY));
        signals.addAll(pose);
        steps.add(step("LIVENESS", pose, at));
        return new ProviderOutcome(document, new ProviderOutcome.Face("SFace/" + r.detector(), r.recognizer(), score), live, signals, steps);
    }

    /** The same person in both selfies, and the head turned to the side this session asked for. */
    private boolean live(IdentityEngine.Reading r, String challenge) {
        double turn = r.challengeYaw() - r.selfieYaw();  // positive: towards the person's own left (identity-engine/worker.py)
        return r.selfieChallenge() >= thresholds.faceAccept() && Math.abs(turn) >= thresholds.poseDelta()
            && (turn > 0 ? "TURN_LEFT" : "TURN_RIGHT").equals(challenge);
    }

    private ProviderOutcome.Step step(String name, List<RiskSignal> found, Instant at) {
        boolean blocked = found.stream().anyMatch(s -> s.severity() == RiskSignal.Severity.BLOCKING);
        return new ProviderOutcome.Step(name, found.isEmpty() ? "PASSED" : blocked ? "FAILED" : "INCONCLUSIVE",
            found.isEmpty() ? "OK" : found.getFirst().code().name(), at, clock.instant());
    }
}
