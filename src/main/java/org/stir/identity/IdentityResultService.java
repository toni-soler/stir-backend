package org.stir.identity;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.IdentityVerificationDecisionEngine.Result;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.evidence.EvidenceVault;
import org.stir.identity.keys.KeyManagementService;
import org.stir.identity.provider.IdentityVerificationProvider.Evidence;
import org.stir.identity.provider.ProviderOutcome;
import org.stir.negotiation.CanonicalJson;

/**
 * The database side of processing: claims a submitted verification, and turns a provider's outcome into the little that
 * stays. Each method is one transaction; the slow work between them holds none.
 */
@Transactional
public class IdentityResultService {
    static final String FINGERPRINT = "STIR-IDENTITY-FINGERPRINT-1|";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final IdentityAccess access;
    private final IdentityProviders providers;
    private final IdentityCredentialService credentials;
    private final IdentityVerificationDecisionEngine decisions;
    private final KeyManagementService keys;
    private final EvidenceVault vault;
    private final IdentityProperties properties;

    public IdentityResultService(IdentityAccess access, IdentityProviders providers, IdentityCredentialService credentials, IdentityVerificationDecisionEngine decisions,
            KeyManagementService keys, EvidenceVault vault, IdentityProperties properties) {
        this.access = access; this.providers = providers; this.credentials = credentials; this.decisions = decisions;
        this.keys = keys; this.vault = vault; this.properties = properties;
    }

    public record Claimed(UUID id, UUID subject, String provider, boolean providerEnabled, boolean evidenceExpected, Evidence evidence) {
        @Override public String toString() { return "Claimed[" + id + "]"; }
    }

    /** Takes a verification for processing, or nothing if another worker has it. Pictures come back decrypted, in memory only. */
    public Optional<Claimed> claim(UUID id, Duration stuckAfter) {
        return access.asSystem(() -> {
            var taken = access.db.queryForList("update stir.identity_verification set status='PROCESSING',processing_at=?,attempts=attempts+1 where id=? "
                + "and (status='SUBMITTED' or (status='PROCESSING' and processing_at<=?)) returning subject_id,provider,provider_reference,requested_assurance,declared_type,declared_country,challenge,method",
                access.stamp(), id, Timestamp.from(access.now().minus(stuckAfter)));
            if (taken.isEmpty()) return Optional.empty();
            var v = taken.getFirst();
            var pictures = new EnumMap<EvidenceKind, byte[]>(EvidenceKind.class);
            for (var e : access.db.queryForList("select id,kind,wrapped_key,key_version from stir.identity_evidence where verification_id=? and status in ('UPLOADED','PROCESSING')", id)) {
                var kind = EvidenceKind.valueOf((String) e.get("kind"));
                byte[] picture = vault.read(IdentityAccess.tenant(), (UUID) e.get("id"), kind, (byte[]) e.get("wrapped_key"), (Integer) e.get("key_version"));
                if (picture != null) pictures.put(kind, picture);
            }
            access.db.update("update stir.identity_evidence set status='PROCESSING' where verification_id=? and status='UPLOADED'", id);
            access.audit(Actor.SYSTEM, (UUID) v.get("subject_id"), id, "PROCESSING_STARTED", (String) v.get("provider"));
            return Optional.of(new Claimed(id, (UUID) v.get("subject_id"), (String) v.get("provider"), "ENABLED".equals(providers.state((String) v.get("provider"))), !"EXTERNAL".equals(v.get("method")),
                new Evidence(id, (String) v.get("provider_reference"), AssuranceLevel.valueOf((String) v.get("requested_assurance")), (String) v.get("declared_type"),
                    (String) v.get("declared_country"), (String) v.get("challenge"), pictures)));
        });
    }

    /** The keys could not be used after the pictures were checked: back to where it was, without spending an attempt. */
    public void postpone(Claimed c) {
        access.asSystem(() -> {
            if (access.db.update("update stir.identity_verification set status='SUBMITTED',attempts=greatest(attempts-1,0) where id=? and status='PROCESSING'", c.id()) == 1)
                access.audit(Actor.SYSTEM, c.subject(), c.id(), "KEY_SERVICE_UNAVAILABLE", "WAITING");
        });
    }

    /** The provider did not answer. Tried again later, a few times; then the person is told to try again, never rejected. */
    public boolean providerFailed(Claimed c, String errorCode) {
        return access.asSystem(() -> {
            Instant now = access.now();
            access.step(c.id(), c.subject(), "EXTRACTION", "ERROR", null, errorCode, now, now);
            int attempts = access.db.queryForObject("select attempts from stir.identity_verification where id=?", Integer.class, c.id());
            boolean over = attempts >= properties.decision().maxAttempts() || "EVIDENCE_GONE".equals(errorCode);
            access.db.update("update stir.identity_verification set status=?,outcome_code=?,completed_at=? where id=? and status='PROCESSING'", over ? "FAILED" : "SUBMITTED",
                over ? "TRY_AGAIN" : null, over ? access.stamp() : null, c.id());
            access.audit(Actor.SYSTEM, c.subject(), c.id(), over ? "VERIFICATION_FAILED" : "PROVIDER_UNAVAILABLE", errorCode);
            if (over) { doom(c.id(), "REJECTED", Duration.ZERO); credentials.tell(user(c.subject())); }
            return over;
        });
    }

    /** Decides, and keeps only what is allowed to stay. Returns true when the pictures have no further use. */
    public boolean complete(Claimed c, ProviderOutcome outcome) {
        return access.asSystem(() -> {
            if (!"PROCESSING".equals(access.db.queryForObject("select status from stir.identity_verification where id=? for update", String.class, c.id()))) return true;
            Instant started = access.now();
            for (var s : outcome.steps()) access.step(c.id(), c.subject(), s.step(), s.status(), s.resultCode(), null, s.startedAt(), s.completedAt());
            // What was noticed while collecting (velocity, a replayed or shared file) counts too.
            var signals = new ArrayList<>(access.db.query("select code,severity,source from stir.identity_risk_signal where verification_id=?",
                (rs, i) -> new RiskSignal(RiskSignal.Code.valueOf(rs.getString(1)), RiskSignal.Severity.valueOf(rs.getString(2)), rs.getString(3)), c.id()));
            for (var signal : outcome.signals()) { access.signal(c.id(), c.subject(), signal); signals.add(signal); }
            if (outcome.document() != null && reused(c, outcome.document()) && signals.stream().noneMatch(s -> s.code() == RiskSignal.Code.DOCUMENT_REUSED)) {
                var signal = RiskSignal.review(RiskSignal.Code.DOCUMENT_REUSED, "STIR");
                access.signal(c.id(), c.subject(), signal); signals.add(signal);
            }
            access.step(c.id(), c.subject(), "FRAUD_SIGNALS", signals.isEmpty() ? "PASSED" : "INCONCLUSIVE", signals.isEmpty() ? "NONE" : "SIGNALS_" + signals.size(), null, started, access.now());

            var decision = decisions.decide(c.evidence().requested(), outcome, signals, providers.settings().automaticApproval());
            access.step(c.id(), c.subject(), "DECISION", decision.result() == Result.VERIFIED ? "PASSED" : decision.result() == Result.REVIEW ? "INCONCLUSIVE" : "FAILED",
                decision.result().name(), null, started, access.now());
            access.audit(Actor.SYSTEM, c.subject(), c.id(), "RESULT_PRODUCED", decision.result().name());
            attributes(c, outcome);
            if (outcome.document() != null) fingerprint(c, outcome.document(), decision.result() == Result.REJECTED ? properties.retention().failedFingerprint() : null);
            switch (decision.result()) {
                case REVIEW -> {
                    access.db.update("update stir.identity_verification set status='PENDING_REVIEW',outcome_code='IN_REVIEW' where id=?", c.id());
                    access.db.update("update stir.identity_evidence set retain_until=? where verification_id=? and status='PROCESSING'",
                        Timestamp.from(access.now().plus(properties.retention().manualReview())), c.id());
                }
                case VERIFIED -> verified(Actor.SYSTEM, c.id(), decision.assurance());
                case REJECTED -> rejected(Actor.SYSTEM, c.id(), decision.outcomeCode());
            }
            credentials.tell(user(c.subject()));
            return decision.result() != Result.REVIEW;
        });
    }

    /** Country, kind of document and whether the person is an adult: the only attributes that survive the pictures. */
    private void attributes(Claimed c, ProviderOutcome outcome) {
        var document = outcome.document();
        var face = outcome.face();
        Instant expires = null;
        String claims = null;
        if (document != null) {
            Instant validity = access.now().plus(properties.retention().credentials()), documentEnds = document.expiresOn().atStartOfDay(ZoneOffset.UTC).toInstant();
            expires = documentEnds.isBefore(validity) ? documentEnds : validity;
            var fields = new TreeMap<String, Object>(Map.of("identityVerified", true));
            if (document.ageOver18() != null) fields.put("ageOver18", document.ageOver18());
            try { claims = JSON.writeValueAsString(fields); } catch (JsonProcessingException e) { throw new IllegalStateException(e); }
        }
        access.db.update("update stir.identity_verification set document_type=?,document_country=?,claims_json=?,result_expires_at=?,face_algorithm=?,face_model_version=?,face_threshold_version=?,"
                + "face_score=? where id=?", document == null ? null : document.type(), document == null ? null : document.country(), claims, expires == null ? null : Timestamp.from(expires),
            face == null ? null : face.algorithm(), face == null ? null : face.modelVersion(), face == null ? null : properties.decision().thresholdVersion(), face == null ? null : face.score(), c.id());
    }

    /** Called with the row in PROCESSING or PENDING_REVIEW, by the pipeline or by a reviewer. */
    public void verified(Actor actor, UUID id, AssuranceLevel level) {
        var v = access.db.queryForMap("select subject_id,provider,method,claims_json,result_expires_at from stir.identity_verification where id=?", id);
        if ("COMPROMISED".equals(providers.state((String) v.get("provider"))))
            throw IdentityErrors.of(org.springframework.http.HttpStatus.CONFLICT, "IDENTITY_REVIEW_IMPOSSIBLE", "its provider is marked as compromised");
        Instant expires = IdentityAccess.instant(v.get("result_expires_at"));
        if (expires == null || !expires.isAfter(access.now())) throw IdentityErrors.of(org.springframework.http.HttpStatus.CONFLICT, "IDENTITY_REVIEW_IMPOSSIBLE", "the document is no longer valid");
        UUID subject = (UUID) v.get("subject_id");
        String digest = finish(id, "VERIFIED", "VERIFIED", level);
        Map<String, Object> claims;
        try { claims = JSON.readValue((String) v.get("claims_json"), new com.fasterxml.jackson.core.type.TypeReference<>() {}); } catch (Exception e) { throw new IllegalStateException(e); }
        Instant started = access.now();
        credentials.issue(actor, subject, id, (String) v.get("provider"), level, claims, (String) v.get("method"), expires, digest);
        access.step(id, subject, "CREDENTIAL", "PASSED", level.name(), null, started, access.now());
        doom(id, "VERIFIED", Duration.ZERO);
    }
    public void rejected(Actor actor, UUID id, String outcomeCode) {
        finish(id, "REJECTED", outcomeCode, null);
        access.db.update("update stir.identity_verification set claims_json=null where id=?", id);
        doom(id, "REJECTED", properties.retention().failedEvidence());
    }
    private String finish(UUID id, String status, String code, AssuranceLevel level) {
        var v = access.db.queryForMap("select subject_id,provider,method,face_threshold_version from stir.identity_verification where id=?", id);
        var result = new LinkedHashMap<String, Object>();
        result.put("schema", "STIR-IDENTITY-RESULT-1"); result.put("verificationId", id.toString()); result.put("subject", v.get("subject_id").toString());
        result.put("status", status); result.put("assurance", level == null ? null : level.name()); result.put("provider", v.get("provider")); result.put("method", v.get("method"));
        result.put("thresholdVersion", v.get("face_threshold_version")); result.put("completedAt", access.now().toString()); result.put("nonce", UUID.randomUUID() + "-" + UUID.randomUUID());
        String digest = CanonicalJson.sha256Hex(CanonicalJson.canonicalBytes(result));
        access.db.update("update stir.identity_verification set status=?,outcome_code=?,assurance_level=?,completed_at=?,result_digest=? where id=?", status, code, level == null ? null : level.name(),
            access.stamp(), digest, id);
        return digest;
    }
    /** Marks the pictures for destruction in the same transaction as the result, so an interruption cannot save them. */
    private void doom(UUID id, String result, Duration after) {
        access.db.update("update stir.identity_evidence set status=?,retain_until=? where verification_id=? and status<>'PURGED'", after.isZero() ? "PURGE_PENDING" : result,
            Timestamp.from(access.now().plus(after)), id);
    }

    // --- fingerprints ---
    private static List<String[]> identifiers(ProviderOutcome.Document d) {
        var out = new ArrayList<String[]>();
        if (d.number() != null) out.add(new String[] {"DOCUMENT", d.country() + "|" + (d.type().equals("PASSPORT") ? "PASSPORT" : "CARD") + "|" + d.number()});
        // The personal number survives a renewal and is the same on a card and a passport.
        if (d.nationalId() != null) out.add(new String[] {"NATIONAL_ID", d.country() + "|" + d.nationalId()});
        return out;
    }
    private static String purpose(String kind) { return FINGERPRINT + IdentityAccess.tenant() + "|" + kind; }

    /** Against every key version still in the keyring, so rotating the key does not blind the check. */
    private boolean reused(Claimed c, ProviderOutcome.Document d) {
        access.lock("fingerprints");
        for (String[] identifier : identifiers(d)) for (int version : keys.macVersions())
            if (!access.db.queryForList("select 1 from stir.identity_document_fingerprint where tenant_id=? and mac=? and subject_id<>? limit 1", IdentityAccess.tenant(),
                    keys.mac(version, purpose(identifier[0]), identifier[1].getBytes(StandardCharsets.UTF_8)), c.subject()).isEmpty()) return true;
        return false;
    }
    private void fingerprint(Claimed c, ProviderOutcome.Document d, Duration retain) {
        for (String[] identifier : identifiers(d)) {
            var tag = keys.mac(purpose(identifier[0]), identifier[1].getBytes(StandardCharsets.UTF_8));
            access.db.update("insert into stir.identity_document_fingerprint(id,tenant_id,subject_id,verification_id,kind,mac,fingerprint_version,created_at,retain_until) values (?,?,?,?,?,?,?,?,?) "
                    + "on conflict do nothing", UUID.randomUUID(), IdentityAccess.tenant(), c.subject(), c.id(), identifier[0], tag.value(), tag.version(), access.stamp(),
                retain == null ? null : Timestamp.from(access.now().plus(retain)));
        }
    }
    public void shortenFingerprints(UUID verification) {
        access.db.update("update stir.identity_document_fingerprint set retain_until=? where verification_id=? and retain_until is null",
            Timestamp.from(access.now().plus(properties.retention().failedFingerprint())), verification);
    }
    private UUID user(UUID subject) {
        return access.db.queryForList("select user_id from stir.identity_subject where id=? and user_id is not null", UUID.class, subject).stream().findFirst().orElse(null);
    }
}
