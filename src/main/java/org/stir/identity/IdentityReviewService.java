package org.stir.identity;

import static org.springframework.http.HttpStatus.*;
import static org.stir.identity.IdentityAccess.Role.KYC_REVIEWER;

import es.idynamicsax.idax.security.CurrentUser;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.evidence.EvidenceVault;
import org.stir.identity.provider.InternalIdentityProvider;

/**
 * A person decides what the checks could not, or confirms what they found. A reviewer sees pictures only of the
 * verification they took and only until they decide: the database enforces it (V31), and every look is recorded. Nobody
 * reviews themselves. Reasons are codes, not text, so nothing personal can be typed into a record that stays.
 */
@Transactional
public class IdentityReviewService {
    static final Set<String> APPROVE = Set.of("DOCUMENT_AND_PERSON_CHECKED", "RETURNING_PERSON");
    static final Set<String> REJECT = Set.of("DOCUMENT_NOT_ACCEPTABLE", "PERSON_DOES_NOT_MATCH", "PICTURES_NOT_USABLE", "SUSPECTED_MISUSE");
    private final IdentityAccess access;
    private final IdentityProviders providers;
    private final IdentityResultService results;
    private final IdentityCredentialService credentials;
    private final IdentityPurgeService purge;
    private final EvidenceVault vault;
    private final IdentityProperties properties;

    public IdentityReviewService(IdentityAccess access, IdentityProviders providers, IdentityResultService results, IdentityCredentialService credentials, IdentityPurgeService purge, EvidenceVault vault,
            IdentityProperties properties) {
        this.access = access; this.providers = providers; this.results = results; this.credentials = credentials; this.purge = purge; this.vault = vault; this.properties = properties;
    }

    public record Pending(UUID id, Instant createdAt, Instant expiresAt, String documentType, String documentCountry, AssuranceLevel requested, List<String> signals,
            boolean takenByYou, boolean takenByOther) {}
    public record Step(String step, String status, String resultCode) {}
    public record Picture(UUID id, EvidenceKind kind) {}
    public record Review(Pending verification, String declaredType, String declaredCountry, Double faceScore, String thresholdVersion, List<Step> steps, List<Picture> pictures) {}
    public record DecisionRequest(String decision, String reason, AssuranceLevel assurance) {}

    private static final Set<IdentityAccess.Role> ALLOWED = Set.of(KYC_REVIEWER);

    /** Whether a take is still good: an unfinished review is given back after a while. */
    private Timestamp lockLimit() { return Timestamp.from(access.now().minus(properties.session().reviewLock())); }

    /** A review is over when its pictures should be, not when the next sweep gets to it. */
    private Timestamp deadline() { return Timestamp.from(access.now().minus(properties.retention().manualReview())); }

    public List<Pending> queue(CurrentUser user) {
        return access.asOperator(user, ALLOWED, actor -> pending(actor.userId(), null));
    }
    private List<Pending> pending(UUID reviewer, UUID id) {
        return access.db.query("select v.id,v.created_at,v.processing_at,v.document_type,v.document_country,v.requested_assurance,v.reviewer_user_id,v.review_taken_at,"
                + "array(select distinct r.code from stir.identity_risk_signal r where r.verification_id=v.id order by r.code) as signals from stir.identity_verification v "
                + "join stir.identity_subject s on s.id=v.subject_id where v.tenant_id=? and v.status='PENDING_REVIEW' and s.user_id is distinct from ?"
                + (id == null ? "" : " and v.id=?") + " and v.processing_at>? order by v.created_at limit 200",
            (rs, i) -> {
                UUID holder = rs.getObject("reviewer_user_id", UUID.class);
                boolean held = holder != null && rs.getTimestamp("review_taken_at").after(lockLimit());
                return new Pending(rs.getObject("id", UUID.class), rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("processing_at").toInstant().plus(properties.retention().manualReview()),
                    rs.getString("document_type"), rs.getString("document_country"), AssuranceLevel.valueOf(rs.getString("requested_assurance")),
                    List.of((String[]) rs.getArray("signals").getArray()), held && holder.equals(reviewer), held && !holder.equals(reviewer));
            }, id == null ? new Object[] {IdentityAccess.tenant(), reviewer, deadline()} : new Object[] {IdentityAccess.tenant(), reviewer, id, deadline()});
    }

    public Review take(CurrentUser user, UUID id) {
        return access.asOperator(user, ALLOWED, actor -> {
            if (pending(actor.userId(), id).isEmpty()) throw IdentityErrors.notFound();
            int taken = access.db.update("update stir.identity_verification set reviewer_user_id=?,review_taken_at=? where id=? and status='PENDING_REVIEW' "
                + "and (reviewer_user_id is null or reviewer_user_id=? or review_taken_at<=?)", actor.userId(), access.stamp(), id, actor.userId(), lockLimit());
            if (taken != 1) throw IdentityErrors.of(CONFLICT, "IDENTITY_REVIEW_TAKEN", "someone else is reviewing it");
            UUID subject = access.db.queryForObject("select subject_id from stir.identity_verification where id=?", UUID.class, id);
            access.audit(actor, subject, id, "REVIEW_TAKEN", "OK");
            return review(actor, id);
        });
    }
    private Review review(Actor actor, UUID id) {
        var v = access.db.queryForMap("select declared_type,declared_country,face_score,face_threshold_version from stir.identity_verification where id=?", id);
        var steps = access.db.query("select step,status,result_code from stir.identity_verification_step where verification_id=? order by started_at,completed_at",
            (rs, i) -> new Step(rs.getString(1), rs.getString(2), rs.getString(3)), id);
        var pictures = access.db.query("select id,kind from stir.identity_evidence where verification_id=? and status<>'PURGED' order by kind",
            (rs, i) -> new Picture(rs.getObject(1, UUID.class), EvidenceKind.valueOf(rs.getString(2))), id);
        return new Review(pending(actor.userId(), id).getFirst(), (String) v.get("declared_type"), (String) v.get("declared_country"),
            v.get("face_score") == null ? null : ((Number) v.get("face_score")).doubleValue(), (String) v.get("face_threshold_version"), steps, pictures);
    }

    /** Null-safe by the policy, not by this method: a picture of a verification this reviewer does not hold is not found. */
    public byte[] picture(CurrentUser user, UUID verification, UUID evidence) {
        return access.asOperator(user, ALLOWED, actor -> {
            var row = access.db.queryForList("select e.subject_id,e.kind,e.wrapped_key,e.key_version from stir.identity_evidence e join stir.identity_verification v on v.id=e.verification_id "
                + "where e.tenant_id=? and e.id=? and e.verification_id=? and e.status='PROCESSING' and v.reviewer_user_id=? and v.review_taken_at>? and e.retain_until>?",
                IdentityAccess.tenant(), evidence, verification, actor.userId(), lockLimit(), access.stamp()).stream().findFirst().orElseThrow(IdentityErrors::notFound);
            byte[] picture = vault.read(IdentityAccess.tenant(), evidence, EvidenceKind.valueOf((String) row.get("kind")), (byte[]) row.get("wrapped_key"), (Integer) row.get("key_version"));
            if (picture == null) throw IdentityErrors.notFound();
            access.audit(actor, (UUID) row.get("subject_id"), verification, "EVIDENCE_VIEWED", (String) row.get("kind"));
            return picture;
        });
    }

    private boolean allPictures(UUID id, String declaredType, AssuranceLevel requested) {
        var present = new HashSet<EvidenceKind>();
        access.db.query("select id,kind from stir.identity_evidence where verification_id=? and status='PROCESSING' and wrapped_key is not null",
            rs -> { if (vault.exists(rs.getObject(1, UUID.class))) present.add(EvidenceKind.valueOf(rs.getString(2))); }, id);
        return declaredType != null && present.containsAll(InternalIdentityProvider.required(declaredType, requested));
    }

    public void decide(CurrentUser user, UUID id, DecisionRequest r) {
        access.asOperator(user, ALLOWED, actor -> {
            boolean approve = r != null && "APPROVE".equals(r.decision());
            if (r == null || r.reason() == null || !(approve ? APPROVE : REJECT).contains(r.reason()) || !approve && !"REJECT".equals(r.decision()))
                throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_REVIEW_INVALID", "choose a decision and its reason");
            var v = access.db.queryForList("select v.subject_id,v.requested_assurance,v.provider,v.declared_type,s.user_id from stir.identity_verification v join stir.identity_subject s on s.id=v.subject_id where v.tenant_id=? and v.id=? "
                + "and v.status='PENDING_REVIEW' and v.reviewer_user_id=? and v.review_taken_at>? and v.processing_at>? and s.user_id is distinct from ? for update of v", IdentityAccess.tenant(), id, actor.userId(), lockLimit(), deadline(), actor.userId())
                .stream().findFirst().orElseThrow(() -> IdentityErrors.of(CONFLICT, "IDENTITY_REVIEW_NOT_YOURS", "take the review first"));
            AssuranceLevel requested = AssuranceLevel.valueOf((String) v.get("requested_assurance")), level = r.assurance() == null ? requested : r.assurance();
            if (approve && (!level.atLeast(AssuranceLevel.IA2) || !requested.atLeast(level)))
                throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_REVIEW_INVALID", "the level cannot be higher than the one requested");
            // After a restore, or a lost volume, there is nothing left to look at: that cannot be approved, only repeated.
            // Whether pictures were needed is the provider's nature, not a word in the row.
            if (approve && providers.require((String) v.get("provider")).descriptor().collectsEvidenceInStir() && !allPictures(id, (String) v.get("declared_type"), requested))
                throw IdentityErrors.of(CONFLICT, "IDENTITY_REVIEW_IMPOSSIBLE", "its pictures no longer exist");
            UUID subject = (UUID) v.get("subject_id");
            Instant started = access.now();
            access.asSystem(() -> {
                access.db.update("update stir.identity_verification set reviewed_at=?,review_reason=? where id=?", access.stamp(), r.reason(), id);
                access.step(id, subject, "MANUAL_REVIEW", approve ? "PASSED" : "FAILED", r.reason(), null, started, access.now());
                access.audit(actor, subject, id, approve ? "REVIEW_APPROVED" : "REVIEW_REJECTED", r.reason());
                if (approve) results.verified(actor, id, level);
                else {
                    results.rejected(actor, id, "PICTURES_NOT_USABLE".equals(r.reason()) ? "DOCUMENT_UNREADABLE" : "NOT_CONFIRMED");
                    results.shortenFingerprints(id);
                }
                purge.purgeVerification(id, actor, "REVIEWED");
                credentials.tell((UUID) v.get("user_id"));
            });
            return null;
        });
    }
}
