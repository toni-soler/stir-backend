package org.stir.identity;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.evidence.EvidenceVault;

/**
 * Destroys evidence and applies every retention period. A picture is destroyed twice over: its file is deleted and its
 * key is erased, so a file that could not be deleted, or a copy nobody knew of, is noise. The file sweep at the end
 * depends on no row at all.
 */
@Transactional
public class IdentityPurgeService {
    /** Files are given this much longer than any row allows before the sweep removes them on age alone. */
    static final Duration MARGIN = Duration.ofHours(1);
    private final IdentityAccess access;
    private final EvidenceVault vault;
    private final IdentityProperties.Retention retention;

    public IdentityPurgeService(IdentityAccess access, EvidenceVault vault, IdentityProperties.Retention retention) {
        this.access = access; this.vault = vault; this.retention = retention;
    }

    public int purge(List<UUID> evidence, Actor actor, String reason) {
        return access.asSystem(() -> {
            int purged = 0;
            for (UUID id : evidence) {
                boolean fileGone = vault.destroy(id);
                var row = access.db.queryForList("update stir.identity_evidence set status='PURGED',wrapped_key=null,purged_at=? where id=? and status<>'PURGED' returning verification_id,subject_id", access.stamp(), id);
                if (row.isEmpty()) continue;
                access.audit(actor, (UUID) row.getFirst().get("subject_id"), (UUID) row.getFirst().get("verification_id"), "EVIDENCE_PURGED", fileGone ? reason : reason + "_FILE_PENDING");
                purged++;
            }
            return purged;
        });
    }

    public void purgeVerification(UUID verification, Actor actor, String reason) {
        access.asSystem(() -> {
            Instant started = access.now();
            int purged = purge(access.db.queryForList("select id from stir.identity_evidence where verification_id=? and status<>'PURGED'", UUID.class, verification), actor, reason);
            access.db.update("update stir.identity_verification set evidence_purged_at=? where id=? and evidence_purged_at is null", access.stamp(), verification);
            UUID subject = access.db.queryForObject("select subject_id from stir.identity_verification where id=?", UUID.class, verification);
            if (purged > 0) access.step(verification, subject, "EVIDENCE_PURGE", "PASSED", "PURGED", null, started, access.now());
        });
    }

    public record Sweep(int sessionsExpired, int reviewsExpired, int evidencePurged, int credentialsExpired, List<UUID> toProcess) {}

    /** One tenant's retention, every minute. Idempotent; two instances at once are serialised by the lock. */
    public Sweep sweep(Duration stuckAfter) {
        return access.asSystem(() -> {
            access.lock("sweep");
            Timestamp now = access.stamp();
            var abandoned = access.db.queryForList("update stir.identity_verification set status='EXPIRED',outcome_code='SESSION_EXPIRED',session_digest=null,completed_at=? "
                + "where status='COLLECTING' and session_expires_at<=? returning id", UUID.class, now, now);
            // A review that nobody did is not a rejection: the person is told to start again.
            var unreviewed = access.db.queryForList("update stir.identity_verification set status='EXPIRED',outcome_code='REVIEW_EXPIRED',completed_at=? "
                + "where status='PENDING_REVIEW' and processing_at<=? returning id", UUID.class, now, before(retention.manualReview()));
            // Whatever still waits when its pictures are due can no longer be checked.
            var unprocessed = access.db.queryForList("update stir.identity_verification v set status='FAILED',outcome_code='TRY_AGAIN',completed_at=? where status in ('SUBMITTED','PROCESSING') "
                + "and exists (select 1 from stir.identity_evidence e where e.verification_id=v.id and e.retain_until<=?) returning id", UUID.class, now, now);
            for (var ended : List.of(abandoned, unreviewed, unprocessed)) for (UUID id : ended) {
                UUID subject = access.db.queryForObject("select subject_id from stir.identity_verification where id=?", UUID.class, id);
                access.audit(Actor.SYSTEM, subject, id, "VERIFICATION_EXPIRED", ended == abandoned ? "SESSION_EXPIRED" : ended == unreviewed ? "REVIEW_EXPIRED" : "NOT_PROCESSED");
                purgeVerification(id, Actor.SYSTEM, "RETENTION");
            }
            int purged = 0;
            // Finished verifications whose purge was interrupted, and anything past its own date.
            for (UUID id : access.db.queryForList("select distinct e.verification_id from stir.identity_evidence e join stir.identity_verification v on v.id=e.verification_id "
                    + "where e.status<>'PURGED' and (e.retain_until<=? or e.status='PURGE_PENDING')", UUID.class, now)) { purgeVerification(id, Actor.SYSTEM, "RETENTION"); purged++; }
            var expired = access.db.queryForList("update stir.identity_credential set status='EXPIRED',ended_at=?,end_reason='EXPIRED' where status='ACTIVE' and expires_at<=? "
                + "returning subject_id,verification_id", now, now);
            for (var c : expired) access.audit(Actor.SYSTEM, (UUID) c.get("subject_id"), (UUID) c.get("verification_id"), "CREDENTIAL_EXPIRED", "EXPIRED");
            access.db.update("delete from stir.identity_upload_slot where expires_at<=?", before(Duration.ofDays(1)));
            access.db.update("delete from stir.identity_evidence where status='PURGED' and purged_at<=?", before(retention.replay()));
            access.db.update("delete from stir.identity_document_fingerprint where retain_until<=?", now);
            access.db.update("delete from stir.identity_credential where status<>'ACTIVE' and ended_at<=?", before(retention.endedCredentials()));
            access.db.update("delete from stir.identity_audit_event where created_at<=?", before(retention.audit()));
            var waiting = access.db.queryForList("select id from stir.identity_verification where status='SUBMITTED' or (status='PROCESSING' and processing_at<=?)", UUID.class, before(stuckAfter));
            return new Sweep(abandoned.size(), unreviewed.size(), purged, expired.size(), waiting);
        });
    }
    /**
     * Moves the keys of the pictures still in use to the active wrapping version. Once done, destroying the old version in the
     * key service makes every earlier copy of a wrapped key (a dead row, the write-ahead log, a snapshot) useless for ever.
     */
    public int rewrap() {
        return access.asSystem(() -> {
            var rows = access.db.queryForList("select id,kind,wrapped_key,key_version from stir.identity_evidence where status not in ('PURGED','PURGE_PENDING') and retain_until>? limit 200", access.stamp());
            if (rows.isEmpty()) return 0;
            int active = vault.keyVersion(), moved = 0;
            for (var e : rows) {
                if ((Integer) e.get("key_version") == active) continue;
                var sealed = vault.rewrap(IdentityAccess.tenant(), (UUID) e.get("id"), org.stir.identity.evidence.EvidenceKind.valueOf((String) e.get("kind")), (byte[]) e.get("wrapped_key"), (Integer) e.get("key_version"));
                if (sealed != null) moved += access.db.update("update stir.identity_evidence set wrapped_key=?,key_version=? where id=? and key_version=? and wrapped_key is not null",
                    sealed.wrappedKey(), sealed.keyVersion(), e.get("id"), e.get("key_version"));
            }
            return moved;
        });
    }
    private Timestamp before(Duration age) { return Timestamp.from(access.now().minus(age)); }

    /** Files older than any picture may be, whatever the database says or does not say about them. */
    public int sweepFiles() { return vault.files().deleteWrittenBefore(access.now().minus(retention.longestEvidence()).minus(MARGIN)); }

    public record RetentionStatus(boolean healthy, long evidenceHeld, long evidencePendingPurge, long evidencePastDeadline, long filesPastDeadline, Instant oldestEvidence) {}
    /** Whether anything that should be gone is still here. Five minutes of grace: the sweep runs every minute. */
    public RetentionStatus status() {
        var row = access.asSystem(() -> access.db.queryForMap("select count(*) as held,count(*) filter (where status='PURGE_PENDING') as pending,"
            + "count(*) filter (where retain_until<=?) as late,min(created_at) as oldest from stir.identity_evidence where status<>'PURGED'", before(Duration.ofMinutes(5))));
        long files = vault.files().countWrittenBefore(access.now().minus(retention.longestEvidence()).minus(MARGIN).minus(Duration.ofMinutes(5)));
        long late = (Long) row.get("late");
        return new RetentionStatus(late == 0 && files == 0, (Long) row.get("held"), (Long) row.get("pending"), late, files, IdentityAccess.instant(row.get("oldest")));
    }
}
