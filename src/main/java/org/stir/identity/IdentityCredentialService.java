package org.stir.identity;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.credential.*;
import org.stir.identity.credential.IdentityProofPublisher.IdentityProof;
import org.stir.notification.NotificationService;

/** Issues credentials from finished verifications and ends them. The database refuses one without a matching VERIFIED row. */
@Transactional
public class IdentityCredentialService {
    private static final Logger log = LoggerFactory.getLogger(IdentityCredentialService.class);
    private final IdentityAccess access;
    private final CredentialIssuer issuer;
    private final IdentityProofPublisher proofs;
    private final NotificationService notifications;

    public IdentityCredentialService(IdentityAccess access, CredentialIssuer issuer, IdentityProofPublisher proofs, NotificationService notifications) {
        this.access = access; this.issuer = issuer; this.proofs = proofs; this.notifications = notifications;
    }

    /** For a verification just marked VERIFIED in this transaction. A weaker result never replaces a stronger credential in force. */
    public void issue(Actor actor, UUID subject, UUID verification, String provider, AssuranceLevel level, Map<String, Object> claims, String method, Instant expires, String verificationDigest) {
        access.asSystem(() -> {
            access.lock("credential:" + subject);
            var active = access.db.queryForList("select id,assurance_level,expires_at from stir.identity_credential where subject_id=? and status='ACTIVE'", subject);
            if (!active.isEmpty()) {
                boolean stronger = AssuranceLevel.valueOf((String) active.getFirst().get("assurance_level")).compareTo(level) > 0
                    && IdentityAccess.instant(active.getFirst().get("expires_at")).isAfter(access.now());
                if (stronger) { access.audit(actor, subject, verification, "CREDENTIAL_KEPT", level.name()); return; }
                access.db.update("update stir.identity_credential set status='SUPERSEDED',ended_at=?,end_reason='RENEWED' where id=?", access.stamp(), active.getFirst().get("id"));
            }
            UUID holder = access.db.queryForObject("select user_id from stir.identity_subject where id=? and status='ACTIVE'", UUID.class, subject);
            var c = issuer.issue(IdentityAccess.tenant(), subject, holder, level, claims, method, access.now(), expires);
            access.db.update("insert into stir.identity_credential(id,tenant_id,subject_id,verification_id,provider,assurance_level,canonical_json,digest_sha256,signature,"
                    + "signing_key_version,credential_version,issued_at,expires_at,status) values (?,?,?,?,?,?,?,?,?,?,?,?,?,'ACTIVE')",
                c.id(), c.tenant(), subject, verification, provider, level.name(), c.canonicalJson(), c.digest(), c.signature(), c.signingKeyVersion(), c.credentialVersion(),
                Timestamp.from(c.issuedAt()), Timestamp.from(c.expiresAt()));
            access.audit(actor, subject, verification, "CREDENTIAL_ISSUED", level.name());
            publish(new IdentityProof(IdentityProof.Event.ISSUED, c.digest(), verificationDigest, issuer.issuer(), c.credentialVersion(), c.issuedAt()));
        });
    }

    /** Ends every active credential that matches; returns how many. {@code column} is one of ours, never input. */
    public int revoke(Actor actor, String column, Object value, String reason) {
        String filter = switch (column) { case "id", "subject_id", "provider" -> " and c." + column + "=?"; case "all" -> ""; default -> throw new IllegalArgumentException(column); };
        return access.asSystem(() -> {
            var args = new ArrayList<Object>(List.of(IdentityAccess.tenant()));
            if (!filter.isEmpty()) args.add(value);
            var rows = access.db.queryForList("select c.id,c.subject_id,c.verification_id,c.digest_sha256,c.credential_version,v.result_digest,s.user_id from stir.identity_credential c "
                + "join stir.identity_verification v on v.id=c.verification_id join stir.identity_subject s on s.id=c.subject_id "
                + "where c.tenant_id=? and c.status='ACTIVE'" + filter + " for update of c", args.toArray());
            for (var row : rows) {
                access.db.update("update stir.identity_credential set status='REVOKED',ended_at=?,ended_by_user_id=?,end_reason=? where id=?", access.stamp(), actor.userId(), reason, row.get("id"));
                access.audit(actor, (UUID) row.get("subject_id"), (UUID) row.get("verification_id"), "CREDENTIAL_REVOKED", reason);
                tell((UUID) row.get("user_id"));
                publish(new IdentityProof(IdentityProof.Event.ENDED, (String) row.get("digest_sha256"), (String) row.get("result_digest"), issuer.issuer(),
                    (Integer) row.get("credential_version"), access.now()));
            }
            return rows.size();
        });
    }

    /** "Something changed in your identity verification", pointing at the person and not at the verification: erasure must leave no such link. */
    public void tell(UUID user) {
        if (user != null) notifications.create(IdentityAccess.tenant(), user, "IDENTITY_UPDATED", "IDENTITY", user);
    }

    /** An erased person's notices carry the hour of each step, which the records left behind carry too. */
    void forget(UUID user) { access.db.update("delete from stir.notification where tenant_id=? and recipient_user_id=? and type='IDENTITY_UPDATED'", IdentityAccess.tenant(), user); }

    /** After the commit, and never in the way of it: a ledger that is down loses a proof, not a verification. */
    private void publish(IdentityProof proof) {
        Runnable send = () -> {
            try { proofs.publish(proof); } catch (RuntimeException e) { log.warn("Identity proof not published: {}", e.getClass().getSimpleName()); }
        };
        if (!TransactionSynchronizationManager.isSynchronizationActive()) { send.run(); return; }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() { @Override public void afterCommit() { send.run(); } });
    }
}
