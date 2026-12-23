package org.stir.identity;

import static org.springframework.http.HttpStatus.FORBIDDEN;

import es.idynamicsax.idax.security.CurrentUser;
import java.time.Duration;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.credential.CredentialVerifier;

/**
 * What the rest of STIR may ask about an identity. Modules use this and never read stir.identity_* themselves; they get
 * a level and minimal claims about an opaque subject, never a document.
 */
@Transactional(readOnly = true)
public class IdentityService {
    private final IdentityAccess access;
    private final CredentialVerifier verifier;
    public IdentityService(IdentityAccess access, CredentialVerifier verifier) { this.access = access; this.verifier = verifier; }

    /** The opaque subject behind an account, if it ever started a verification. */
    public Optional<UUID> subjectOf(UUID userId) {
        return access.asSystem(() -> access.db.queryForList("select id from stir.identity_subject where tenant_id=? and user_id=?", UUID.class, IdentityAccess.tenant(), userId))
            .stream().findFirst();
    }

    /** Active, in date, genuinely signed for the account that holds the subject, and not from a provider marked as compromised. Anything less is no credential. */
    public Optional<CredentialVerifier.Verified> current(UUID subjectId) {
        if (subjectId == null) return Optional.empty();
        UUID tenant = IdentityAccess.tenant();
        return access.asSystem(() -> access.db.queryForList("select c.canonical_json,c.signature,c.signing_key_version,s.user_id from stir.identity_credential c "
                + "join stir.identity_subject s on s.tenant_id=c.tenant_id and s.id=c.subject_id where c.tenant_id=? and c.subject_id=? "
                + "and c.status='ACTIVE' and not exists (select 1 from stir.identity_provider_state p where p.tenant_id=c.tenant_id and p.provider=c.provider and p.status='COMPROMISED')", tenant, subjectId))
            .stream().findFirst()
            .flatMap(c -> verifier.verify((String) c.get("canonical_json"), (String) c.get("signature"), (Integer) c.get("signing_key_version"), tenant, subjectId, (UUID) c.get("user_id"), access.now()));
    }

    public AssuranceLevel assurance(UUID subjectId) { return current(subjectId).map(CredentialVerifier.Verified::assurance).orElse(AssuranceLevel.IA0); }
    public boolean hasAssurance(UUID subjectId, AssuranceLevel level) { return assurance(subjectId).atLeast(level); }
    /** An identity was checked at all: a document at least. */
    public boolean isVerified(UUID subjectId) { return hasAssurance(subjectId, AssuranceLevel.IA2); }
    public Map<String, Object> getVerifiedClaims(UUID subjectId) { return current(subjectId).map(CredentialVerifier.Verified::claims).orElse(Map.of()); }

    public void requireAssurance(UUID subjectId, AssuranceLevel level) { requireRecentAssurance(subjectId, level, null); }
    /** For sensitive operations: the level, from a verification no older than {@code maxAge}. */
    public void requireRecentAssurance(UUID subjectId, AssuranceLevel level, Duration maxAge) {
        if (level == AssuranceLevel.IA0) return;
        var found = current(subjectId).orElse(null);
        if (found == null || !found.assurance().atLeast(level))
            throw IdentityErrors.of(FORBIDDEN, "IDENTITY_ASSURANCE_REQUIRED", "this operation needs a verified identity (" + level + ")");
        if (maxAge != null && found.issuedAt().plus(maxAge).isBefore(access.now()))
            throw IdentityErrors.of(FORBIDDEN, "IDENTITY_REVERIFICATION_REQUIRED", "this operation needs a more recent identity verification");
    }
    public void requireAssurance(CurrentUser user, AssuranceLevel level, Duration maxAge) {
        if (level != AssuranceLevel.IA0) requireRecentAssurance(subjectOf(IdentityAccess.person(user)).orElse(null), level, maxAge);
    }
}
