package org.stir.identity;

import static org.springframework.http.HttpStatus.*;
import static org.stir.identity.IdentityAccess.Role.*;

import es.idynamicsax.idax.security.CurrentUser;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.IdentityAccess.Role;
import org.stir.identity.keys.KeyManagementService;
import org.stir.identity.provider.IdentityEngine;
import org.stir.identity.provider.IdentityVerificationProvider;
import org.stir.reference.ReferenceService;

/**
 * Running identity verification for a community, and answering an incident. Three separate jobs: a KYC administrator
 * configures and revokes, a security administrator watches and pulls the switches, and neither sees a picture. The
 * community authority names who they are; a platform administrator is none of them.
 */
@Transactional
public class IdentityAdminService {
    private static final Set<Role> ADMIN = Set.of(KYC_ADMIN), SECURITY = Set.of(SECURITY_ADMIN), EITHER = Set.of(KYC_ADMIN, SECURITY_ADMIN);
    private final IdentityAccess access;
    private final IdentityProviders providers;
    private final IdentityCredentialService credentials;
    private final IdentityPurgeService purge;
    private final KeyManagementService keys;
    private final IdentityEngine engine;

    public IdentityAdminService(IdentityAccess access, IdentityProviders providers, IdentityCredentialService credentials, IdentityPurgeService purge, KeyManagementService keys,
            IdentityEngine engine) {
        this.access = access; this.providers = providers; this.credentials = credentials; this.purge = purge; this.keys = keys; this.engine = engine;
    }

    // --- roster ---
    public record Operator(UUID userId, String displayName, Set<Role> roles) {}
    public record Roster(List<Operator> operators, boolean youMayName) {}

    /** Who can see and decide on identities is public to the community. */
    @Transactional(readOnly = true)
    public Roster roster(CurrentUser user) {
        IdentityAccess.person(user);
        var byUser = new LinkedHashMap<UUID, Operator>();
        access.db.query("select o.user_id,p.display_name,o.role from stir.identity_operator o left join stir.participant_profile p on p.tenant_id=o.tenant_id and p.user_id=o.user_id "
            + "where o.tenant_id=? and o.removed_at is null order by o.added_at,o.role", rs -> {
                byUser.computeIfAbsent(rs.getObject(1, UUID.class), id -> new Operator(id, name(rs), new TreeSet<>())).roles().add(Role.valueOf(text(rs, 3)));
            }, IdentityAccess.tenant());
        boolean mayName;
        try { ReferenceService.requireCommunityAuthority(access.db, user, null); mayName = true; } catch (RuntimeException notTheAuthority) { mayName = false; }
        return new Roster(List.copyOf(byUser.values()), mayName);
    }
    private static String name(java.sql.ResultSet rs) { return text(rs, 2); }
    private static String text(java.sql.ResultSet rs, int column) {
        try { return rs.getString(column); } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
    }

    /** Sets one person's roles; an empty set removes them. */
    public Roster name(CurrentUser user, UUID person, Set<Role> roles) {
        ReferenceService.requireCommunityAuthority(access.db, user, null);
        UUID authority = IdentityAccess.person(user), tenant = IdentityAccess.tenant();
        if (person == null || roles == null) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_OPERATOR_INVALID", "choose a person and their roles");
        if (!roles.isEmpty() && access.db.queryForList("select 1 from idax_core.tenant_user tu join idax_core.app_user au on au.user_id=tu.user_id where tu.tenant_id=? and tu.user_id=? and au.is_active", tenant, person).isEmpty())
            throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_OPERATOR_INVALID", "only a member of this community can be named");
        // Seeing people's documents is never something one gives oneself, nor adds to running the service.
        if (roles.contains(KYC_REVIEWER) && (person.equals(authority) || roles.size() > 1))
            throw IdentityErrors.of(CONFLICT, "IDENTITY_REVIEWER_SEPARATE", "a reviewer is named by somebody else and holds no other role");
        // The settings row also tells the retention job that this community exists.
        access.db.update("insert into stir.identity_settings(tenant_id,updated_by_user_id,updated_at) values (?,?,?) on conflict do nothing", tenant, authority, access.stamp());
        Set<Role> now = access.roles(person);
        for (Role role : Role.values()) {
            if (now.contains(role) && !roles.contains(role))
                access.db.update("update stir.identity_operator set removed_at=?,removed_by_user_id=? where tenant_id=? and user_id=? and role=? and removed_at is null", access.stamp(), authority, tenant, person, role.name());
            else if (!now.contains(role) && roles.contains(role))
                access.db.update("insert into stir.identity_operator(id,tenant_id,user_id,role,added_by_user_id,added_at) values (?,?,?,?,?,?)", UUID.randomUUID(), tenant, person, role.name(), authority, access.stamp());
            else continue;
            access.audit(Actor.authority(authority), null, null, roles.contains(role) ? "OPERATOR_ADDED" : "OPERATOR_REMOVED", role.name());
        }
        return roster(user);
    }

    // --- configuration ---
    public record SettingsRequest(boolean enabled, boolean automaticApproval, String provider) {}
    public record ProviderView(IdentityVerificationProvider.Descriptor policy, String state, boolean current) {}
    public record SettingsView(boolean instanceEnabled, IdentityProviders.Settings settings, List<ProviderView> providers) {}

    public SettingsView settings(CurrentUser user) { return access.asOperator(user, EITHER, actor -> settings()); }
    private SettingsView settings() {
        var settings = providers.settings();
        return new SettingsView(providers.instanceEnabled(), settings, providers.all().stream().map(p -> new ProviderView(p.descriptor(), providers.state(p.descriptor().key()),
            p.descriptor().key().equals(settings.provider()))).toList());
    }
    public SettingsView configure(CurrentUser user, SettingsRequest r) {
        return access.asOperator(user, ADMIN, actor -> {
            if (r == null) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_PROVIDER_UNKNOWN", "choose a provider");
            providers.require(r.provider());
            // Turning it on also needs someone to look at what the checks cannot settle.
            if (r.enabled() && access.db.queryForList("select 1 from stir.identity_operator where tenant_id=? and role='KYC_REVIEWER' and removed_at is null", IdentityAccess.tenant()).isEmpty())
                throw IdentityErrors.of(CONFLICT, "IDENTITY_REVIEWER_REQUIRED", "name at least one reviewer first");
            access.db.update("insert into stir.identity_settings(tenant_id,enabled,automatic_approval,provider,updated_by_user_id,updated_at) values (?,?,?,?,?,?) on conflict (tenant_id) do update "
                + "set enabled=excluded.enabled,automatic_approval=excluded.automatic_approval,provider=excluded.provider,updated_by_user_id=excluded.updated_by_user_id,updated_at=excluded.updated_at",
                IdentityAccess.tenant(), r.enabled(), r.automaticApproval(), r.provider(), actor.userId(), access.stamp());
            access.audit(actor, null, null, "CONFIGURATION_CHANGED", (r.enabled() ? "ENABLED" : "DISABLED") + (r.automaticApproval() ? "_AUTOMATIC_" : "_REVIEWED_") + r.provider());
            return settings();
        });
    }

    // --- records ---
    public record Item(UUID id, UUID subjectId, String status, AssuranceLevel requested, AssuranceLevel assurance, String provider, String documentType, String documentCountry, Instant createdAt,
            Instant completedAt, Instant expiresAt, boolean evidencePurged, UUID credentialId, String credentialStatus) {}
    /** Opaque ids and results. There is nothing here to browse people by, and no picture to open. */
    public List<Item> verifications(CurrentUser user, String status, int page) {
        return access.asOperator(user, EITHER, actor -> access.db.query("select v.id,v.subject_id,v.status,v.requested_assurance,v.assurance_level,v.provider,v.document_type,v.document_country,v.created_at,"
                + "v.completed_at,c.expires_at,v.evidence_purged_at is not null as purged,c.id as credential_id,c.status as credential_status "
                + "from stir.identity_verification v left join stir.identity_credential c on c.verification_id=v.id where v.tenant_id=? and (?::text is null or v.status=?) order by v.created_at desc,v.id limit 50 offset ?",
            (rs, i) -> new Item(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), AssuranceLevel.valueOf(rs.getString(4)), rs.getString(5) == null ? null : AssuranceLevel.valueOf(rs.getString(5)),
                rs.getString(6), rs.getString(7), rs.getString(8), rs.getTimestamp(9).toInstant(), IdentityAccess.instant(rs.getTimestamp(10)), IdentityAccess.instant(rs.getTimestamp(11)), rs.getBoolean(12),
                rs.getObject(13, UUID.class), rs.getString(14)), IdentityAccess.tenant(), status, status, Math.max(0, Math.min(page, 10000)) * 50));
    }
    public int revoke(CurrentUser user, UUID credential) {
        return access.asOperator(user, EITHER, actor -> {
            int ended = credentials.revoke(actor, "id", credential, "REVOKED_BY_OPERATOR");
            if (ended == 0) throw IdentityErrors.notFound();
            return ended;
        });
    }

    // --- security ---
    public Map<String, Object> dashboard(CurrentUser user) {
        return access.asOperator(user, EITHER, actor -> {
            UUID tenant = IdentityAccess.tenant();
            Timestamp month = Timestamp.from(access.now().minus(Duration.ofDays(30)));
            var out = new LinkedHashMap<String, Object>();
            out.put("activeSessions", count("select count(*) from stir.identity_verification where tenant_id=? and status in ('COLLECTING','SUBMITTED','PROCESSING')", tenant));
            out.put("pendingReviews", count("select count(*) from stir.identity_verification where tenant_id=? and status='PENDING_REVIEW'", tenant));
            out.put("credentialsActive", count("select count(*) from stir.identity_credential where tenant_id=? and status='ACTIVE'", tenant));
            out.put("credentialsExpiring", count("select count(*) from stir.identity_credential where tenant_id=? and status='ACTIVE' and expires_at<?", tenant, Timestamp.from(access.now().plus(Duration.ofDays(30)))));
            out.put("verifiedLast30Days", count("select count(*) from stir.identity_verification where tenant_id=? and status='VERIFIED' and completed_at>?", tenant, month));
            out.put("rejectedLast30Days", count("select count(*) from stir.identity_verification where tenant_id=? and status='REJECTED' and completed_at>?", tenant, month));
            out.put("providerFailures", count("select count(*) from stir.identity_audit_event where tenant_id=? and action in ('PROVIDER_UNAVAILABLE','VERIFICATION_FAILED') and created_at>?", tenant, month));
            out.put("replayAttempts", signals("REPLAY_SUSPECTED", month));
            out.put("duplicateDocuments", signals("DOCUMENT_REUSED", month));
            out.put("retention", purge.status());
            var version = engine.versions();
            out.put("engine", version == null ? Map.of("reachable", false) : version);
            out.put("keys", keys.describe());
            out.put("evidenceByKeyVersion", access.asSystem(() -> access.db.queryForList("select key_version as version,count(*) as count from stir.identity_evidence where tenant_id=? and status<>'PURGED' group by 1 order by 1", tenant)));
            out.put("fingerprintsByKeyVersion", access.asSystem(() -> access.db.queryForList("select fingerprint_version as version,count(*) as count from stir.identity_document_fingerprint where tenant_id=? group by 1 order by 1", tenant)));
            out.put("settings", settings());
            return out;
        });
    }
    private long count(String sql, Object... args) { return access.db.queryForObject(sql, Long.class, args); }
    private long signals(String code, Timestamp since) {
        return count("select count(*) from stir.identity_risk_signal where tenant_id=? and code=? and created_at>?", IdentityAccess.tenant(), code, since);
    }
    public IdentityPurgeService.RetentionStatus retentionStatus(CurrentUser user) { return access.asOperator(user, EITHER, actor -> purge.status()); }

    public record AuditItem(Instant at, String actorRole, UUID actorUserId, String action, String result, UUID subjectId, UUID verificationId) {}
    public List<AuditItem> audit(CurrentUser user, int page) {
        return access.asOperator(user, SECURITY, actor -> access.db.query("select created_at,actor_role,actor_user_id,action,result,subject_id,verification_id from stir.identity_audit_event where tenant_id=? "
                + "order by created_at desc,id limit 100 offset ?", (rs, i) -> new AuditItem(rs.getTimestamp(1).toInstant(), rs.getString(2), rs.getObject(3, UUID.class), rs.getString(4), rs.getString(5),
                rs.getObject(6, UUID.class), rs.getObject(7, UUID.class)), IdentityAccess.tenant(), Math.max(0, Math.min(page, 10000)) * 100));
    }

    /**
     * The switches for an incident. COMPROMISED stops a provider and ends every credential that came from it: which ones
     * is known from our own records, without going back to any document.
     */
    public int providerState(CurrentUser user, String key, String state) {
        return access.asOperator(user, SECURITY, actor -> {
            providers.require(key);
            if (state == null || !Set.of("ENABLED", "DISABLED", "COMPROMISED").contains(state)) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_PROVIDER_UNKNOWN", "choose a state");
            access.db.update("insert into stir.identity_provider_state(id,tenant_id,provider,status,updated_by_user_id,updated_at) values (?,?,?,?,?,?) on conflict (tenant_id,provider) do update "
                + "set status=excluded.status,updated_by_user_id=excluded.updated_by_user_id,updated_at=excluded.updated_at", UUID.randomUUID(), IdentityAccess.tenant(), key, state, actor.userId(), access.stamp());
            access.audit(actor, null, null, "PROVIDER_" + state, key);
            if ("ENABLED".equals(state)) return 0;
            endSessions(actor, "and provider=?", key);
            return "COMPROMISED".equals(state) ? credentials.revoke(actor, "provider", key, "PROVIDER_COMPROMISED") : 0;
        });
    }
    /** Ends every verification still collecting pictures. */
    public int invalidateSessions(CurrentUser user) { return access.asOperator(user, SECURITY, actor -> endSessions(actor, "")); }
    private int endSessions(Actor actor, String filter, Object... args) {
        return access.asSystem(() -> {
            var all = new ArrayList<Object>(List.of(access.stamp(), IdentityAccess.tenant()));
            all.addAll(List.of(args));
            var ended = access.db.queryForList("update stir.identity_verification set status='CANCELLED',outcome_code='TRY_AGAIN',session_digest=null,completed_at=? where tenant_id=? and status='COLLECTING' " + filter
                + " returning id", UUID.class, all.toArray());
            for (UUID id : ended) purge.purgeVerification(id, actor, "SESSION_INVALIDATED");
            access.audit(actor, null, null, "SESSIONS_INVALIDATED", String.valueOf(ended.size()));
            return ended.size();
        });
    }
    /** Ends every credential of the community: everyone verifies again. */
    public int forceReverification(CurrentUser user) {
        return access.asOperator(user, SECURITY, actor -> {
            int ended = credentials.revoke(actor, "all", null, "REVERIFICATION_REQUIRED");
            access.audit(actor, null, null, "REVERIFICATION_FORCED", String.valueOf(ended));
            return ended;
        });
    }
    /** Destroys every picture now, including those waiting for a reviewer; their verifications end and can be repeated. */
    public int purgeAll(CurrentUser user) {
        return access.asOperator(user, SECURITY, actor -> access.asSystem(() -> {
            var ended = access.db.queryForList("update stir.identity_verification set status='CANCELLED',outcome_code='TRY_AGAIN',session_digest=null,completed_at=? where tenant_id=? and status in "
                + IdentityVerificationService.LIVE + " returning id", UUID.class, access.stamp(), IdentityAccess.tenant());
            int purged = purge.purge(access.db.queryForList("select id from stir.identity_evidence where tenant_id=? and status<>'PURGED'", UUID.class, IdentityAccess.tenant()), actor, "SECURITY_PURGE");
            for (UUID id : ended) purge.purgeVerification(id, actor, "SECURITY_PURGE");
            access.audit(actor, null, null, "EVIDENCE_PURGE_FORCED", String.valueOf(purged));
            return purged;
        }));
    }
    /** After a fingerprint key leaked: its fingerprints could be guessed, so they go. New ones use the active key. */
    public int retireFingerprints(CurrentUser user, int version) {
        return access.asOperator(user, SECURITY, actor -> access.asSystem(() -> {
            int deleted = access.db.update("delete from stir.identity_document_fingerprint where tenant_id=? and fingerprint_version=?", IdentityAccess.tenant(), version);
            access.audit(actor, null, null, "FINGERPRINTS_RETIRED", "V" + version + "_" + deleted);
            return deleted;
        }));
    }
}
