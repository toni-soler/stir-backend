package org.stir.identity;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.*;
import java.util.function.Supplier;
import org.slf4j.MDC;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;

/**
 * Who is acting, with which scope, and the record of it. The scope is a transaction setting that row level security
 * reads (V31): outside {@link #asSystem} and {@link #asOperator} a query sees only the caller's own subject, even if its
 * WHERE clause is wrong. Every caller must already be inside a transaction.
 */
public class IdentityAccess {
    public enum Role { KYC_REVIEWER, KYC_ADMIN, SECURITY_ADMIN }
    /** Who did it, for the audit trail. A person acting on their own identity is never named there. */
    public record Actor(String role, UUID userId) {
        static final Actor SUBJECT = new Actor("SUBJECT", null), SYSTEM = new Actor("SYSTEM", null);
        static Actor authority(UUID user) { return new Actor("COMMUNITY_AUTHORITY", user); }
        static Actor operator(Role role, UUID user) { return new Actor(role.name(), user); }
    }

    final JdbcTemplate db;
    final Clock clock;
    public IdentityAccess(JdbcTemplate db, Clock clock) { this.db = db; this.clock = clock; }

    public static UUID tenant() {
        var context = TenantContext.get();
        if (context == null || context.getTenantId() == null) throw new AccessDeniedException("Tenant required");
        return context.getTenantId();
    }
    public static UUID person(CurrentUser user) {
        if (user == null || user.isService() || user.getUserId() == null) throw new AccessDeniedException("PERSON_ONLY");
        return user.getUserId();
    }
    Instant now() { return clock.instant(); }
    Timestamp stamp() { return Timestamp.from(now()); }

    // --- scopes ---
    private String scope(String value) { return db.queryForObject("select set_config('app.identity_scope', ?, true)", String.class, value); }
    private <T> T within(String scope, Supplier<T> work) {
        String before = db.queryForObject("select coalesce(current_setting('app.identity_scope', true), '')", String.class);
        scope(scope);
        try { return work.get(); }
        // After a failed statement the transaction is over and the setting goes with it.
        finally { try { scope(before); } catch (DataAccessException transactionAborted) { } }
    }
    <T> T asSystem(Supplier<T> work) { return within("system", work); }
    void asSystem(Runnable work) { asSystem(() -> { work.run(); return null; }); }

    Set<Role> roles(UUID user) {
        var roles = EnumSet.noneOf(Role.class);
        db.queryForList("select role from stir.identity_operator where tenant_id=? and user_id=? and removed_at is null", String.class, tenant(), user)
            .forEach(role -> roles.add(Role.valueOf(role)));
        return roles;
    }
    /** Runs as an operator holding one of {@code allowed}. The roster decides, never a platform permission or a superuser flag. */
    <T> T asOperator(CurrentUser user, Set<Role> allowed, java.util.function.Function<Actor, T> work) {
        UUID person = person(user);
        Role role = roles(person).stream().filter(allowed::contains).findFirst()
            .orElseThrow(() -> new AccessDeniedException("IDENTITY_OPERATOR_REQUIRED"));
        return within("operator", () -> work.apply(Actor.operator(role, person)));
    }

    // --- audit ---
    /** Opaque ids, an action and a result code. There is no parameter that could carry personal data. */
    void audit(Actor actor, UUID subject, UUID verification, String action, String result) {
        String correlation = MDC.get("correlationId");
        if (correlation != null && !correlation.matches("[A-Za-z0-9._-]{1,80}")) correlation = null;
        Object[] row = {UUID.randomUUID(), tenant(), subject, verification, actor.role(), actor.userId(), action, result, correlation, stamp()};
        asSystem(() -> { db.update("insert into stir.identity_audit_event(id,tenant_id,subject_id,verification_id,actor_role,actor_user_id,action,result,correlation_id,created_at) "
            + "values (?,?,?,?,?,?,?,?,?,?)", row); });
    }
    void step(UUID verification, UUID subject, String step, String status, String result, String error, Instant started, Instant completed) {
        asSystem(() -> { db.update("insert into stir.identity_verification_step(id,tenant_id,verification_id,subject_id,step,status,result_code,error_code,started_at,completed_at) "
            + "values (?,?,?,?,?,?,?,?,?,?)", UUID.randomUUID(), tenant(), verification, subject, step, status, result, error, Timestamp.from(started), Timestamp.from(completed)); });
    }
    void signal(UUID verification, UUID subject, RiskSignal signal) {
        asSystem(() -> { db.update("insert into stir.identity_risk_signal(id,tenant_id,subject_id,verification_id,code,severity,source,created_at) values (?,?,?,?,?,?,?,?)",
            UUID.randomUUID(), tenant(), subject, verification, signal.code().name(), signal.severity().name(), signal.source(), stamp()); });
    }
    /** Serialises competing work on the same thing until the transaction ends. */
    void lock(String what) { db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", tenant() + ":identity:" + what); }

    static Instant instant(Object value) { return value == null ? null : ((Timestamp) value).toInstant(); }
}
