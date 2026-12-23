package org.stir.identity;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.stir.identity.IdentityAccess.Role.*;
import static org.stir.identity.IdentityFixtures.*;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.*;
import java.sql.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ResponseStatusException;
import org.stir.identity.credential.*;
import org.stir.identity.credential.IdentityProofPublisher.IdentityProof;
import org.stir.identity.evidence.*;
import org.stir.identity.keys.KeyManagementService;
import org.stir.identity.provider.*;
import org.stir.notification.NotificationService;
import org.stir.reference.IdaxCoreMembershipFixture;
import org.stir.reference.IdentityRequirementPolicyService.Operation;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/** A community with its operators on a real PostgreSQL, as idax_app under row level security, one rolled-back transaction per test. */
@Testcontainers
abstract class IdentityPostgresSupport {
    @Container static PostgreSQLContainer<?> db = new PostgreSQLContainer<>("postgres:17-alpine");
    @TempDir Path directory;
    Connection connection; JdbcTemplate jdbc;
    final UUID tenant = UUID.randomUUID(), authority = UUID.randomUUID(), ana = UUID.randomUUID(), pedro = UUID.randomUUID(), reviewer = UUID.randomUUID(), admin = UUID.randomUUID(), security = UUID.randomUUID();
    final MovingClock clock = new MovingClock();
    final FakeEngine engine = new FakeEngine();
    final List<IdentityProof> proofs = new ArrayList<>();
    final SimulatedExternalProvider[] external = {new SimulatedExternalProvider("VERIFIED", clock)};
    KeyManagementService keys = keys(1, 1);
    IdentityAccess access; IdentityProviders providers; IdentityService identities; IdentityVerificationService verifications; IdentityResultService results;
    IdentityReviewService reviews; IdentityAdminService administration; IdentityPurgeService purge; IdentityProcessor processor; EvidenceVault vault;

    @BeforeAll static void migrate() throws Exception {
        try (var c = DriverManager.getConnection(db.getJdbcUrl(), db.getUsername(), db.getPassword()); var s = c.createStatement()) { s.execute("create role idax_app; create role idax_admin"); }
        IdaxCoreMembershipFixture.install(db);
        Flyway.configure().dataSource(db.getJdbcUrl(), db.getUsername(), db.getPassword()).schemas("stir").locations("classpath:db/migration-stir").load().migrate();
    }
    @BeforeEach void setup() throws Exception {
        connection = DriverManager.getConnection(db.getJdbcUrl(), db.getUsername(), db.getPassword());
        connection.setAutoCommit(false);
        jdbc = new JdbcTemplate(new SingleConnectionDataSource(connection, true));
        jdbc.execute("set local role idax_app");
        wire();
        tenant(tenant);
        for (UUID person : List.of(ana, pedro, reviewer, admin, security)) IdaxCoreMembershipFixture.member(connection, tenant, person, "user");
        IdaxCoreMembershipFixture.member(connection, tenant, authority, "owner");
        jdbc.update("insert into stir.marketplace_economic_binding(tenant_id,community_id,unit_id,created_at) values (?,?,?,now())", tenant, UUID.randomUUID(), UUID.randomUUID());
        by(authority, () -> { administration.name(user(authority), reviewer, Set.of(KYC_REVIEWER)); administration.name(user(authority), admin, Set.of(KYC_ADMIN));
            return administration.name(user(authority), security, Set.of(SECURITY_ADMIN)); });
        configure(true, "INTERNAL");
    }
    void wire() {
        var p = properties();
        access = new IdentityAccess(jdbc, clock);
        vault = new EvidenceVault(keys, new FileEvidenceStore(directory.resolve("evidence").toString()));
        providers = new IdentityProviders(access, true, () -> keys.available(), List.of(new InternalIdentityProvider(engine, p.decision(), clock), new IdentityVerificationProvider() {
            @Override public Descriptor descriptor() { return external[0].descriptor(); }
            @Override public String startVerification(Start s) { return external[0].startVerification(s); }
            @Override public ProviderOutcome processEvidence(Evidence e) { return external[0].processEvidence(e); }
            @Override public ProviderOutcome getResult(String r) { return external[0].getResult(r); }
        }));
        identities = new IdentityService(access, new CredentialVerifier(keys));
        var credentials = new IdentityCredentialService(access, new CredentialIssuer(keys, p.issuer()), proofs::add, mock(NotificationService.class));
        purge = new IdentityPurgeService(access, vault, p.retention());
        verifications = new IdentityVerificationService(access, providers, identities, credentials, purge, keys, vault, p);
        results = new IdentityResultService(access, providers, credentials, new IdentityVerificationDecisionEngine(), keys, vault, p);
        reviews = new IdentityReviewService(access, providers, results, credentials, purge, vault, p);
        administration = new IdentityAdminService(access, providers, credentials, purge, keys, engine);
        processor = new IdentityProcessor(verifications, results, purge, providers, engine, new UploadInspector(p.upload()), new SimpleMeterRegistry(), new Inline());
    }
    /** Never used: the tests call process() themselves. */
    static final class Inline extends AbstractExecutorService {
        @Override public void execute(Runnable r) { throw new UnsupportedOperationException(); }
        @Override public void shutdown() {} @Override public List<Runnable> shutdownNow() { return List.of(); }
        @Override public boolean isShutdown() { return false; } @Override public boolean isTerminated() { return false; } @Override public boolean awaitTermination(long t, TimeUnit u) { return true; }
    }
    @AfterEach void close() throws Exception { connection.rollback(); connection.close(); TenantContext.clear(); }

    // --- helpers ---
    void tenant(UUID id) {
        jdbc.queryForObject("select set_config('app.tenant_id',?,true)", String.class, id.toString());
        TenantContext.set(new TenantContext(id, null, null, "test", TenantContext.DbRole.IDAX_APP));
    }
    <T> T by(UUID person, Supplier<T> work) {
        jdbc.queryForObject("select set_config('app.user_id',?,true)", String.class, person == null ? "" : person.toString());
        return work.get();
    }
    static CurrentUser user(UUID id) { var u = mock(CurrentUser.class); when(u.getUserId()).thenReturn(id); return u; }
    void configure(boolean automatic, String provider) { by(admin, () -> administration.configure(user(admin), new IdentityAdminService.SettingsRequest(true, automatic, provider))); }
    IdentityVerificationService.Session start(UUID person, AssuranceLevel level) {
        var session = by(person, () -> verifications.start(user(person), new IdentityVerificationService.StartRequest(level, "ID_CARD", "ES", IdentityVerificationService.CONSENT_VERSION)));
        engine.challenge = session.challenge();
        return session;
    }
    void upload(UUID person, IdentityVerificationService.Session s, EvidenceKind kind, byte[] picture) {
        by(person, () -> { var slot = verifications.slot(user(person), s.id(), s.sessionToken(), kind); return processor.upload(user(person), s.id(), slot.uploadId(), slot.uploadToken(), picture); });
    }
    IdentityVerificationService.Session submitted(UUID person, AssuranceLevel level) {
        var s = start(person, level);
        for (EvidenceKind kind : s.required()) upload(person, s, kind, picture());
        by(person, () -> { verifications.submit(user(person), s.id(), s.sessionToken()); return null; });
        return s;
    }
    IdentityVerificationService.VerificationView verify(UUID person, AssuranceLevel level) {
        var s = submitted(person, level);
        process(s.id());
        return view(person, s.id());
    }
    void process(UUID id) { by(null, () -> { processor.process(id); return null; }); }
    IdentityVerificationService.VerificationView view(UUID person, UUID id) { return by(person, () -> verifications.view(user(person), id)); }
    UUID subject(UUID person) { return identities.subjectOf(person).orElseThrow(); }
    <T> T system(String sql, Class<T> type, Object... args) { return access.asSystem(() -> jdbc.queryForObject(sql, type, args)); }
    long files() { try (var list = Files.list(directory.resolve("evidence"))) { return list.count(); } catch (java.io.IOException e) { throw new IllegalStateException(e); } }
    static void refused(int status, String code, Runnable work) {
        var e = assertThrows(ResponseStatusException.class, work::run);
        assertEquals(status, e.getStatusCode().value(), e.getReason()); assertTrue(String.valueOf(e.getReason()).startsWith(code + ":"), e.getReason());
    }
    void databaseRefuses(String expected, Runnable work) {
        try {
            var savepoint = connection.setSavepoint();
            var error = assertThrows(org.springframework.dao.DataAccessException.class, work::run);
            connection.rollback(savepoint);
            assertTrue(String.valueOf(error.getMostSpecificCause().getMessage()).contains(expected), error.getMostSpecificCause().getMessage());
        } catch (SQLException e) { throw new IllegalStateException(e); }
    }
    /** Everything every identity table holds, as text. */
    String everythingStored() {
        return access.asSystem(() -> {
            var out = new StringBuilder();
            for (String table : jdbc.queryForList("select table_name from information_schema.tables where table_schema='stir' and table_name like 'identity%'", String.class))
                jdbc.queryForList("select to_jsonb(t)::text from stir." + table + " t", String.class).forEach(out::append);
            return out.toString();
        });
    }
}
