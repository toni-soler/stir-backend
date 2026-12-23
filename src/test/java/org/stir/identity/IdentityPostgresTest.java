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

/** Identity verification against real PostgreSQL, as idax_app under row level security (IDENTITY_VERIFICATION.md). */
@Testcontainers
class IdentityPostgresTest {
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
        providers = new IdentityProviders(access, true, List.of(new InternalIdentityProvider(engine, p.decision(), clock), new IdentityVerificationProvider() {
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
        reviews = new IdentityReviewService(access, results, credentials, purge, vault, p);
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

    // --- the whole way ---
    @Test void fromPicturesToACredentialWithNothingLeftBehind() {
        var s = submitted(ana, AssuranceLevel.IA3);
        assertEquals(4, files());
        process(s.id());
        var view = view(ana, s.id());
        assertEquals("VERIFIED", view.status()); assertTrue(view.evidenceDeleted()); assertEquals(Set.of(), view.uploaded());
        assertEquals(0, files());
        UUID subject = subject(ana);
        assertTrue(identities.hasAssurance(subject, AssuranceLevel.IA3)); assertFalse(identities.hasAssurance(subject, AssuranceLevel.IA4)); assertTrue(identities.isVerified(subject));
        assertEquals(Map.of("identityVerified", true, "ageOver18", true), identities.getVerifiedClaims(subject));
        assertDoesNotThrow(() -> identities.requireAssurance(user(ana), AssuranceLevel.IA3, null));
        assertEquals(0, system("select count(*) from stir.identity_evidence where status<>'PURGED' or wrapped_key is not null", Integer.class));
        for (byte[] picture : engine.analyzed.values()) assertArrayEquals(new byte[picture.length], picture, "the decrypted copies are wiped too");
        // Nothing personal in any table, and only digests for a ledger.
        String stored = everythingStored();
        for (String personal : List.of("12345678Z", "BAA000589", "ERIKSSON", "1980-01-01", s.sessionToken())) assertFalse(stored.contains(personal), personal);
        assertEquals(1, proofs.size());
        assertFalse(proofs.toString().contains(subject.toString()) || proofs.toString().contains(tenant.toString()) || proofs.toString().contains(ana.toString()));
        // Who did what is known; a person acting for themselves is not named in it.
        var actions = access.asSystem(() -> jdbc.queryForList("select action from stir.identity_audit_event where verification_id=?", String.class, s.id()));
        assertTrue(actions.containsAll(List.of("VERIFICATION_CREATED", "EVIDENCE_UPLOADED", "VERIFICATION_SUBMITTED", "PROCESSING_STARTED", "RESULT_PRODUCED", "CREDENTIAL_ISSUED", "EVIDENCE_PURGED")), actions.toString());
        assertEquals(0, system("select count(*) from stir.identity_audit_event where actor_user_id=?", Integer.class, ana));
    }
    @Test void noTableCouldHoldADocumentOrAFace() {
        var columns = jdbc.queryForList("select table_name||'.'||column_name from information_schema.columns where table_schema='stir' and table_name like 'identity%'", String.class);
        assertTrue(columns.size() > 100);
        for (String column : columns) assertFalse(column.matches(".*(image|photo|selfie|picture|ocr|embedding|template|birth|surname|full_name|document_number|address).*"), column);
        assertEquals(List.of("identity_evidence.wrapped_key"), jdbc.queryForList("select table_name||'.'||column_name from information_schema.columns where table_schema='stir' and table_name like 'identity%' and data_type='bytea'", String.class));
    }

    // --- outcomes ---
    @Test void anotherFaceIsRejectedAndItsPicturesGoAtOnce() {
        engine.documentSelfie = 0.05;
        var view = verify(ana, AssuranceLevel.IA3);
        assertEquals("REJECTED", view.status()); assertEquals("NOT_CONFIRMED", view.outcomeCode()); assertEquals(0, files());
        assertFalse(identities.isVerified(subject(ana)));
        refused(403, "IDENTITY_ASSURANCE_REQUIRED", () -> identities.requireAssurance(subject(ana), AssuranceLevel.IA2));
    }
    @Test void anExpiredDocumentIsRejected() {
        engine.mrz = card("ESP", "BAA000589", dni(12345678), "800101", "200101");
        assertEquals("DOCUMENT_EXPIRED", verify(ana, AssuranceLevel.IA2).outcomeCode());
    }
    @Test void theSameDocumentOnTwoAccountsGoesToAPersonEvenAfterARenewalOrAKeyRotation() {
        assertEquals("VERIFIED", verify(ana, AssuranceLevel.IA3).status());
        keys = keys(2, 1, 2); wire();
        engine.document(12345678, "CCC123456");  // the same person's next card: only the personal number is the same
        assertEquals("VERIFIED", verify(ana, AssuranceLevel.IA3).status(), "one's own renewal is not a duplicate");
        assertEquals("PENDING_REVIEW", verify(pedro, AssuranceLevel.IA3).status());
        assertEquals(1, system("select count(*) from stir.identity_risk_signal where code='DOCUMENT_REUSED' and severity='REVIEW'", Integer.class));
        assertEquals(2, system("select count(distinct fingerprint_version) from stir.identity_document_fingerprint", Integer.class));
        assertEquals(by(security, () -> administration.retireFingerprints(user(security), 1)), 2);
    }
    @Test void aProviderThatDoesNotAnswerIsRetriedAndNeverBlamedOnThePerson() {
        var s = submitted(ana, AssuranceLevel.IA3);
        engine.down = true;
        process(s.id()); assertEquals("SUBMITTED", view(ana, s.id()).status()); assertEquals(4, files());
        process(s.id()); process(s.id());
        assertEquals("FAILED", view(ana, s.id()).status()); assertEquals("TRY_AGAIN", view(ana, s.id()).outcomeCode()); assertEquals(0, files());
        var again = start(ana, AssuranceLevel.IA3);
        refused(503, "IDENTITY_UNAVAILABLE", () -> upload(ana, again, EvidenceKind.SELFIE, picture()));
        engine.down = false;
        var third = submitted(pedro, AssuranceLevel.IA2);
        engine.down = true; process(third.id()); engine.down = false; process(third.id());
        assertEquals("VERIFIED", view(pedro, third.id()).status(), "an outage in between changes nothing");
    }
    @Test void aWorkerThatDiedIsReplacedAndTwoNeverWorkOnTheSame() {
        var s = submitted(ana, AssuranceLevel.IA2);
        assertTrue(by(null, () -> results.claim(s.id(), IdentityProcessor.STUCK)).isPresent());
        assertTrue(by(null, () -> results.claim(s.id(), IdentityProcessor.STUCK)).isEmpty());
        clock.forward(Duration.ofMinutes(6));
        assertEquals(List.of(s.id()), by(null, () -> purge.sweep(IdentityProcessor.STUCK)).toProcess());
        process(s.id());
        assertEquals("VERIFIED", view(ana, s.id()).status());
    }

    // --- sessions, uploads, replay ---
    @Test void aSessionExpiresIsSpentOnceAndBelongsToOnePerson() {
        var s = start(ana, AssuranceLevel.IA2);
        refused(409, "IDENTITY_SESSION_EXPIRED", () -> by(ana, () -> verifications.slot(user(ana), s.id(), "guess", EvidenceKind.DOCUMENT_FRONT)));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(pedro, () -> verifications.slot(user(pedro), s.id(), s.sessionToken(), EvidenceKind.DOCUMENT_FRONT)));
        refused(400, "IDENTITY_PICTURE_UNEXPECTED", () -> by(ana, () -> verifications.slot(user(ana), s.id(), s.sessionToken(), EvidenceKind.SELFIE)));
        refused(409, "IDENTITY_PICTURES_MISSING", () -> by(ana, () -> { verifications.submit(user(ana), s.id(), s.sessionToken()); return null; }));
        for (EvidenceKind kind : s.required()) upload(ana, s, kind, picture());
        by(ana, () -> { verifications.submit(user(ana), s.id(), s.sessionToken()); return null; });
        refused(409, "IDENTITY_SESSION_EXPIRED", () -> by(ana, () -> { verifications.submit(user(ana), s.id(), s.sessionToken()); return null; }));
        refused(409, "IDENTITY_IN_PROGRESS", () -> start(ana, AssuranceLevel.IA2));
        var late = start(pedro, AssuranceLevel.IA2);
        clock.forward(Duration.ofMinutes(21));
        refused(409, "IDENTITY_SESSION_EXPIRED", () -> upload(pedro, late, EvidenceKind.DOCUMENT_FRONT, picture()));
        assertFalse(everythingStored().contains(late.sessionToken()));
    }
    @Test void anUploadSlotWorksOnceBrieflyAndForItsOwner() {
        var s = start(ana, AssuranceLevel.IA2);
        var slot = by(ana, () -> verifications.slot(user(ana), s.id(), s.sessionToken(), EvidenceKind.DOCUMENT_FRONT));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(pedro, () -> processor.upload(user(pedro), s.id(), slot.uploadId(), slot.uploadToken(), picture())));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(ana, () -> processor.upload(user(ana), s.id(), slot.uploadId(), "guess", picture())));
        by(ana, () -> processor.upload(user(ana), s.id(), slot.uploadId(), slot.uploadToken(), picture()));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(ana, () -> processor.upload(user(ana), s.id(), slot.uploadId(), slot.uploadToken(), picture())));
        var late = by(ana, () -> verifications.slot(user(ana), s.id(), s.sessionToken(), EvidenceKind.DOCUMENT_BACK));
        clock.forward(Duration.ofMinutes(6));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(ana, () -> processor.upload(user(ana), s.id(), late.uploadId(), late.uploadToken(), picture())));
        refused(415, "IDENTITY_IMAGE_TYPE", () -> upload(ana, s, EvidenceKind.DOCUMENT_BACK, "../../etc/passwd <svg onload=alert(1)>                      ".getBytes()));
        upload(ana, s, EvidenceKind.DOCUMENT_FRONT, picture());
        assertEquals(1, files(), "a new picture replaces the old one, which is destroyed");
    }
    @Test void aPictureOfAPersonIsWorthNothingTheSecondTime() {
        byte[] selfie = picture();
        var s = start(ana, AssuranceLevel.IA3);
        upload(ana, s, EvidenceKind.SELFIE, selfie.clone());
        refused(409, "IDENTITY_PICTURE_USED", () -> upload(ana, s, EvidenceKind.SELFIE_CHALLENGE, selfie.clone()));
        by(ana, () -> { verifications.cancel(user(ana), s.id()); return null; });
        assertEquals(0, files());
        var stolen = start(pedro, AssuranceLevel.IA3);
        refused(409, "IDENTITY_PICTURE_USED", () -> upload(pedro, stolen, EvidenceKind.SELFIE, selfie.clone()));
        assertEquals(1, system("select count(*) from stir.identity_risk_signal where verification_id=? and code='REPLAY_SUSPECTED'", Integer.class, stolen.id()));
        for (EvidenceKind kind : stolen.required()) upload(pedro, stolen, kind, picture());
        by(pedro, () -> { verifications.submit(user(pedro), stolen.id(), stolen.sessionToken()); return null; });
        process(stolen.id());
        assertEquals("PENDING_REVIEW", view(pedro, stolen.id()).status(), "and the attempt is remembered");
    }
    @Test void consentAndLimitsComeFirst() {
        refused(400, "IDENTITY_CONSENT_REQUIRED", () -> by(ana, () -> verifications.start(user(ana), new IdentityVerificationService.StartRequest(AssuranceLevel.IA3, "ID_CARD", "ES", null))));
        refused(400, "IDENTITY_LEVEL_UNAVAILABLE", () -> start(ana, AssuranceLevel.IA4));
        refused(400, "IDENTITY_DOCUMENT_INVALID", () -> by(ana, () -> verifications.start(user(ana), new IdentityVerificationService.StartRequest(AssuranceLevel.IA3, "LIBRARY_CARD", "ES", "2026-1"))));
        for (int i = 0; i < 10; i++) start(ana, AssuranceLevel.IA2);
        refused(429, "IDENTITY_TOO_MANY_ATTEMPTS", () -> start(ana, AssuranceLevel.IA2));
        assertTrue(system("select count(*) from stir.identity_risk_signal where code='HIGH_VELOCITY'", Integer.class) > 0);
    }

    // --- review ---
    @Test void aReviewerSeesOnlyWhatTheyTookOnlyUntilTheyDecide() {
        configure(false, "INTERNAL");
        assertEquals("PENDING_REVIEW", verify(ana, AssuranceLevel.IA3).status());
        assertThrows(AccessDeniedException.class, () -> by(pedro, () -> reviews.queue(user(pedro))));
        assertThrows(AccessDeniedException.class, () -> by(authority, () -> reviews.queue(user(authority))), "naming reviewers does not make one");
        assertThrows(AccessDeniedException.class, () -> by(security, () -> reviews.queue(user(security))));
        var id = by(reviewer, () -> reviews.queue(user(reviewer))).getFirst().id();
        UUID picture = system("select id from stir.identity_evidence where verification_id=? and kind='SELFIE'", UUID.class, id);
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.picture(user(reviewer), id, picture)));
        refused(409, "IDENTITY_REVIEW_NOT_YOURS", () -> by(reviewer, () -> { reviews.decide(user(reviewer), id, new IdentityReviewService.DecisionRequest("APPROVE", "DOCUMENT_AND_PERSON_CHECKED", null)); return null; }));
        var review = by(reviewer, () -> reviews.take(user(reviewer), id));
        assertEquals(4, review.pictures().size()); assertFalse(review.toString().contains("12345678"));
        assertTrue(by(reviewer, () -> reviews.picture(user(reviewer), id, picture)).length > 100);
        by(authority, () -> administration.name(user(authority), pedro, Set.of(KYC_REVIEWER)));
        refused(409, "IDENTITY_REVIEW_TAKEN", () -> by(pedro, () -> reviews.take(user(pedro), id)));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(pedro, () -> reviews.picture(user(pedro), id, picture)));
        refused(400, "IDENTITY_REVIEW_INVALID", () -> by(reviewer, () -> { reviews.decide(user(reviewer), id, new IdentityReviewService.DecisionRequest("APPROVE", "looks like Anna Eriksson", null)); return null; }));
        by(reviewer, () -> { reviews.decide(user(reviewer), id, new IdentityReviewService.DecisionRequest("APPROVE", "DOCUMENT_AND_PERSON_CHECKED", null)); return null; });
        assertEquals("VERIFIED", view(ana, id).status()); assertEquals(0, files()); assertTrue(identities.hasAssurance(subject(ana), AssuranceLevel.IA3));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.picture(user(reviewer), id, picture)));
        assertEquals(1, system("select count(*) from stir.identity_audit_event where action='EVIDENCE_VIEWED' and actor_user_id=? and result='SELFIE'", Integer.class, reviewer));
    }
    @Test void nobodyReviewsThemselvesAndARejectionEndsThere() {
        configure(false, "INTERNAL");
        var own = verify(reviewer, AssuranceLevel.IA3);
        assertEquals(List.of(), by(reviewer, () -> reviews.queue(user(reviewer))));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.take(user(reviewer), own.id())));
        engine.document(87654321, "DDD123456");
        var other = verify(ana, AssuranceLevel.IA3);
        by(reviewer, () -> reviews.take(user(reviewer), other.id()));
        by(reviewer, () -> { reviews.decide(user(reviewer), other.id(), new IdentityReviewService.DecisionRequest("REJECT", "SUSPECTED_MISUSE", null)); return null; });
        assertEquals("NOT_CONFIRMED", view(ana, other.id()).outcomeCode(), "the reviewer's reason stays inside"); assertFalse(identities.isVerified(subject(ana)));
    }

    // --- isolation ---
    @Test void onePersonNeverReachesAnotherEvenIfAQueryForgetsToFilter() {
        var s = submitted(ana, AssuranceLevel.IA3);
        refused(404, "IDENTITY_NOT_FOUND", () -> view(pedro, s.id()));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(pedro, () -> { verifications.cancel(user(pedro), s.id()); return null; }));
        by(pedro, () -> {
            for (String table : List.of("identity_subject", "identity_verification", "identity_credential", "identity_evidence", "identity_upload_slot", "identity_document_fingerprint", "identity_risk_signal", "identity_audit_event"))
                assertEquals(0, jdbc.queryForObject("select count(*) from stir." + table, Integer.class), table);
            // Claiming to be an operator without being on the roster opens nothing.
            jdbc.queryForObject("select set_config('app.identity_scope','operator',true)", String.class);
            assertEquals(0, jdbc.queryForObject("select count(*) from stir.identity_verification", Integer.class));
            jdbc.queryForObject("select set_config('app.identity_scope','',true)", String.class);
            return null;
        });
        assertEquals(1, by(ana, () -> jdbc.queryForObject("select count(*) from stir.identity_verification", Integer.class)));
        assertEquals(0, by(ana, () -> jdbc.queryForObject("select count(*) from stir.identity_risk_signal", Integer.class)));
    }
    @Test void oneCommunityNeverReachesAnother() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana);
        tenant(UUID.randomUUID());
        assertTrue(identities.subjectOf(ana).isEmpty()); assertEquals(AssuranceLevel.IA0, identities.assurance(subject));
        for (String table : List.of("identity_subject", "identity_verification", "identity_credential", "identity_evidence", "identity_operator", "identity_settings", "identity_audit_event"))
            assertEquals(0, system("select count(*) from stir." + table, Integer.class), table + " under the system scope of another tenant");
        assertThrows(AccessDeniedException.class, () -> by(reviewer, () -> reviews.queue(user(reviewer))), "a role is held in one community");
        databaseRefuses("row-level security", () -> access.asSystem(() -> jdbc.update("insert into stir.identity_subject(id,tenant_id,user_id,status,created_at) values (?,?,?,'ACTIVE',now())", UUID.randomUUID(), tenant, pedro)));
    }
    @Test void aPlatformAdministratorHasNoAccessAtAll() {
        verify(ana, AssuranceLevel.IA3);
        for (String table : List.of("identity_subject", "identity_verification", "identity_credential", "identity_evidence", "identity_document_fingerprint", "identity_audit_event", "identity_operator"))
            databaseRefuses("permission denied", () -> { jdbc.execute("set local role idax_admin"); jdbc.queryForList("select * from stir." + table); });
        for (String table : List.of("identity_evidence", "identity_document_fingerprint", "identity_upload_slot"))
            databaseRefuses("permission denied", () -> { jdbc.execute("reset role"); jdbc.execute("set local role stir_auditor"); jdbc.queryForList("select * from stir." + table); });
        var superuser = user(UUID.randomUUID()); when(superuser.isSuperuser()).thenReturn(true);
        assertThrows(AccessDeniedException.class, () -> by(superuser.getUserId(), () -> administration.dashboard(superuser)));
        assertThrows(AccessDeniedException.class, () -> by(superuser.getUserId(), () -> administration.name(superuser, superuser.getUserId(), Set.of(KYC_REVIEWER))));
    }
    @Test void operatorRolesAreSeparateAndOnlyTheCommunityNamesThem() {
        assertThrows(AccessDeniedException.class, () -> by(pedro, () -> administration.name(user(pedro), pedro, Set.of(KYC_ADMIN))));
        refused(400, "IDENTITY_OPERATOR_INVALID", () -> by(authority, () -> administration.name(user(authority), UUID.randomUUID(), Set.of(KYC_ADMIN))));
        assertThrows(AccessDeniedException.class, () -> by(reviewer, () -> administration.configure(user(reviewer), new IdentityAdminService.SettingsRequest(true, true, "INTERNAL"))));
        assertThrows(AccessDeniedException.class, () -> by(admin, () -> administration.purgeAll(user(admin))));
        assertThrows(AccessDeniedException.class, () -> by(security, () -> administration.configure(user(security), new IdentityAdminService.SettingsRequest(true, true, "INTERNAL"))));
        by(authority, () -> administration.name(user(authority), admin, Set.of()));
        assertThrows(AccessDeniedException.class, () -> by(admin, () -> administration.dashboard(user(admin))));
        assertTrue(by(ana, () -> administration.roster(user(ana))).operators().stream().noneMatch(o -> o.userId().equals(admin)));
    }

    // --- credentials ---
    @Test void aCredentialEndsWhenRevokedOrExpiredAndNeverComesBack() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana), credential = system("select id from stir.identity_credential where subject_id=?", UUID.class, subject);
        assertDoesNotThrow(() -> identities.requireRecentAssurance(subject, AssuranceLevel.IA3, Duration.ofDays(30)));
        clock.forward(Duration.ofDays(31));
        refused(403, "IDENTITY_REVERIFICATION_REQUIRED", () -> identities.requireRecentAssurance(subject, AssuranceLevel.IA3, Duration.ofDays(30)));
        assertTrue(identities.isVerified(subject));
        by(admin, () -> administration.revoke(user(admin), credential));
        assertEquals(AssuranceLevel.IA0, identities.assurance(subject)); assertEquals(Map.of(), identities.getVerifiedClaims(subject));
        databaseRefuses("STIR_IDENTITY_CREDENTIAL_ENDED", () -> access.asSystem(() -> jdbc.update("update stir.identity_credential set status='ACTIVE',ended_at=null where id=?", credential)));
        verify(ana, AssuranceLevel.IA3);
        clock.forward(Duration.ofDays(366));
        assertEquals(AssuranceLevel.IA0, identities.assurance(subject), "out of date even before the sweep");
        assertEquals(1, by(null, () -> purge.sweep(IdentityProcessor.STUCK)).credentialsExpired());
        assertEquals(List.of(IdentityProof.Event.ISSUED, IdentityProof.Event.ENDED, IdentityProof.Event.ISSUED), proofs.stream().map(IdentityProof::event).toList());
    }
    @Test void aWeakerVerificationNeverLowersAStrongerCredential() {
        verify(ana, AssuranceLevel.IA3);
        assertEquals("VERIFIED", verify(ana, AssuranceLevel.IA2).status());
        assertEquals(AssuranceLevel.IA3, identities.assurance(subject(ana)));
    }
    @Test void noCredentialWithoutACompletedVerificationNorWithoutTheKey() {
        verify(ana, AssuranceLevel.IA2);
        UUID subject = subject(ana), verification = system("select id from stir.identity_verification", UUID.class);
        String insert = "insert into stir.identity_credential(id,tenant_id,subject_id,verification_id,provider,assurance_level,canonical_json,digest_sha256,signature,signing_key_version,credential_version,issued_at,expires_at,status) "
            + "values (?,?,?,?,'INTERNAL',?,'{}',repeat('a',64),'x',1,1,now(),now()+interval '1 year','ACTIVE')";
        access.asSystem(() -> jdbc.update("delete from stir.identity_credential"));
        databaseRefuses("STIR_IDENTITY_CREDENTIAL_WITHOUT_VERIFICATION", () -> access.asSystem(() -> jdbc.update(insert, UUID.randomUUID(), tenant, subject, verification, "IA3")));
        access.asSystem(() -> jdbc.update(insert, UUID.randomUUID(), tenant, subject, verification, "IA2"));
        assertEquals(AssuranceLevel.IA0, identities.assurance(subject), "a row written by hand is not signed, so it is worth nothing");
        databaseRefuses("STIR_IDENTITY_VERIFICATION_FINISHED", () -> access.asSystem(() -> jdbc.update("update stir.identity_verification set assurance_level='IA4' where id=?", verification)));
        databaseRefuses("STIR_IDENTITY_AUDIT_APPEND_ONLY", () -> access.asSystem(() -> jdbc.update("delete from stir.identity_audit_event")));
    }

    // --- retention ---
    @Test void noEvidenceOutlivesItsPeriodWhateverHappened() {
        var abandoned = start(ana, AssuranceLevel.IA3);
        upload(ana, abandoned, EvidenceKind.SELFIE, picture());
        configure(false, "INTERNAL");
        engine.document(87654321, "DDD123456");
        var waiting = verify(pedro, AssuranceLevel.IA3);
        assertEquals(5, files()); assertTrue(purge.status().healthy());
        clock.forward(Duration.ofMinutes(30));
        by(null, () -> purge.sweep(IdentityProcessor.STUCK));
        assertEquals("EXPIRED", view(ana, abandoned.id()).status()); assertEquals(4, files());
        clock.forward(Duration.ofDays(3));
        assertFalse(purge.status().healthy(), "late evidence is visible as a fault");
        by(null, () -> purge.sweep(IdentityProcessor.STUCK));
        assertEquals("REVIEW_EXPIRED", view(pedro, waiting.id()).outcomeCode()); assertEquals(0, files()); assertTrue(purge.status().healthy());
        assertEquals(0, system("select count(*) from stir.identity_evidence where wrapped_key is not null", Integer.class));
        databaseRefuses("STIR_IDENTITY_EVIDENCE_PURGED", () -> access.asSystem(() -> jdbc.update("update stir.identity_evidence set status='UPLOADED',wrapped_key='\\x00',purged_at=null")));
        // A file no row knows of goes by age alone.
        vault.files().put(UUID.randomUUID(), new byte[] {1});
        clock.forward(Duration.ofDays(4));
        assertEquals(1, purge.sweepFiles()); assertEquals(0, files());
    }
    @Test void theJobFindsEveryCommunityByIdAlone() {
        assertTrue(new KycEvidencePurgeJob.Tenants(jdbc).all().contains(tenant));
        databaseRefuses("permission denied", () -> { jdbc.execute("reset role"); jdbc.execute("set local role stir_identity_scheduler"); jdbc.queryForList("select enabled from stir.identity_settings"); });
    }

    // --- erasure ---
    @Test void erasureCutsTheLinkAndKeepsTheExclusion() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana);
        by(ana, () -> { verifications.erase(user(ana)); return null; });
        assertTrue(identities.subjectOf(ana).isEmpty()); assertEquals(AssuranceLevel.IA0, identities.assurance(subject));
        String stored = access.asSystem(() -> String.join("", jdbc.queryForList("select to_jsonb(s)::text from stir.identity_subject s union all select to_jsonb(v)::text from stir.identity_verification v "
            + "union all select to_jsonb(a)::text from stir.identity_audit_event a", String.class)));
        assertFalse(stored.contains(ana.toString()));
        assertEquals(0, system("select count(*) from stir.identity_credential", Integer.class));
        assertEquals(0, system("select count(*) from stir.identity_verification where claims_json is not null or document_country is not null", Integer.class));
        assertEquals("PENDING_REVIEW", verify(ana, AssuranceLevel.IA3).status(), "starting again with the same document is noticed");
        assertNotEquals(subject, subject(ana));
        clock.forward(Duration.ofDays(181));
        by(null, () -> purge.sweep(IdentityProcessor.STUCK));
        assertEquals(0, system("select count(*) from stir.identity_document_fingerprint where subject_id=?", Integer.class, subject), "and that memory ends too");
    }

    // --- incidents ---
    @Test void aCompromisedProviderTakesItsCredentialsWithIt() {
        verify(ana, AssuranceLevel.IA3);
        configure(true, SimulatedExternalProvider.KEY);
        var s = by(pedro, () -> verifications.start(user(pedro), new IdentityVerificationService.StartRequest(AssuranceLevel.IA3, null, null, "2026-1")));
        assertEquals(Set.of(), s.required());
        by(pedro, () -> { verifications.submit(user(pedro), s.id(), s.sessionToken()); return null; });
        process(s.id());
        assertEquals("VERIFIED", view(pedro, s.id()).status()); assertEquals(0, files(), "its pictures never came here");
        assertEquals(1, by(security, () -> administration.providerState(user(security), SimulatedExternalProvider.KEY, "COMPROMISED")));
        assertFalse(identities.isVerified(subject(pedro))); assertTrue(identities.isVerified(subject(ana)), "verified by another provider");
        refused(503, "IDENTITY_UNAVAILABLE", () -> start(pedro, AssuranceLevel.IA3));
        assertEquals("PROVIDER_COMPROMISED", system("select end_reason from stir.identity_credential where subject_id=?", String.class, subject(pedro)));
    }
    @Test void anExternalProviderCanFailOrRefuse() {
        configure(true, SimulatedExternalProvider.KEY);
        external[0] = new SimulatedExternalProvider("REJECTED", clock);
        var s = by(pedro, () -> verifications.start(user(pedro), new IdentityVerificationService.StartRequest(AssuranceLevel.IA3, null, null, "2026-1")));
        by(pedro, () -> { verifications.submit(user(pedro), s.id(), s.sessionToken()); return null; });
        process(s.id());
        assertEquals("REJECTED", view(pedro, s.id()).status());
        external[0] = new SimulatedExternalProvider("UNAVAILABLE", clock);
        var t = by(ana, () -> verifications.start(user(ana), new IdentityVerificationService.StartRequest(AssuranceLevel.IA3, null, null, "2026-1")));
        by(ana, () -> { verifications.submit(user(ana), t.id(), t.sessionToken()); return null; });
        for (int i = 0; i < 3; i++) process(t.id());
        assertEquals("FAILED", view(ana, t.id()).status());
    }
    @Test void theSwitchesWork() {
        verify(ana, AssuranceLevel.IA3);
        var open = start(pedro, AssuranceLevel.IA3);
        upload(pedro, open, EvidenceKind.SELFIE, picture());
        assertEquals(1, by(security, () -> administration.invalidateSessions(user(security)))); assertEquals(0, files());
        assertEquals("CANCELLED", view(pedro, open.id()).status());
        engine.document(87654321, "DDD123456"); configure(false, "INTERNAL");
        var waiting = verify(pedro, AssuranceLevel.IA3);
        assertEquals(4, by(security, () -> administration.purgeAll(user(security)))); assertEquals(0, files());
        assertEquals("TRY_AGAIN", view(pedro, waiting.id()).outcomeCode());
        assertEquals(1, by(security, () -> administration.forceReverification(user(security)))); assertFalse(identities.isVerified(subject(ana)));
        by(admin, () -> administration.configure(user(admin), new IdentityAdminService.SettingsRequest(false, false, "INTERNAL")));
        refused(503, "IDENTITY_UNAVAILABLE", () -> start(ana, AssuranceLevel.IA3));
        var dashboard = by(security, () -> administration.dashboard(user(security)));
        assertEquals(0L, dashboard.get("pendingReviews")); assertFalse(dashboard.toString().contains(ana.toString()));
        var log = by(security, () -> administration.audit(user(security), 0));
        assertTrue(log.stream().map(IdentityAdminService.AuditItem::action).toList().containsAll(List.of("SESSIONS_INVALIDATED", "EVIDENCE_PURGE_FORCED", "REVERIFICATION_FORCED", "CONFIGURATION_CHANGED")));
        assertFalse(by(admin, () -> administration.verifications(user(admin), null, 0)).toString().contains(ana.toString()));
    }
    @Test void aCommunityCannotOpenWithoutAReviewer() {
        by(authority, () -> administration.name(user(authority), reviewer, Set.of()));
        refused(409, "IDENTITY_REVIEWER_REQUIRED", () -> configure(true, "INTERNAL"));
    }

    // --- requirements ---
    @Test void theCommunityDecidesWhichOperationsNeedAnIdentity() {
        var policy = org.stir.reference.IdentityRequirementFixture.service(jdbc, () -> providers.reachable());
        var gate = new IdentityPolicyService(access, identities, policy);
        assertDoesNotThrow(() -> by(ana, () -> { gate.require(user(ana), Operation.LISTING_PUBLISH, null); return null; }), "nothing asks for one until it is decided");
        var rules = List.of(new org.stir.reference.IdentityRequirementPolicyService.Rule(Operation.LISTING_PUBLISH, AssuranceLevel.IA2, null, null),
            new org.stir.reference.IdentityRequirementPolicyService.Rule(Operation.HIGH_VALUE_TRADE, AssuranceLevel.IA3, 30, "500"));
        var request = new org.stir.reference.IdentityRequirementPolicyService.PolicyRequest(rules, "People asked for it", LocalDate.now().plusDays(90));
        assertThrows(AccessDeniedException.class, () -> by(ana, () -> policy.setDirect(user(ana), request)));
        refused(400, "IDENTITY_LEVEL_UNREACHABLE", () -> by(authority, () -> policy.setDirect(user(authority), new org.stir.reference.IdentityRequirementPolicyService.PolicyRequest(
            List.of(new org.stir.reference.IdentityRequirementPolicyService.Rule(Operation.OFFER_MAKE, AssuranceLevel.IA4, null, null)), "x", LocalDate.now().plusDays(9)))));
        by(authority, () -> policy.setDirect(user(authority), request));
        refused(403, "IDENTITY_ASSURANCE_REQUIRED", () -> by(ana, () -> { gate.require(user(ana), Operation.LISTING_PUBLISH, null); return null; }));
        by(ana, () -> { gate.require(user(ana), Operation.OFFER_MAKE, null); return null; });
        verify(ana, AssuranceLevel.IA2);
        by(ana, () -> { gate.require(user(ana), Operation.LISTING_PUBLISH, null); return null; });
    }
}
