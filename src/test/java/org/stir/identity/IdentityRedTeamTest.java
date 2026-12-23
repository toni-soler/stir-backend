package org.stir.identity;

import static org.junit.jupiter.api.Assertions.*;
import static org.stir.identity.IdentityAccess.Role.*;
import static org.stir.identity.IdentityFixtures.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.stir.identity.evidence.EvidenceKind;

/**
 * Attacks found or tried in the red team of 2026-12-23 (stir-doc docs/security/kyc-red-team.md), kept so they stay closed. "The
 * intruder writes in the database" means arbitrary SQL as the application's own role, with every scope it can set.
 */
class IdentityRedTeamTest extends IdentityPostgresSupport {
    private void sql(String sql, Object... args) { access.asSystem(() -> jdbc.update(sql, args)); }
    private void asOwner(String sql, Object... args) {
        jdbc.execute("reset role");
        try { jdbc.update(sql, args); } finally { jdbc.execute("set local role idax_app"); }
    }
    private IdentityVerificationService.VerificationView underReview(UUID person) { configure(false, "INTERNAL"); return verify(person, AssuranceLevel.IA3); }
    private void decide(UUID who, UUID id, String decision, String reason) {
        by(who, () -> { reviews.decide(user(who), id, new IdentityReviewService.DecisionRequest(decision, reason, null)); return null; });
    }

    // --- K: making a credential by writing in the database ---
    @Test void movingAVerifiedSubjectToAnotherAccountIsWorthNothing() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana);
        databaseRefuses("STIR_IDENTITY_SUBJECT_LINK", () -> sql("update stir.identity_subject set user_id=? where id=?", pedro, subject));
        // Even whoever owns the database and removes the guard: the credential names its holder, under the signature.
        asOwner("alter table stir.identity_subject disable trigger user");
        sql("update stir.identity_subject set user_id=? where id=?", pedro, subject);
        assertEquals(subject, subject(pedro));
        assertEquals(AssuranceLevel.IA0, identities.assurance(subject), "a genuine credential on somebody else's account");
        assertEquals(AssuranceLevel.IA0, by(pedro, () -> verifications.me(user(pedro))).assurance());
        refused(403, "IDENTITY_ASSURANCE_REQUIRED", () -> identities.requireAssurance(user(pedro), AssuranceLevel.IA2, null));
    }
    @Test void aRevokedCredentialCannotBeDeletedAndPutBack() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana);
        var stolen = access.asSystem(() -> jdbc.queryForMap("select * from stir.identity_credential where subject_id=?", subject));
        by(admin, () -> administration.revoke(user(admin), (UUID) stolen.get("id")));
        databaseRefuses("STIR_IDENTITY_CREDENTIAL_KEPT", () -> sql("delete from stir.identity_credential where subject_id=?", subject));
        asOwner("alter table stir.identity_credential disable trigger identity_credential_kept");
        sql("delete from stir.identity_credential where subject_id=?", subject);
        String again = "insert into stir.identity_credential(id,tenant_id,subject_id,verification_id,provider,assurance_level,canonical_json,digest_sha256,signature,signing_key_version,credential_version,issued_at,expires_at,status) "
            + "values (?,?,?,?,?,?,?,?,?,?,?,?,?,'ACTIVE')";
        clock.forward(Duration.ofDays(1));
        databaseRefuses("STIR_IDENTITY_CREDENTIAL_NOT_FRESH", () -> sql(again, stolen.get("id"), tenant, subject, stolen.get("verification_id"), "INTERNAL", "IA3", stolen.get("canonical_json"), stolen.get("digest_sha256"),
            stolen.get("signature"), stolen.get("signing_key_version"), 1, java.sql.Timestamp.from(clock.instant().plus(Duration.ofDays(3))), stolen.get("expires_at")));
    }
    @Test void aCopiedAnEditedOrAnUnsignedCredentialIsWorthNothing() {
        verify(ana, AssuranceLevel.IA3);
        engine.document(87654321, "DDD123456");
        verify(pedro, AssuranceLevel.IA2);
        assertEquals(AssuranceLevel.IA2, identities.assurance(subject(pedro)));
        asOwner("alter table stir.identity_credential disable trigger user");
        jdbc.execute("reset role");
        for (String attack : List.of(
                "update stir.identity_credential p set canonical_json=a.canonical_json,signature=a.signature,signing_key_version=a.signing_key_version,assurance_level='IA3' from stir.identity_credential a where a.subject_id='" + subject(ana) + "' and p.subject_id='" + subject(pedro) + "'",
                "update stir.identity_credential set canonical_json=replace(canonical_json,'\"IA2\"','\"IA3\"'),assurance_level='IA3' where subject_id='" + subject(pedro) + "'",
                "update stir.identity_credential set signature='' where subject_id='" + subject(pedro) + "'",
                "update stir.identity_credential set signing_key_version=99 where subject_id='" + subject(pedro) + "'",
                "update stir.identity_credential set canonical_json=regexp_replace(canonical_json,'\"expiresAt\":\"[0-9]+','\"expiresAt\":\"2099') where subject_id='" + subject(pedro) + "'")) {
            try {
                var before = connection.setSavepoint();
                assertEquals(1, access.asSystem(() -> jdbc.update(attack)), attack);
                assertEquals(AssuranceLevel.IA0, identities.assurance(subject(pedro)), attack);
                connection.rollback(before);
            } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
        }
        // The columns beside the signature may say what they like: only what was signed is believed.
        access.asSystem(() -> jdbc.update("update stir.identity_credential set assurance_level='IA4',expires_at='2099-01-01' where subject_id=?", subject(pedro)));
        assertEquals(AssuranceLevel.IA2, identities.assurance(subject(pedro)));
    }
    @Test void aVerificationWithoutItsPicturesCannotBePassedOffAsAnExternalOne() {
        var view = underReview(ana);
        by(reviewer, () -> reviews.take(user(reviewer), view.id()));
        asOwner("update stir.identity_verification set method='EXTERNAL' where id=?", view.id());
        by(null, () -> purge.purge(access.asSystem(() -> jdbc.queryForList("select id from stir.identity_evidence", UUID.class)), IdentityAccess.Actor.SYSTEM, "TEST"));
        refused(409, "IDENTITY_REVIEW_IMPOSSIBLE", () -> decide(reviewer, view.id(), "APPROVE", "DOCUMENT_AND_PERSON_CHECKED"));
    }
    @Test void everyRequiredPictureMustStillExistToApprove() throws Exception {
        var view = underReview(ana);
        by(reviewer, () -> reviews.take(user(reviewer), view.id()));
        UUID challenge = system("select id from stir.identity_evidence where kind='SELFIE_CHALLENGE'", UUID.class);
        Files.delete(directory.resolve("evidence").resolve(challenge + ".sealed"));
        refused(409, "IDENTITY_REVIEW_IMPOSSIBLE", () -> decide(reviewer, view.id(), "APPROVE", "DOCUMENT_AND_PERSON_CHECKED"));
    }

    // --- C, D: administrators and reviewers ---
    @Test void whoNamesReviewersCannotBeOneAndAReviewerHoldsNoOtherRole() {
        refused(409, "IDENTITY_REVIEWER_SEPARATE", () -> by(authority, () -> administration.name(user(authority), authority, Set.of(KYC_REVIEWER))));
        refused(409, "IDENTITY_REVIEWER_SEPARATE", () -> by(authority, () -> administration.name(user(authority), pedro, Set.of(KYC_REVIEWER, KYC_ADMIN))));
        by(authority, () -> administration.name(user(authority), authority, Set.of(KYC_ADMIN, SECURITY_ADMIN)));
        databaseRefuses("identity_operator_not_self_named", () -> jdbc.update("insert into stir.identity_operator(id,tenant_id,user_id,role,added_by_user_id,added_at) values (?,?,?,'KYC_REVIEWER',?,now())",
            UUID.randomUUID(), tenant, pedro, pedro));
    }
    @Test void anOperatorWhoIsNotAReviewerReachesNoEvidenceEvenBySql() {
        var view = underReview(ana);
        asOwner("update stir.identity_verification set reviewer_user_id=?,review_taken_at=now() where id=?", security, view.id());
        by(security, () -> {
            jdbc.queryForObject("select set_config('app.identity_scope','operator',true)", String.class);
            assertEquals(1, jdbc.queryForObject("select count(*) from stir.identity_verification", Integer.class));
            assertEquals(0, jdbc.queryForObject("select count(*) from stir.identity_evidence", Integer.class));
            return jdbc.queryForObject("select set_config('app.identity_scope','',true)", String.class);
        });
    }
    @Test void aReviewIsOverAtItsDeadlineNotAtTheNextSweep() {
        var view = underReview(ana);
        clock.forward(Duration.ofDays(3).minusMinutes(10));
        by(reviewer, () -> reviews.take(user(reviewer), view.id()));
        UUID picture = system("select id from stir.identity_evidence where kind='SELFIE'", UUID.class);
        clock.forward(Duration.ofMinutes(11));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.picture(user(reviewer), view.id(), picture)));
        refused(409, "IDENTITY_REVIEW_NOT_YOURS", () -> decide(reviewer, view.id(), "APPROVE", "DOCUMENT_AND_PERSON_CHECKED"));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.take(user(reviewer), view.id())));
    }
    @Test void aDecisionIsFinalAndARemovedReviewerIsOutAtOnce() {
        var view = underReview(ana);
        by(reviewer, () -> reviews.take(user(reviewer), view.id()));
        by(authority, () -> administration.name(user(authority), reviewer, Set.of()));
        UUID picture = system("select id from stir.identity_evidence where kind='SELFIE'", UUID.class);
        assertThrows(AccessDeniedException.class, () -> by(reviewer, () -> reviews.picture(user(reviewer), view.id(), picture)));
        assertThrows(AccessDeniedException.class, () -> decide(reviewer, view.id(), "APPROVE", "DOCUMENT_AND_PERSON_CHECKED"));
        by(authority, () -> administration.name(user(authority), reviewer, Set.of(KYC_REVIEWER)));
        decide(reviewer, view.id(), "REJECT", "SUSPECTED_MISUSE");
        refused(409, "IDENTITY_REVIEW_NOT_YOURS", () -> decide(reviewer, view.id(), "APPROVE", "DOCUMENT_AND_PERSON_CHECKED"));
        refused(404, "IDENTITY_NOT_FOUND", () -> by(reviewer, () -> reviews.take(user(reviewer), view.id())));
        assertEquals(AssuranceLevel.IA0, identities.assurance(subject(ana)));
    }

    // --- J: replay ---
    @Test void aSelfieIsTheSameSelfieWithOtherBytesAroundIt() throws Exception {
        byte[] selfie = picture();
        var s = start(ana, AssuranceLevel.IA3);
        upload(ana, s, EvidenceKind.SELFIE, selfie.clone());
        var padded = new ByteArrayOutputStream(); padded.write(selfie); padded.write("one more byte".getBytes(StandardCharsets.UTF_8));
        refused(409, "IDENTITY_PICTURE_USED", () -> upload(ana, s, EvidenceKind.SELFIE_CHALLENGE, padded.toByteArray()));
        var stolen = start(pedro, AssuranceLevel.IA3);
        refused(409, "IDENTITY_PICTURE_USED", () -> upload(pedro, stolen, EvidenceKind.SELFIE, padded.toByteArray()));
        // Taken out of its own session, a selfie stays used after the session that spent it is over.
        by(ana, () -> { verifications.cancel(user(ana), s.id()); return null; });
        clock.forward(Duration.ofDays(30));
        by(null, () -> purge.sweep(IdentityProcessor.STUCK));
        var later = start(pedro, AssuranceLevel.IA3);
        refused(409, "IDENTITY_PICTURE_USED", () -> upload(pedro, later, EvidenceKind.SELFIE, selfie.clone()));
    }
    @Test void aSlotAChallengeOrASessionOfAnotherVerificationOpensNothing() {
        var mine = start(ana, AssuranceLevel.IA3);
        var theirs = start(pedro, AssuranceLevel.IA3);
        var slot = by(ana, () -> verifications.slot(user(ana), mine.id(), mine.sessionToken(), EvidenceKind.SELFIE_CHALLENGE));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(pedro, () -> processor.upload(user(pedro), theirs.id(), slot.uploadId(), slot.uploadToken(), picture())));
        refused(409, "IDENTITY_SESSION_EXPIRED", () -> by(pedro, () -> verifications.slot(user(pedro), theirs.id(), mine.sessionToken(), EvidenceKind.SELFIE)));
        // Starting again spends the earlier session, its challenge and its slots.
        var again = start(ana, AssuranceLevel.IA3);
        refused(409, "IDENTITY_SESSION_EXPIRED", () -> by(ana, () -> verifications.slot(user(ana), mine.id(), mine.sessionToken(), EvidenceKind.SELFIE)));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(ana, () -> processor.upload(user(ana), mine.id(), slot.uploadId(), slot.uploadToken(), picture())));
        refused(409, "IDENTITY_UPLOAD_REFUSED", () -> by(ana, () -> processor.upload(user(ana), again.id(), slot.uploadId(), slot.uploadToken(), picture())));
    }

    // --- B: another community, by SQL and with every scope ---
    @Test void noStatementReachesAnotherCommunity() {
        var view = underReview(ana);
        verify(pedro, AssuranceLevel.IA3);
        UUID subject = subject(ana), theirs = tenant, evidence = system("select id from stir.identity_evidence where kind='SELFIE' and verification_id=?", UUID.class, view.id());
        var tables = access.asSystem(() -> jdbc.queryForList("select table_name from information_schema.tables where table_schema='stir' and table_name like 'identity%' order by 1", String.class));
        assertEquals(13, tables.size());
        tenant(UUID.randomUUID());
        for (String scope : List.of("", "system", "operator")) for (UUID who : List.of(ana, reviewer, security)) by(who, () -> {
            jdbc.queryForObject("select set_config('app.identity_scope',?,true)", String.class, scope);
            for (String table : tables) {
                assertEquals(0, jdbc.queryForObject("select count(*) from stir." + table + " where tenant_id='" + theirs + "'", Integer.class), table + " " + scope);
                assertEquals(0, jdbc.queryForObject("select count(*) from stir.identity_requirement_policy p full join stir." + table + " t on true where t.tenant_id='" + theirs + "'", Integer.class), "join " + table);
            }
            assertEquals(0, jdbc.update("update stir.identity_verification set status='CANCELLED',completed_at=now() where id=?", view.id()));
            assertEquals(0, jdbc.update("update stir.identity_evidence set retain_until=now()+interval '9 years' where id=?", evidence));
            assertEquals(0, jdbc.update("delete from stir.identity_evidence where id=?", evidence));
            assertEquals(0, jdbc.update("delete from stir.identity_audit_event"));
            assertEquals(0, jdbc.queryForList("select 1 where exists (select 1 from stir.identity_subject where user_id=?)", ana).size());
            return jdbc.queryForObject("select set_config('app.identity_scope','',true)", String.class);
        });
        // Hanging a row of this community from a subject of the other one: the foreign keys carry the tenant.
        databaseRefuses("violates foreign key", () -> sql("insert into stir.identity_verification(id,tenant_id,subject_id,provider,method,requested_assurance,status,session_expires_at,consent_version,created_at,completed_at) "
            + "values (?,?,?,'INTERNAL','EXTERNAL','IA3','CANCELLED',now(),'x',now(),now())", UUID.randomUUID(), IdentityAccess.tenant(), subject));
        databaseRefuses("row-level security", () -> sql("insert into stir.identity_operator(id,tenant_id,user_id,role,added_by_user_id,added_at) values (?,?,?,'KYC_REVIEWER',?,now())", UUID.randomUUID(), theirs, pedro, ana));
        // The one function that looks across communities answers ids and is closed to everybody else.
        databaseRefuses("permission denied", () -> { jdbc.execute("set local role idax_admin"); jdbc.queryForList("select * from stir.identity_tenants()"); });
    }

    // --- E, F: what a thief finds ---
    @Test void anErasedPersonCannotBeFoundAgainFromTheAuditChain() {
        verify(ana, AssuranceLevel.IA3);
        UUID subject = subject(ana), verification = system("select id from stir.identity_verification where subject_id=?", UUID.class, subject);
        by(ana, () -> { verifications.erase(user(ana)); return null; });
        jdbc.execute("reset role");
        // The thief knows the row as it is, the few accounts it could belong to, and the digest of what it was.
        String guess = "select count(*) from stir_audit.mutation_event e where e.table_name=? and encode(e.%s_row_digest,'hex') in (select encode(sha256(convert_to((to_jsonb(t)||?::jsonb)::text,'UTF8')),'hex') from stir.%s t where t.id=?)";
        for (UUID candidate : List.of(ana, pedro))
            assertEquals(0, jdbc.queryForObject(guess.formatted("new", "identity_subject"), Integer.class, "identity_subject",
                "{\"user_id\":\"" + candidate + "\",\"status\":\"ACTIVE\",\"erased_at\":null}", subject), "whose it was");
        for (String type : List.of("PASSPORT", "ID_CARD", "RESIDENCE_PERMIT")) for (String country : List.of("ES", "FR"))
            assertEquals(0, jdbc.queryForObject(guess.formatted("old", "identity_verification"), Integer.class, "identity_verification",
                "{\"document_type\":\"" + type + "\",\"document_country\":\"" + country + "\",\"declared_type\":\"" + type + "\",\"declared_country\":\"" + country
                    + "\",\"claims_json\":\"{\\\"ageOver18\\\":true,\\\"identityVerified\\\":true}\",\"face_score\":0.8000}", verification), "what document it was");
        jdbc.execute("set local role idax_app");
    }
    @Test void onlyTheProcessCanReadAnEvidenceFileAndEachHasItsOwnKey() throws Exception {
        underReview(ana);
        try (var list = Files.list(directory.resolve("evidence"))) {
            for (var file : list.toList()) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                assertTrue(file.getFileName().toString().matches("[0-9a-f-]{36}\\.sealed"));
            }
        }
        var wrapped = access.asSystem(() -> jdbc.queryForList("select encode(wrapped_key,'hex') from stir.identity_evidence", String.class));
        assertEquals(4, new HashSet<>(wrapped).size());
        // Every key opens its own picture and no other.
        var rows = access.asSystem(() -> jdbc.queryForList("select id,kind,wrapped_key,key_version from stir.identity_evidence"));
        for (var key : rows) for (var file : rows) {
            boolean own = key.get("id").equals(file.get("id"));
            if (own) assertNotNull(vault.read(tenant, (UUID) file.get("id"), EvidenceKind.valueOf((String) file.get("kind")), (byte[]) key.get("wrapped_key"), (Integer) key.get("key_version")));
            else assertThrows(IllegalStateException.class, () -> vault.read(tenant, (UUID) file.get("id"), EvidenceKind.valueOf((String) file.get("kind")), (byte[]) key.get("wrapped_key"), (Integer) key.get("key_version")));
        }
    }
}
