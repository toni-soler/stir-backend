package org.stir.identity;

import static org.junit.jupiter.api.Assertions.*;
import static org.stir.identity.IdentityFixtures.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.keys.*;

/** The whole flow with its keys in OpenBao: on PostgreSQL, through an outage, and coming from a keyring. */
class OpenBaoIdentityPostgresTest extends IdentityPostgresSupport {
    @TempDir static Path secrets;
    static OpenBaoTestServer bao;
    @BeforeAll static void startBao() { bao = new OpenBaoTestServer(secrets); bao.start(); }
    @AfterAll static void stopBao() { bao.stop(); }
    @BeforeEach void useIt() { keys = bao.keys(""); wire(); }

    /** What a rolled back transaction leaves: the tests share one connection, so the rollback is played by hand. */
    private void processRolledBack(UUID id) {
        try { var before = connection.setSavepoint(); process(id); connection.rollback(before); } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
    }

    @Test void theWholeWayWithKeysThatNeverLeave() {
        var s = submitted(ana, AssuranceLevel.IA3);
        var wrapped = access.asSystem(() -> jdbc.queryForList("select convert_from(wrapped_key,'UTF8') from stir.identity_evidence", String.class));
        assertEquals(4, new HashSet<>(wrapped).size()); assertTrue(wrapped.stream().allMatch(w -> w.startsWith("vault:v")));
        process(s.id());
        assertEquals("VERIFIED", view(ana, s.id()).status()); assertEquals(0, files());
        assertTrue(identities.hasAssurance(subject(ana), AssuranceLevel.IA3));
        assertTrue(system("select signing_key_version from stir.identity_credential", Integer.class) > OpenBaoKeyManagementService.OFFSET);
        assertEquals("PENDING_REVIEW", verify(pedro, AssuranceLevel.IA3).status(), "the same document on another account");
        String stored = everythingStored();
        for (String personal : List.of("12345678Z", "BAA000589", "ERIKSSON", "1980-01-01")) assertFalse(stored.contains(personal));
    }
    @Test void anOutagePausesAndNeitherRejectsNorApprovesNorKeepsPictures() {
        verify(ana, AssuranceLevel.IA3);
        configure(false, "INTERNAL");
        engine.document(87654321, "DDD123456");
        var reviewed = verify(pedro, AssuranceLevel.IA3);
        by(reviewer, () -> reviews.take(user(reviewer), reviewed.id()));
        engine.document(11111111, "EEE123456");
        var submitted = submitted(authority, AssuranceLevel.IA2);
        bao.pause();
        try {
            processRolledBack(submitted.id());
            assertEquals("SUBMITTED", view(authority, submitted.id()).status());
            refused(503, "IDENTITY_UNAVAILABLE", () -> by(reviewer, () -> {
                try {
                    var before = connection.setSavepoint();
                    try { reviews.decide(user(reviewer), reviewed.id(), new IdentityReviewService.DecisionRequest("APPROVE", "DOCUMENT_AND_PERSON_CHECKED", null)); } finally { connection.rollback(before); }
                } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
                return null;
            }));
            assertEquals("PENDING_REVIEW", view(pedro, reviewed.id()).status()); assertFalse(identities.isVerified(subject(pedro)));
            refused(503, "IDENTITY_UNAVAILABLE", () -> start(ana, AssuranceLevel.IA3));
            assertFalse(by(ana, () -> verifications.me(user(ana))).available());
            // Who is verified stays verified; who is not can still be rejected; and destruction needs no key.
            assertTrue(identities.hasAssurance(subject(ana), AssuranceLevel.IA3));
            by(reviewer, () -> { reviews.decide(user(reviewer), reviewed.id(), new IdentityReviewService.DecisionRequest("REJECT", "SUSPECTED_MISUSE", null)); return null; });
            assertEquals(2, files());
            clock.forward(Duration.ofHours(3));
            by(null, () -> purge.sweep(IdentityProcessor.STUCK));
            assertEquals(0, files()); assertTrue(purge.status().healthy());
            assertEquals("TRY_AGAIN", view(authority, submitted.id()).outcomeCode());
        } finally { bao.unpause(); }
    }
    @Test void aResultThatCannotBeSignedWaitsWithoutSpendingAnAttempt() {
        var s = submitted(ana, AssuranceLevel.IA3);
        bao.policies("stir-kyc-evidence,stir-kyc-fingerprint");
        try {
            keys = bao.keys(""); wire();
            for (int i = 0; i < 5; i++) {
                var claimed = by(null, () -> results.claim(s.id(), IdentityProcessor.STUCK)).orElseThrow();
                assertThrows(KeyServiceUnavailable.class, () -> keys.sign(new byte[] {1}));
                by(null, () -> { results.postpone(claimed); return null; });
                assertEquals("SUBMITTED", view(ana, s.id()).status());
            }
            assertEquals(4, files()); assertEquals(0, system("select attempts from stir.identity_verification where id=?", Integer.class, s.id()));
        } finally { bao.policies(OpenBaoTestServer.ALL); }
        keys = bao.keys(""); wire();
        process(s.id());
        assertEquals("VERIFIED", view(ana, s.id()).status());
    }
    @Test void comingFromAKeyringLosesNothingAndMakesNothingNewWithIt() {
        keys = keys(1, 1); wire();
        verify(ana, AssuranceLevel.IA3);
        configure(false, "INTERNAL");
        engine.document(87654321, "DDD123456");
        var waiting = verify(authority, AssuranceLevel.IA3);
        // The keyring stays only to read; the private half of its signing key is not even there.
        keys = bao.keys(keyring(1, 1).replaceAll("\"private\":\"[^\"]+\",", "")); wire();
        assertTrue(identities.hasAssurance(subject(ana), AssuranceLevel.IA3), "signed before, still believed");
        assertEquals(4, by(null, () -> purge.rewrap())); assertEquals(0, by(null, () -> purge.rewrap()));
        assertEquals(0, system("select count(*) from stir.identity_evidence where status<>'PURGED' and key_version<1000", Integer.class));
        // Its pictures no longer need the keyring at all.
        keys = bao.keys(""); wire();
        by(reviewer, () -> reviews.take(user(reviewer), waiting.id()));
        UUID selfie = system("select id from stir.identity_evidence where verification_id=? and kind='SELFIE'", UUID.class, waiting.id());
        assertTrue(by(reviewer, () -> reviews.picture(user(reviewer), waiting.id(), selfie)).length > 100);
        assertFalse(identities.isVerified(subject(ana)), "without the old public key nothing vouches for it");
        keys = bao.keys(keyring(1, 1)); wire();
        engine.document(12345678, "BAA000589");
        configure(true, "INTERNAL");
        assertEquals("PENDING_REVIEW", verify(pedro, AssuranceLevel.IA2).status(), "a document seen under the old key is still noticed");
        engine.document(22222222, "FFF123456");
        assertEquals("VERIFIED", verify(security, AssuranceLevel.IA2).status());
        assertTrue(system("select signing_key_version from stir.identity_credential where subject_id=?", Integer.class, subject(security)) > 1000);
        assertEquals(0, system("select count(*) from stir.identity_document_fingerprint where subject_id=? and fingerprint_version<1000", Integer.class, subject(security)));
    }
    @Test void destroyingTheFileOrTheKeyIsEachEnough() throws Exception {
        configure(false, "INTERNAL");
        verify(ana, AssuranceLevel.IA3);
        var row = access.asSystem(() -> jdbc.queryForMap("select id,kind,wrapped_key,key_version from stir.identity_evidence where kind='SELFIE'"));
        UUID id = (UUID) row.get("id");
        byte[] file = vault.files().get(id), wrapped = (byte[]) row.get("wrapped_key");
        int version = (Integer) row.get("key_version");
        assertNotNull(vault.read(tenant, id, EvidenceKind.SELFIE, wrapped, version));
        assertNull(vault.read(tenant, id, EvidenceKind.SELFIE, null, version), "the file without its key");
        // A thief copied both, and the row's old version lingers in the write-ahead log. Then the key is rotated, moved and retired.
        bao.bao("write", "-f", "transit-stir-kyc/keys/stir-kyc-evidence/rotate");
        keys = bao.keys(""); wire();
        assertEquals(4, by(null, () -> purge.rewrap()));
        String key = "transit-stir-kyc/keys/stir-kyc-evidence", first = String.valueOf(keys.wrappingVersion() - OpenBaoKeyManagementService.OFFSET);
        bao.bao("write", key + "/config", "min_encryption_version=" + first); bao.bao("write", key + "/config", "min_decryption_version=" + first); bao.bao("write", key + "/trim", "min_available_version=" + first);
        assertThrows(IllegalStateException.class, () -> vault.read(tenant, id, EvidenceKind.SELFIE, wrapped, version), "file and wrapped key, both stolen, and still nothing");
        assertArrayEquals(file, vault.files().get(id));
        var now = access.asSystem(() -> jdbc.queryForMap("select wrapped_key,key_version from stir.identity_evidence where id=?", id));
        assertNotNull(vault.read(tenant, id, EvidenceKind.SELFIE, (byte[]) now.get("wrapped_key"), (Integer) now.get("key_version")), "the review goes on");
    }
}
