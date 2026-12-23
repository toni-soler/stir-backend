package org.stir.identity;

import static org.junit.jupiter.api.Assertions.*;
import static org.stir.identity.IdentityFixtures.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.server.ResponseStatusException;
import org.stir.identity.IdentityVerificationDecisionEngine.Result;
import org.stir.identity.RiskSignal.Code;
import org.stir.identity.credential.*;
import org.stir.identity.credential.IdentityProofPublisher.IdentityProof;
import org.stir.identity.evidence.*;
import org.stir.identity.keys.LocalKeyManagementService;
import org.stir.identity.provider.*;

/** The parts of identity verification that need no database: reading, deciding, cryptography, hostile files. */
class IdentityUnitTest {
    static final LocalDate TODAY = LocalDate.of(2026, 12, 23);
    @TempDir Path directory;

    // --- machine-readable zone ---
    @Test void readsCardsAndPassportsAndTheSpanishPersonalNumber() {
        var card = MrzParser.parse(List.of(card("ESP", "BAA000589", dni(12345678), "800101", "350101")), TODAY).orElseThrow();
        assertEquals("ID_CARD", card.type()); assertEquals("ES", card.country()); assertEquals("BAA000589", card.number());
        assertEquals("12345678Z", card.nationalId()); assertEquals(LocalDate.of(1980, 1, 1), card.birth()); assertTrue(card.compositeVerified());
        var passport = MrzParser.parse(List.of(passport("ESP", "XDB012345", dni(12345678), "740812", "300415")), TODAY).orElseThrow();
        assertEquals("PASSPORT", passport.type()); assertEquals("12345678Z", passport.nationalId(), "the same person on another document"); assertTrue(passport.compositeVerified());
        var german = MrzParser.parse(List.of(passport("D<<", "C01X00T47", "", "640812", "270228")), TODAY).orElseThrow();
        assertEquals("DE", german.country()); assertNull(german.nationalId()); assertTrue(german.compositeVerified());
    }
    @Test void toleratesOcrConfusionsButNeverAWrongCheckDigit() {
        var lines = new ArrayList<>(card("ESP", "BAA000589", dni(12345678), "800101", "350101"));
        lines.set(1, lines.get(1).replace("800101", "8OO1O1"));
        assertTrue(MrzParser.parse(List.of(lines), TODAY).orElseThrow().compositeVerified());
        var cut = List.of(lines.get(0), lines.get(1).substring(0, 29), lines.get(2));
        assertFalse(MrzParser.parse(List.of(cut), TODAY).orElseThrow().compositeVerified(), "the overall digit was not read, and that is said");
        var wrong = List.of(lines.get(0).replace("BAA000589", "BAA000588"), lines.get(1), lines.get(2));
        assertTrue(MrzParser.parse(List.of(wrong), TODAY).isEmpty());
        assertTrue(MrzParser.parse(List.of(List.of("HELLO", "WORLD"), List.of()), TODAY).isEmpty());
        assertTrue(MrzParser.parse(List.of(card("XYZ", "BAA000589", "", "800101", "350101")), TODAY).isEmpty(), "no such country");
    }
    @Test void aWrongDniLetterIsNotAPersonalNumber() {
        assertNull(MrzParser.parse(List.of(card("ESP", "BAA000589", "12345678A", "800101", "350101")), TODAY).orElseThrow().nationalId());
    }
    @Test void personalDataNeverReachesAToString() {
        var mrz = MrzParser.parse(List.of(card("ESP", "BAA000589", dni(12345678), "800101", "350101")), TODAY).orElseThrow();
        var document = new ProviderOutcome.Document("ID_CARD", "ES", TODAY, true, "BAA000589", "12345678Z");
        String printed = mrz + " " + document + " " + new ProviderOutcome(document, null, null, List.of(), List.of()) + new FakeEngine().analyze(Map.of());
        assertFalse(printed.matches("(?s).*(12345678|BAA000589|1980|ERIKSSON).*"), printed);
    }

    // --- provider and decision ---
    ProviderOutcome check(FakeEngine engine, String type, String country, AssuranceLevel level) {
        engine.challenge = "TURN_LEFT";
        var clock = new MovingClock();
        return new InternalIdentityProvider(engine, properties().decision(), clock).processEvidence(
            new IdentityVerificationProvider.Evidence(UUID.randomUUID(), null, level, type, country, "TURN_LEFT", Map.of()));
    }
    static Set<Code> codes(ProviderOutcome outcome) { var codes = EnumSet.noneOf(Code.class); outcome.signals().forEach(s -> codes.add(s.code())); return codes; }
    static IdentityVerificationDecisionEngine.Decision decide(ProviderOutcome o, AssuranceLevel level, boolean automatic) { return new IdentityVerificationDecisionEngine().decide(level, o, o.signals(), automatic); }

    @Test void aCleanDocumentAndPersonIsVerifiedAtTheLevelAskedFor() {
        var outcome = check(new FakeEngine(), "ID_CARD", "ES", AssuranceLevel.IA3);
        assertEquals(Set.of(), codes(outcome));
        assertEquals(new IdentityVerificationDecisionEngine.Decision(Result.VERIFIED, AssuranceLevel.IA3, "VERIFIED"), decide(outcome, AssuranceLevel.IA3, true));
        assertEquals(Result.REVIEW, decide(outcome, AssuranceLevel.IA3, false).result(), "a community that wants a person to confirm gets one");
    }
    @Test void aDocumentAloneNeverReachesIa3() {
        var outcome = check(new FakeEngine(), "ID_CARD", "ES", AssuranceLevel.IA2);
        assertEquals(AssuranceLevel.IA2, decide(outcome, AssuranceLevel.IA2, true).assurance());
        assertNotEquals(Result.VERIFIED, decide(outcome, AssuranceLevel.IA3, true).result());
        assertNotEquals(Result.VERIFIED, decide(outcome, AssuranceLevel.IA4, true).result());
    }
    @Test void anotherPersonIsRejectedWithoutSayingWhy() {
        var engine = new FakeEngine(); engine.documentSelfie = 0.10;
        var outcome = check(engine, "ID_CARD", "ES", AssuranceLevel.IA3);
        assertEquals(Set.of(Code.FACE_MISMATCH), codes(outcome));
        assertEquals("NOT_CONFIRMED", decide(outcome, AssuranceLevel.IA3, true).outcomeCode());
        assertEquals("sface-test", outcome.face().modelVersion()); assertEquals(0.10, outcome.face().score());
    }
    @Test void doubtsGoToAPersonAndNotToARejection() {
        var uncertain = new FakeEngine(); uncertain.documentSelfie = 0.35;
        var still = new FakeEngine(); still.turn = 0.02;
        var otherSide = new FakeEngine(); otherSide.turn = -0.30;
        var someoneElseTurned = new FakeEngine(); someoneElseTurned.selfieChallenge = 0.10;
        for (var c : Map.of(uncertain, Code.FACE_UNCERTAIN, still, Code.LIVENESS_FAILED, otherSide, Code.LIVENESS_FAILED, someoneElseTurned, Code.LIVENESS_FAILED).entrySet()) {
            var outcome = check(c.getKey(), "ID_CARD", "ES", AssuranceLevel.IA3);
            assertEquals(Set.of(c.getValue()), codes(outcome)); assertEquals(Result.REVIEW, decide(outcome, AssuranceLevel.IA3, true).result());
        }
        assertEquals(Set.of(Code.COUNTRY_MISMATCH), codes(check(new FakeEngine(), "ID_CARD", "FR", AssuranceLevel.IA3)));
        assertEquals(Set.of(Code.TYPE_MISMATCH), codes(check(new FakeEngine(), "PASSPORT", "ES", AssuranceLevel.IA3)));
    }
    @Test void whatIsPrintedMustAgreeWithWhatIsCoded() {
        var engine = new FakeEngine(); engine.printed = List.of("87654321X", "SPECIMEN");
        assertEquals(Set.of(Code.OCR_MISMATCH), codes(check(engine, "ID_CARD", "ES", AssuranceLevel.IA2)));
        engine.printed = List.of("123456782");  // the letter misread as a digit
        assertEquals(Set.of(), codes(check(engine, "ID_CARD", "ES", AssuranceLevel.IA2)));
        var french = new FakeEngine(); french.mrz = new ArrayList<>(card("FRA", "X4RTBPFW4", "", "800101", "350101"));
        french.printed = List.of("X4RTBPFW4");
        assertEquals(Set.of(), codes(check(french, "ID_CARD", "FR", AssuranceLevel.IA2)));
        french.mrz.set(1, french.mrz.get(1).substring(0, 29));
        assertEquals(Set.of(Code.OCR_MISMATCH), codes(check(french, "ID_CARD", "FR", AssuranceLevel.IA2)), "nothing else confirms the reading");
    }
    @Test void whatThePersonCanFixIsSaidPlainly() {
        var expired = new FakeEngine(); expired.mrz = card("ESP", "BAA000589", dni(12345678), "800101", "200101");
        var blurred = new FakeEngine(); blurred.mrz = List.of("NOTHING", "READABLE", "HERE<<<<<<<<<<");
        var crowd = new FakeEngine(); crowd.selfieFaces = 2;
        assertEquals("DOCUMENT_EXPIRED", decide(check(expired, "ID_CARD", "ES", AssuranceLevel.IA3), AssuranceLevel.IA3, true).outcomeCode());
        assertEquals("DOCUMENT_UNREADABLE", decide(check(blurred, "ID_CARD", "ES", AssuranceLevel.IA3), AssuranceLevel.IA3, true).outcomeCode());
        assertEquals("FACE_NOT_VISIBLE", decide(check(crowd, "ID_CARD", "ES", AssuranceLevel.IA3), AssuranceLevel.IA3, true).outcomeCode());
    }
    @Test void theAdultClaimIsDerivedAndTheBirthDateIsNot() {
        var minor = new FakeEngine(); minor.mrz = card("ESP", "BAA000589", dni(12345678), "150101", "350101");
        assertEquals(false, check(minor, "ID_CARD", "ES", AssuranceLevel.IA2).document().ageOver18());
        for (var field : ProviderOutcome.Document.class.getRecordComponents()) assertFalse(field.getName().toLowerCase().contains("birth"));
    }

    // --- cryptography ---
    @Test void aSealedPictureOpensOnlyInItsOwnContextAndOnlyWithItsKey() {
        var vault = new EvidenceVault(keys(1, 1), new FileEvidenceStore(directory.toString()));
        UUID tenant = UUID.randomUUID(), id = UUID.randomUUID();
        byte[] picture = "a face".getBytes(StandardCharsets.UTF_8);
        var sealed = vault.store(tenant, id, EvidenceKind.SELFIE, picture);
        assertArrayEquals(picture, vault.read(tenant, id, EvidenceKind.SELFIE, sealed.wrappedKey(), sealed.keyVersion()));
        assertThrows(IllegalStateException.class, () -> vault.read(UUID.randomUUID(), id, EvidenceKind.SELFIE, sealed.wrappedKey(), sealed.keyVersion()), "another tenant");
        assertThrows(IllegalStateException.class, () -> vault.read(tenant, id, EvidenceKind.DOCUMENT_FRONT, sealed.wrappedKey(), sealed.keyVersion()), "another kind");
        assertFalse(new String(vault.files().get(id), StandardCharsets.ISO_8859_1).contains("a face"));
        assertNull(vault.read(tenant, id, EvidenceKind.SELFIE, null, 1), "without the wrapped key the file is noise");
        var rotated = new EvidenceVault(keys(2, 1, 2), vault.files());
        assertArrayEquals(picture, rotated.read(tenant, id, EvidenceKind.SELFIE, sealed.wrappedKey(), 1), "evidence in flight survives a rotation");
        assertTrue(vault.destroy(id)); assertNull(vault.files().get(id));
    }
    @Test void fingerprintsAreKeyedVersionedAndSeparatedByPurpose() {
        byte[] number = "ES|12345678Z".getBytes(StandardCharsets.UTF_8);
        var old = keys(1, 1).mac("tenant-a", number);
        assertEquals(old.value(), keys(2, 1, 2).mac(1, "tenant-a", number), "an old fingerprint can still be compared");
        assertNotEquals(old.value(), keys(2, 1, 2).mac("tenant-a", number).value());
        assertNotEquals(old.value(), keys(1, 1).mac("tenant-b", number).value(), "communities cannot be correlated");
        assertNotEquals(old.value(), org.stir.negotiation.CanonicalJson.sha256Hex(number));
    }
    @Test void aCredentialIsBelievedOnlyWhileItsSignatureSubjectAndDatesHold() {
        var keys = keys(1, 1);
        UUID tenant = UUID.randomUUID(), subject = UUID.randomUUID(), account = UUID.randomUUID();
        Instant now = Instant.now();
        var c = new CredentialIssuer(keys, "osTRIS Identity").issue(tenant, subject, account, AssuranceLevel.IA2, Map.of("identityVerified", true), "DOCUMENT", now, now.plusSeconds(3600));
        var verifier = new CredentialVerifier(keys);
        assertEquals(AssuranceLevel.IA2, verifier.verify(c.canonicalJson(), c.signature(), 1, tenant, subject, account, now).orElseThrow().assurance());
        assertTrue(verifier.verify(c.canonicalJson().replace("IA2", "IA4"), c.signature(), 1, tenant, subject, account, now).isEmpty(), "a raised level");
        assertTrue(verifier.verify(c.canonicalJson(), c.signature(), 1, tenant, UUID.randomUUID(), account, now).isEmpty(), "someone else's");
        assertTrue(verifier.verify(c.canonicalJson(), c.signature(), 1, UUID.randomUUID(), subject, account, now).isEmpty(), "another community's");
        assertTrue(verifier.verify(c.canonicalJson(), c.signature(), 1, tenant, subject, UUID.randomUUID(), now).isEmpty(), "the subject moved to another account");
        assertTrue(verifier.verify(c.canonicalJson(), c.signature(), 1, tenant, subject, account, now.plusSeconds(3601)).isEmpty(), "out of date");
        assertTrue(new CredentialVerifier(keys(2, 2)).verify(c.canonicalJson(), c.signature(), 1, tenant, subject, account, now).isEmpty(), "signed by a key removed after a leak");
        assertFalse(c.canonicalJson().matches("(?s).*(12345678|ERIKSSON|1980).*"));
    }
    @Test void abrokenKeyringStopsWithoutQuotingIt() {
        String secret = b64(new byte[31]);
        for (String keyring : List.of("", "{}", "not json " + secret, keyring(3, 1), keyring(1, 1).replaceFirst("\"1\":\"[^\"]+\"", "\"1\":\"" + secret + "\""))) {
            var e = assertThrows(IllegalStateException.class, () -> new LocalKeyManagementService(keyring));
            assertFalse(e.getMessage().contains(secret)); assertNull(e.getCause());
        }
    }
    @Test void onlyDigestsCanLeaveForALedger() {
        String digest = "a".repeat(64);
        assertDoesNotThrow(() -> new IdentityProof(IdentityProof.Event.ISSUED, digest, digest, "osTRIS Identity", 1, Instant.now()));
        for (String personal : List.of("12345678Z", "Anna Maria Eriksson", "anna@example.org", UUID.randomUUID().toString()))
            assertThrows(IllegalArgumentException.class, () -> new IdentityProof(IdentityProof.Event.ISSUED, personal, digest, "osTRIS Identity", 1, Instant.now()));
        assertEquals(Set.of("event", "credentialDigest", "verificationDigest", "issuer", "version", "timestamp"),
            Arrays.stream(IdentityProof.class.getRecordComponents()).map(java.lang.reflect.RecordComponent::getName).collect(java.util.stream.Collectors.toSet()), "a new field needs a reason");
    }

    // --- hostile files ---
    void refused(int status, String code, byte[] file) {
        var e = assertThrows(ResponseStatusException.class, () -> new UploadInspector(properties().upload()).check(file));
        assertEquals(status, e.getStatusCode().value()); assertTrue(e.getReason().startsWith(code + ":"), e.getReason());
    }
    @Test void onlyRealPicturesOfABoundedSizePass() {
        var inspector = new UploadInspector(properties().upload());
        assertDoesNotThrow(() -> inspector.check(picture("png", 400, 300)));
        assertDoesNotThrow(() -> inspector.check(picture("jpg", 640, 480)));
        refused(400, "IDENTITY_IMAGE_REQUIRED", new byte[0]);
        refused(400, "IDENTITY_IMAGE_TOO_SMALL", picture("png", 200, 900));
        refused(413, "IDENTITY_IMAGE_TOO_LARGE", new byte[(8 << 20) + 1]);
        for (String hostile : List.of("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", "%PDF-1.7 /JavaScript", "PK\u0003\u0004zipzipzip", "GIF89a", "MZ\u0090", "../../etc/passwd",
                "RIFF0000WEBPVP8 ")) refused(415, "IDENTITY_IMAGE_TYPE", (hostile + " ".repeat(100)).getBytes(StandardCharsets.ISO_8859_1));
    }
    @Test void aBombIsRefusedByItsHeaderBeforeAnythingDecodesIt() {
        byte[] png = picture("png", 400, 400);
        java.nio.ByteBuffer.wrap(png).putInt(16, 60_000).putInt(20, 60_000);
        refused(413, "IDENTITY_IMAGE_TOO_LARGE", png);
        java.nio.ByteBuffer.wrap(png).putInt(16, -1).putInt(20, -1);
        refused(413, "IDENTITY_IMAGE_TOO_LARGE", png);
        byte[] truncated = Arrays.copyOf(picture("jpg", 640, 480), 40);
        refused(415, "IDENTITY_IMAGE_TYPE", truncated);
        byte[] fake = Arrays.copyOf(new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0, 0, 0}, 200);
        refused(415, "IDENTITY_IMAGE_TYPE", fake);
    }
    @Test void ageAloneRemovesAFile() throws Exception {
        var store = new FileEvidenceStore(directory.resolve("evidence").toString());
        UUID old = UUID.randomUUID(), fresh = UUID.randomUUID();
        store.put(old, new byte[] {1}); store.put(fresh, new byte[] {2});
        Files.setLastModifiedTime(directory.resolve("evidence").resolve(old + ".sealed"), FileTime.from(Instant.now().minus(Duration.ofDays(4))));
        assertEquals(1, store.countWrittenBefore(Instant.now().minus(Duration.ofDays(3))));
        assertEquals(1, store.deleteWrittenBefore(Instant.now().minus(Duration.ofDays(3))));
        assertNull(store.get(old)); assertNotNull(store.get(fresh));
        assertThrows(IllegalStateException.class, () -> store.put(fresh, new byte[] {3}), "a file is never overwritten");
    }
    @Test void theSimulatorNeverRunsInProduction() {
        var p = properties();
        var simulated = new IdentityProperties(true, p.issuer(), "", p.keys(), "", p.engine(), p.retention(), p.session(), p.upload(), p.decision(), new IdentityProperties.Simulator(true, "VERIFIED"));
        @SuppressWarnings("unchecked") var none = (org.springframework.beans.factory.ObjectProvider<IdentityVerificationProvider>) org.mockito.Mockito.mock(org.springframework.beans.factory.ObjectProvider.class);
        org.mockito.Mockito.when(none.orderedStream()).thenAnswer(i -> java.util.stream.Stream.empty());
        var access = new IdentityAccess(null, Clock.systemUTC());
        assertThrows(IllegalStateException.class, () -> new IdentityConfiguration().identityProviders(access, simulated, new FakeEngine(), keys(1, 1), none, true));
        assertEquals(2, new IdentityConfiguration().identityProviders(access, simulated, new FakeEngine(), keys(1, 1), none, false).all().size());
        assertEquals(1, new IdentityConfiguration().identityProviders(access, p, new FakeEngine(), keys(1, 1), none, true).all().size());
        assertThrows(IllegalStateException.class, () -> new IdentityConfiguration().identityKeys(p, new io.micrometer.core.instrument.simple.SimpleMeterRegistry()), "enabled without a keyring");
    }
}
