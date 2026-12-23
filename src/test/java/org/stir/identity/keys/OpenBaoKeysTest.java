package org.stir.identity.keys;

import static org.junit.jupiter.api.Assertions.*;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

/** The key service against a real OpenBao, with STIR's real policies (stir-doc OPENBAO_KYC_INTEGRATION.md). */
@org.testcontainers.junit.jupiter.Testcontainers
class OpenBaoKeysTest {
    @TempDir static Path secrets;
    static OpenBaoTestServer bao;
    static final byte[] CONTEXT = "tenant|row|SELFIE".getBytes(StandardCharsets.UTF_8), OTHER = "tenant|another|SELFIE".getBytes(StandardCharsets.UTF_8);
    OpenBaoKeyManagementService keys;
    @BeforeAll static void start() { bao = new OpenBaoTestServer(secrets); bao.start(); }
    @AfterAll static void stop() { bao.stop(); }
    @BeforeEach void fresh() { keys = bao.keys(""); }

    static void down(String code, org.junit.jupiter.api.function.Executable work) {
        var e = assertThrows(KeyServiceUnavailable.class, work);
        assertEquals(code, e.code()); assertEquals(503, e.getStatusCode().value());
        assertFalse(e.getMessage().contains("localhost") || e.getMessage().contains("stir-kyc"), "where the keys are is nobody's business");
    }

    @Test void everyPictureKeyIsItsOwnAndOpensOnlyInItsPlace() {
        var a = keys.newDataKey(CONTEXT); var b = keys.newDataKey(CONTEXT);
        assertEquals(32, a.plaintext().length); assertFalse(Arrays.equals(a.plaintext(), b.plaintext()));
        assertTrue(new String(a.wrapped()).startsWith("vault:v")); assertTrue(a.version() > OpenBaoKeyManagementService.OFFSET);
        assertArrayEquals(a.plaintext(), keys.unwrap(a.wrapped(), a.version(), CONTEXT));
        assertThrows(IllegalStateException.class, () -> keys.unwrap(a.wrapped(), a.version(), OTHER), "moved to another row");
        byte[] edited = a.wrapped().clone(); edited[edited.length - 5] ^= 1;
        assertThrows(IllegalStateException.class, () -> keys.unwrap(edited, a.version(), CONTEXT));
        assertThrows(IllegalStateException.class, () -> keys.unwrap(a.wrapped(), 1, CONTEXT), "a keyring version without that keyring");
    }
    @Test void rotatingRewrappingAndRetiringEndsEveryOldCopyOfAKey() {
        var before = keys.newDataKey(CONTEXT);
        bao.bao("write", "-f", "transit-stir-kyc/keys/stir-kyc-evidence/rotate");
        keys = bao.keys("");
        assertArrayEquals(before.plaintext(), keys.unwrap(before.wrapped(), before.version(), CONTEXT), "pictures in flight survive a rotation");
        assertTrue(keys.wrappingVersion() > before.version());
        var moved = keys.rewrap(before.wrapped(), before.version(), CONTEXT);
        assertEquals(keys.wrappingVersion(), moved.version()); assertArrayEquals(before.plaintext(), keys.unwrap(moved.wrapped(), moved.version(), CONTEXT));
        String first = String.valueOf(moved.version() - OpenBaoKeyManagementService.OFFSET), key = "transit-stir-kyc/keys/stir-kyc-evidence";
        bao.bao("write", key + "/config", "min_encryption_version=" + first); bao.bao("write", key + "/config", "min_decryption_version=" + first); bao.bao("write", key + "/trim", "min_available_version=" + first);
        assertThrows(IllegalStateException.class, () -> keys.unwrap(before.wrapped(), before.version(), CONTEXT), "a copy kept in a snapshot is noise now");
        assertArrayEquals(before.plaintext(), keys.unwrap(moved.wrapped(), moved.version(), CONTEXT));
    }
    @Test void fingerprintsAreKeyedVersionedAndNeverPlainHashes() throws Exception {
        byte[] number = "ES|12345678Z".getBytes(StandardCharsets.UTF_8);
        var tag = keys.mac("tenant-a", number);
        assertTrue(tag.value().matches("[0-9a-f]{64}")); assertEquals(tag.value(), keys.mac("tenant-a", number).value());
        assertNotEquals(tag.value(), keys.mac("tenant-b", number).value());
        for (byte[] guess : List.of(number, "tenant-a\0ES|12345678Z".getBytes(StandardCharsets.UTF_8))) {
            byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(guess);
            assertNotEquals(tag.value(), HexFormat.of().formatHex(hash));
        }
        bao.bao("write", "-f", "transit-stir-kyc/keys/stir-kyc-document-fingerprint/rotate");
        keys = bao.keys("");
        assertTrue(keys.macVersions().contains(tag.version())); assertEquals(tag.value(), keys.mac(tag.version(), "tenant-a", number), "an earlier fingerprint can still be compared");
        assertNotEquals(tag.value(), keys.mac("tenant-a", number).value());
    }
    @Test void aSignatureOutlivesARotationAndNotTheRetirementOfItsKey() {
        byte[] credential = "{\"assurance\":\"IA3\"}".getBytes(StandardCharsets.UTF_8);
        var old = keys.sign(credential);
        assertTrue(keys.verify(old.version(), credential, old.value()));
        assertFalse(keys.verify(old.version(), "{\"assurance\":\"IA4\"}".getBytes(StandardCharsets.UTF_8), old.value()));
        for (int version : new int[] {0, 1, -1, old.version() + 1, 99999}) assertFalse(keys.verify(version, credential, old.value()), "key id " + version);
        for (String forged : new String[] {null, "", "x", "A".repeat(86), old.value().substring(1)}) assertFalse(keys.verify(old.version(), credential, forged));
        String key = "transit-stir-kyc/keys/stir-kyc-credential-signing";
        bao.bao("write", "-f", key + "/rotate");
        keys = bao.keys("");
        var now = keys.sign(credential);
        assertEquals(old.version() + 1, now.version()); assertTrue(keys.verify(old.version(), credential, old.value())); assertTrue(keys.verify(now.version(), credential, now.value()));
        bao.bao("write", key + "/config", "min_decryption_version=" + (now.version() - OpenBaoKeyManagementService.OFFSET));
        keys = bao.keys("");
        assertFalse(keys.verify(old.version(), credential, old.value())); assertTrue(keys.verify(now.version(), credential, now.value()));
    }

    // --- when it does not work ---
    @Test void whileItDoesNotAnswerNothingIsImprovisedAndNobodyWaitsLong() {
        var tag = keys.sign(CONTEXT); var wrapped = keys.newDataKey(CONTEXT); assertTrue(keys.available());
        bao.pause();
        try {
            for (int i = 0; i < OpenBaoClient.FAILURES_TO_OPEN; i++) down("KEY_SERVICE_TIMEOUT", () -> keys.newDataKey(CONTEXT));
            long started = System.nanoTime();
            for (int i = 0; i < 200; i++) {
                down("KEY_SERVICE_PAUSED", () -> keys.newDataKey(CONTEXT)); down("KEY_SERVICE_PAUSED", () -> keys.unwrap(wrapped.wrapped(), wrapped.version(), CONTEXT));
                down("KEY_SERVICE_PAUSED", () -> keys.mac("x", CONTEXT)); down("KEY_SERVICE_PAUSED", () -> keys.sign(CONTEXT));
                assertFalse(keys.available());
            }
            assertTrue(Duration.ofNanos(System.nanoTime() - started).toMillis() < 1000, "the breaker answers, not the network");
            assertTrue(keys.verify(tag.version(), CONTEXT, tag.value()), "people already verified do not notice");
            down("KEY_SERVICE_TIMEOUT", () -> bao.keys("").verify(tag.version(), CONTEXT, tag.value()));  // not "not verified": not known
        } finally { bao.unpause(); }
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> { while (true) try { keys.newDataKey(CONTEXT); return; } catch (KeyServiceUnavailable wait) { Thread.sleep(200); } });
        assertTrue(keys.available());
    }
    @Test void aSealedServiceIsClosed() {
        var log = bao.getLogs();
        String unseal = log.substring(log.indexOf("Unseal Key: ") + 12).split("\\s")[0];
        assertDoesNotThrow(() -> keys.sign(CONTEXT));
        bao.bao("operator", "seal");
        try { down("KEY_SERVICE_SEALED", () -> keys.sign(CONTEXT)); down("KEY_SERVICE_SEALED", () -> bao.keys("").mac("x", CONTEXT)); }
        finally { bao.bao("operator", "unseal", unseal); }
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> { while (true) try { keys.sign(CONTEXT); return; } catch (KeyServiceUnavailable wait) { Thread.sleep(200); } });
    }
    @Test void anotherCertificateOrAnotherNameIsNotTheService() throws Exception {
        Path other = secrets.resolve("other-ca");
        var store = secrets.resolve("other.p12").toString();
        for (var command : List.of(List.of("-genkeypair", "-alias", "x", "-keyalg", "EC", "-dname", "CN=another", "-keystore", store, "-storepass", "changeit", "-storetype", "PKCS12"),
                List.of("-exportcert", "-rfc", "-alias", "x", "-keystore", store, "-storepass", "changeit", "-file", other.toString()))) {
            var all = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "keytool").toString())); all.addAll(command);
            assertEquals(0, new ProcessBuilder(all).inheritIO().start().waitFor());
        }
        down("KEY_SERVICE_TLS", () -> new OpenBaoKeyManagementService(bao.config(bao.address(), other), "", new SimpleMeterRegistry()).sign(CONTEXT));
        String elsewhere = bao.address().replace("localhost", "127.0.0.2");  // the same server under a name its certificate does not carry
        down("KEY_SERVICE_TLS", () -> new OpenBaoKeyManagementService(bao.config(elsewhere, secrets.resolve("ca")), "", new SimpleMeterRegistry()).sign(CONTEXT));
        for (String address : List.of("", bao.address().replace("https", "http"), "https://user:pass@localhost", "localhost:8200"))
            assertThrows(IllegalStateException.class, () -> new OpenBaoKeyManagementService(bao.config(address, secrets.resolve("ca")), "", new SimpleMeterRegistry()));
        assertThrows(IllegalStateException.class, () -> new OpenBaoKeyManagementService(bao.config(bao.address(), secrets.resolve("role")), "", new SimpleMeterRegistry()), "a CA file that is not one");
    }
    @Test void eachPermissionCanBeTakenAwayAloneAndAStolenTokenDiesWithoutStoppingStir() {
        var wrapped = keys.newDataKey(CONTEXT);
        bao.revokeTokens();
        // A token this young is not replaced on the first refusal; the next login is.
        assertTimeoutPreemptively(Duration.ofSeconds(40), () -> { while (true) try { keys.sign(CONTEXT); return; } catch (KeyServiceUnavailable e) { assertEquals("KEY_SERVICE_DENIED", e.code()); Thread.sleep(500); } });
        try {
            bao.policies("stir-kyc-evidence,stir-kyc-fingerprint");
            keys = bao.keys("");
            assertArrayEquals(wrapped.plaintext(), keys.unwrap(wrapped.wrapped(), wrapped.version(), CONTEXT));
            for (int i = 0; i < 5; i++) down("KEY_SERVICE_DENIED", () -> keys.sign(CONTEXT));
            assertDoesNotThrow(() -> keys.mac("x", CONTEXT), "forbidding one operation does not open the breaker for the others");
            bao.policies("stir-kyc-signing");
            keys = bao.keys("");
            assertDoesNotThrow(() -> keys.sign(CONTEXT)); down("KEY_SERVICE_DENIED", () -> keys.unwrap(wrapped.wrapped(), wrapped.version(), CONTEXT)); down("KEY_SERVICE_DENIED", () -> keys.newDataKey(CONTEXT));
            assertFalse(keys.available(), "and nothing new begins");
        } finally { bao.policies(OpenBaoTestServer.ALL); }
    }
    @Test void aWrongOrMissingCredentialStopsThere() throws Exception {
        String good = Files.readString(secrets.resolve("secret"));
        try {
            Files.writeString(secrets.resolve("secret"), UUID.randomUUID().toString());
            down("KEY_SERVICE_LOGIN_REFUSED", () -> keys.sign(CONTEXT));
            Files.delete(secrets.resolve("secret"));
            down("KEY_SERVICE_NOT_CONFIGURED", () -> bao.keys("").sign(CONTEXT));
        } finally { Files.writeString(secrets.resolve("secret"), good); }
        assertDoesNotThrow(() -> bao.keys("").sign(CONTEXT), "a new SecretID needs no restart");
    }
}
