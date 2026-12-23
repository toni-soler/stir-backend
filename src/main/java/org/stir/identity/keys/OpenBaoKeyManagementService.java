package org.stir.identity.keys;

import com.fasterxml.jackson.databind.JsonNode;
import io.micrometer.core.instrument.MeterRegistry;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.locks.ReentrantLock;
import org.stir.identity.IdentityProperties;

/**
 * Keys that never leave OpenBao's Transit engine (stir-doc OPENBAO_KYC_INTEGRATION.md): one for the keys of the pictures, one for
 * fingerprints and one that signs credentials. STIR sends a 32-byte data key, a digest or an opaque credential; never a
 * picture, a name or a document number. Signatures are checked here, with the public keys, so people already verified do not
 * depend on OpenBao answering.
 *
 * <p>There is no fallback. Versions made by OpenBao are stored as {@value #OFFSET} plus theirs; a lower one belongs to a keyring
 * used before, which can still open, compare and check what it made but makes nothing new.
 */
public final class OpenBaoKeyManagementService implements KeyManagementService {
    public static final int OFFSET = 1000;
    private static final long REFRESH = Duration.ofSeconds(60).toNanos(), REFRESH_UNKNOWN = Duration.ofSeconds(5).toNanos();
    private static final byte[] ED25519_SPKI = HexFormat.of().parseHex("302a300506032b6570032100");

    private final OpenBaoClient bao;
    private final IdentityProperties.OpenBao names;
    private final LocalKeyManagementService before;
    private final Family wrapping, fingerprint, signing;

    public OpenBaoKeyManagementService(IdentityProperties.OpenBao p, String legacyKeyring, MeterRegistry meters) {
        names = p;
        bao = new OpenBaoClient(new OpenBaoClient.Config(p.address(), p.authMount(), p.namespace(), java.nio.file.Path.of(p.roleIdFile()), java.nio.file.Path.of(p.secretIdFile()),
            p.caFile().isBlank() ? null : java.nio.file.Path.of(p.caFile()), p.timeout()), meters);
        before = legacyKeyring.isBlank() ? null : LocalKeyManagementService.retired(legacyKeyring);
        wrapping = new Family(p.evidenceKey()); fingerprint = new Family(p.fingerprintKey()); signing = new Family(p.signingKey());
    }

    /** What OpenBao says of one key: the versions still allowed and, for signatures, their public halves. */
    private record Versions(int latest, SortedMap<Integer, PublicKey> usable) {}
    private final class Family {
        final String key;
        private final ReentrantLock refreshing = new ReentrantLock();
        private volatile Versions known;
        private volatile long asked;
        private volatile boolean refused;  // the last time it was asked
        Family(String key) { this.key = key; }

        /** At most a minute old while OpenBao answers, the last known while it does not. Unknown altogether: unavailable. */
        Versions get() { return get(REFRESH); }
        Versions get(long age) {
            Versions current = known;
            if (current != null && System.nanoTime() - asked < age) return current;
            // One caller asks; the others go on with what is known.
            if (current != null && !refreshing.tryLock()) return current;
            if (current == null) refreshing.lock();
            try {
                if (known != null && System.nanoTime() - asked < age) return known;
                JsonNode data = bao.get("read", names.mount() + "/keys/" + key).path("data");
                int oldest = Math.max(1, Math.max(data.path("min_decryption_version").asInt(), data.path("min_available_version").asInt())), latest = data.path("latest_version").asInt();
                var usable = new TreeMap<Integer, PublicKey>();
                for (int v = oldest; v <= latest; v++) usable.put(v, publicKey(data.path("keys").path(String.valueOf(v)).path("public_key").asText("")));
                if (usable.isEmpty()) throw new KeyServiceUnavailable("KEY_SERVICE_NOT_CONFIGURED");
                refused = false;
                return known = new Versions(latest, usable);
            } catch (KeyServiceUnavailable | OpenBaoClient.Refused e) {
                refused = true;
                if (known == null) throw e instanceof KeyServiceUnavailable u ? u : new KeyServiceUnavailable("KEY_SERVICE_ERROR");
                return known;
            } finally { asked = System.nanoTime(); refreshing.unlock(); }
        }
    }
    private static PublicKey publicKey(String raw) {
        if (raw.isEmpty()) return null;
        try {
            byte[] key = Base64.getDecoder().decode(raw), spki = Arrays.copyOf(ED25519_SPKI, ED25519_SPKI.length + 32);
            if (key.length != 32) return null;
            System.arraycopy(key, 0, spki, ED25519_SPKI.length, 32);
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException | IllegalArgumentException e) { return null; }
    }

    /** Whether a verification begun now could be finished: all three keys, and an answer after any failure. Asks no more than the breaker allows. */
    @Override public boolean available() {
        if (bao.paused()) return false;
        try {
            if (bao.failing()) wrapping.get(0);
            for (var family : List.of(wrapping, fingerprint, signing)) { family.get(); if (family.refused) return false; }
            return true;
        } catch (KeyServiceUnavailable e) { return false; }
    }

    private static String b64(byte[] bytes) { return Base64.getEncoder().encodeToString(bytes); }
    /** "vault:v3:..." */
    private static int version(String value) {
        String[] parts = value.split(":", 3);
        if (parts.length != 3 || !parts[1].matches("v[0-9]{1,6}")) throw new KeyServiceUnavailable("KEY_SERVICE_ERROR");
        return Integer.parseInt(parts[1].substring(1));
    }
    private static byte[] value(String value) { return Base64.getDecoder().decode(value.substring(value.lastIndexOf(':') + 1)); }

    @Override public DataKey newDataKey(byte[] context) {
        byte[] key = new byte[32]; LocalKeyManagementService.RANDOM.nextBytes(key);
        return wrap(key, context);
    }
    /** encrypt and not datakey: only this binds the key to its row, through authenticated data. */
    private DataKey wrap(byte[] key, byte[] context) {
        String sealed = bao.post("wrap", names.mount() + "/encrypt/" + wrapping.key, Map.of("plaintext", b64(key), "associated_data", b64(context))).path("data").path("ciphertext").asText("");
        return new DataKey(key, sealed.getBytes(StandardCharsets.US_ASCII), OFFSET + version(sealed));
    }
    @Override public byte[] unwrap(byte[] wrapped, int version, byte[] context) {
        if (version < OFFSET) return local(version).unwrap(wrapped, version, context);
        byte[] key = Base64.getDecoder().decode(bao.post("unwrap", names.mount() + "/decrypt/" + wrapping.key,
            Map.of("ciphertext", new String(wrapped, StandardCharsets.US_ASCII), "associated_data", b64(context))).path("data").path("plaintext").asText(""));
        if (key.length != 32) throw new KeyServiceUnavailable("KEY_SERVICE_ERROR");
        return key;
    }
    @Override public int wrappingVersion() { return OFFSET + wrapping.get().latest(); }
    /** OpenBao's own rewrap ignores authenticated data and so cannot open these; the data key passes through memory instead. */
    @Override public DataKey rewrap(byte[] wrapped, int version, byte[] context) { return wrap(unwrap(wrapped, version, context), context); }

    @Override public Tag mac(String purpose, byte[] message) { return hmac(null, purpose, message); }
    @Override public String mac(int version, String purpose, byte[] message) {
        return version < OFFSET ? local(version).mac(version, purpose, message) : hmac(version - OFFSET, purpose, message).value();
    }
    /** OpenBao is given a digest, so a document number is in none of its requests, not even inside TLS. */
    private Tag hmac(Integer version, String purpose, byte[] message) {
        byte[] input;
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            digest.update(purpose.getBytes(StandardCharsets.UTF_8)); digest.update((byte) 0);
            input = digest.digest(message);
        } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        var body = new HashMap<String, Object>(Map.of("input", b64(input), "algorithm", "sha2-256"));
        if (version != null) body.put("key_version", version);
        String tag = bao.post("fingerprint", names.mount() + "/hmac/" + fingerprint.key, body).path("data").path("hmac").asText("");
        byte[] mac = version(tag) > 0 ? value(tag) : new byte[0];
        if (mac.length != 32) throw new KeyServiceUnavailable("KEY_SERVICE_ERROR");
        return new Tag(HexFormat.of().formatHex(mac), OFFSET + version(tag));
    }
    @Override public Set<Integer> macVersions() {
        var versions = new TreeSet<Integer>(before == null ? Set.of() : before.macVersions());
        fingerprint.get().usable().keySet().forEach(v -> versions.add(OFFSET + v));
        return versions;
    }

    @Override public Tag sign(byte[] message) {
        String signature = bao.post("sign", names.mount() + "/sign/" + signing.key, Map.of("input", b64(message))).path("data").path("signature").asText("");
        var tag = new Tag(Base64.getUrlEncoder().withoutPadding().encodeToString(value(signature)), OFFSET + version(signature));
        // Nothing is issued that this instance would not believe.
        if (!verify(tag.version(), message, tag.value())) throw new KeyServiceUnavailable("KEY_SERVICE_ERROR");
        return tag;
    }
    @Override public boolean verify(int version, byte[] message, String signature) {
        if (version < OFFSET) return before != null && before.verify(version, message, signature);
        var versions = signing.get();
        if (version - OFFSET > versions.latest()) versions = signing.get(REFRESH_UNKNOWN);  // rotated a moment ago
        return LocalKeyManagementService.verify(versions.usable().get(version - OFFSET), message, signature);
    }

    private LocalKeyManagementService local(int version) {
        if (before == null) throw new IllegalStateException("Identity key version " + version + " belongs to a keyring that is not here");
        return before;
    }

    @Override public Map<String, Object> describe() {
        var out = new LinkedHashMap<String, Object>();
        for (var family : Map.of("wrapping", wrapping, "fingerprint", fingerprint, "signing", signing).entrySet()) {
            var versions = family.getValue().known;
            out.put(family.getKey(), versions == null ? Map.of() : Map.of("active", OFFSET + versions.latest(), "versions", versions.usable().keySet().stream().map(v -> OFFSET + v).toList()));
        }
        out.put("service", Map.of("kind", "OPENBAO", "state", bao.state(), "paused", bao.paused(), "keyringBefore", before != null));
        return out;
    }
}
