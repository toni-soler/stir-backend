package org.stir.identity.keys;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/**
 * Keys from one mounted secret, the keyring: {@code {"wrapping":{"active":1,"keys":{"1":"<base64 32 bytes>"}},
 * "fingerprint":{...},"signing":{"active":1,"keys":{"1":{"private":"<PKCS8>","public":"<SPKI>"}}}}}. Created by
 * stir-main/scripts/initialize.py and rotated by scripts/identity_keys.py. JDK cryptography only. The keys live
 * in this process's memory: whoever controls the process can use them (stir-doc security/kyc-threat-model.md).
 */
public final class LocalKeyManagementService implements KeyManagementService {
    static final SecureRandom RANDOM = new SecureRandom();
    private static final int IV = 12;
    private final Family<SecretKey> wrapping, fingerprint;
    private final Family<PrivateKey> signing;
    private final Map<Integer, PublicKey> verifying = new HashMap<>();

    private record Family<K>(int active, SortedMap<Integer, K> keys) {
        K activeKey() { return keys.get(active); }
        K key(int version) {
            K key = keys.get(version);
            if (key == null) throw new IllegalStateException("Identity key version " + version + " is not in the keyring");
            return key;
        }
    }
    private interface Reader<K> { K read(int version, JsonNode node) throws GeneralSecurityException; }

    public LocalKeyManagementService(String keyring) { this(keyring, false); }
    /** The keyring an instance used before OpenBao: any family may be missing and signing keys may be only their public half. */
    static LocalKeyManagementService retired(String keyring) { return new LocalKeyManagementService(keyring, true); }

    private LocalKeyManagementService(String keyring, boolean retired) {
        try {
            JsonNode root = new ObjectMapper().readTree(keyring);
            wrapping = family(root, "wrapping", retired, (v, n) -> new SecretKeySpec(bytes32(n), "AES"));
            fingerprint = family(root, "fingerprint", retired, (v, n) -> new SecretKeySpec(bytes32(n), "HmacSHA256"));
            KeyFactory ed25519 = KeyFactory.getInstance("Ed25519");
            signing = family(root, "signing", retired, (v, n) -> {
                verifying.put(v, ed25519.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(n.path("public").asText()))));
                return retired && !n.has("private") ? null : ed25519.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(n.path("private").asText())));
            });
            if (retired) return;
            byte[] probe = "keyring".getBytes(StandardCharsets.UTF_8);
            if (!verify(signing.active(), probe, sign(probe).value())) throw new IllegalStateException("signing pair mismatch");
        } catch (Exception invalid) {
            // The cause could quote key material.
            throw new IllegalStateException("The identity keyring is missing or invalid (secret identity_keyring; run scripts/initialize.py)");
        }
    }

    private static byte[] bytes32(JsonNode node) {
        byte[] key = Base64.getDecoder().decode(node.asText());
        if (key.length != 32) throw new IllegalArgumentException("32 bytes expected");
        return key;
    }
    private static <K> Family<K> family(JsonNode root, String name, boolean retired, Reader<K> reader) throws GeneralSecurityException {
        var keys = new TreeMap<Integer, K>();
        for (var entry : root.path(name).path("keys").properties()) keys.put(Integer.valueOf(entry.getKey()), reader.read(Integer.parseInt(entry.getKey()), entry.getValue()));
        int active = root.path(name).path("active").asInt();
        if (!retired && !keys.containsKey(active)) throw new IllegalArgumentException("no active key");
        return new Family<>(active, keys);
    }

    @Override public boolean available() { return true; }

    /** AES-256-GCM, random 96-bit nonce first. Also used by the evidence vault for the pictures themselves. */
    public static byte[] seal(SecretKey key, byte[] plaintext, byte[] context) {
        try {
            byte[] iv = new byte[IV]; RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            cipher.updateAAD(context);
            byte[] sealed = cipher.doFinal(plaintext), out = Arrays.copyOf(iv, IV + sealed.length);
            System.arraycopy(sealed, 0, out, IV, sealed.length);
            return out;
        } catch (GeneralSecurityException e) { throw new IllegalStateException("Encryption failed", e); }
    }
    public static byte[] open(SecretKey key, byte[] sealed, byte[] context) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 0, IV));
            cipher.updateAAD(context);
            return cipher.doFinal(sealed, IV, sealed.length - IV);
        } catch (GeneralSecurityException | IllegalArgumentException e) { throw new IllegalStateException("Decryption failed"); }
    }

    @Override public DataKey newDataKey(byte[] context) {
        byte[] key = new byte[32]; RANDOM.nextBytes(key);
        return new DataKey(key, seal(wrapping.activeKey(), key, context), wrapping.active());
    }
    @Override public byte[] unwrap(byte[] wrapped, int version, byte[] context) { return open(wrapping.key(version), wrapped, context); }
    @Override public int wrappingVersion() { return wrapping.active(); }
    @Override public DataKey rewrap(byte[] wrapped, int version, byte[] context) {
        byte[] key = unwrap(wrapped, version, context);
        return new DataKey(key, seal(wrapping.activeKey(), key, context), wrapping.active());
    }

    @Override public Tag mac(String purpose, byte[] message) { return new Tag(mac(fingerprint.active(), purpose, message), fingerprint.active()); }
    @Override public String mac(int version, String purpose, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(fingerprint.key(version));
            mac.update(purpose.getBytes(StandardCharsets.UTF_8)); mac.update((byte) 0);
            return HexFormat.of().formatHex(mac.doFinal(message));
        } catch (GeneralSecurityException e) { throw new IllegalStateException("MAC failed", e); }
    }
    @Override public Set<Integer> macVersions() { return Collections.unmodifiableSet(fingerprint.keys().keySet()); }

    @Override public Tag sign(byte[] message) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(signing.activeKey()); signer.update(message);
            return new Tag(Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign()), signing.active());
        } catch (GeneralSecurityException e) { throw new IllegalStateException("Signing failed", e); }
    }
    /** An unknown version is an invalid signature: removing a leaked signing key invalidates what it signed. */
    @Override public boolean verify(int version, byte[] message, String signature) { return verify(verifying.get(version), message, signature); }
    static boolean verify(PublicKey key, byte[] message, String signature) {
        if (key == null || signature == null) return false;
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key); verifier.update(message);
            return verifier.verify(Base64.getUrlDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) { return false; }
    }

    @Override public Map<String, Object> describe() {
        var out = new LinkedHashMap<String, Object>();
        for (var family : Map.of("wrapping", wrapping, "fingerprint", fingerprint, "signing", signing).entrySet())
            out.put(family.getKey(), Map.of("active", family.getValue().active(), "versions", List.copyOf(family.getValue().keys().keySet())));
        out.put("service", Map.of("kind", "KEYRING", "state", "UP"));
        return out;
    }
}
