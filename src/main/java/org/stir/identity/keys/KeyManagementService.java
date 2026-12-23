package org.stir.identity.keys;

import java.util.Map;
import java.util.Set;

/**
 * Every operation that needs a long-lived secret. Callers never see a master key, so the local implementation can be
 * replaced by Vault, a cloud KMS or an HSM. Three separate key families, each versioned: wrapping (encryption of
 * data keys), fingerprint (keyed MACs) and signing (credentials).
 */
public interface KeyManagementService {
    boolean available();

    /** A fresh 256-bit data key and the same key wrapped under the active wrapping key, bound to {@code context}. */
    DataKey newDataKey(byte[] context);
    byte[] unwrap(byte[] wrapped, int version, byte[] context);

    /** HMAC-SHA256 under the active fingerprint key. {@code purpose} separates the uses of the family. */
    Tag mac(String purpose, byte[] message);
    String mac(int version, String purpose, byte[] message);
    Set<Integer> macVersions();

    /** Ed25519 under the active signing key. */
    Tag sign(byte[] message);
    boolean verify(int version, byte[] message, String signature);

    /** Active version and known versions per family; never key material. */
    Map<String, Object> describe();

    record Tag(String value, int version) {}
    record DataKey(byte[] plaintext, byte[] wrapped, int version) {
        @Override public String toString() { return "DataKey[version=" + version + "]"; }
    }
}
