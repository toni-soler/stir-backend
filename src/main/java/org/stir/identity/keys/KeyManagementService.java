package org.stir.identity.keys;

import java.util.Map;
import java.util.Set;

/**
 * Every operation that needs a long-lived secret. Callers never see a master key: they are in OpenBao
 * (OpenBaoKeyManagementService) or in a mounted keyring (LocalKeyManagementService). Any method may throw
 * {@link KeyServiceUnavailable}; nobody may answer it with another key. Three separate key families, each versioned: wrapping (encryption of
 * data keys), fingerprint (keyed MACs) and signing (credentials).
 */
public interface KeyManagementService {
    boolean available();

    /** A fresh 256-bit data key and the same key wrapped under the active wrapping key, bound to {@code context}. */
    DataKey newDataKey(byte[] context);
    byte[] unwrap(byte[] wrapped, int version, byte[] context);
    /** The active wrapping version, and the same data key wrapped again under it: the old wrapping can then be destroyed. */
    int wrappingVersion();
    DataKey rewrap(byte[] wrapped, int version, byte[] context);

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
