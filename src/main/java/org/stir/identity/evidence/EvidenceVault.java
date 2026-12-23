package org.stir.identity.evidence;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.spec.SecretKeySpec;
import org.stir.identity.keys.KeyManagementService;
import org.stir.identity.keys.LocalKeyManagementService;

/**
 * Envelope encryption: every picture has its own key, kept wrapped in the database row while the ciphertext is a file
 * elsewhere. Neither a database dump nor a copy of the volume contains a picture, and erasing the wrapped key destroys
 * the picture even where the bytes linger. The context binds a ciphertext to its tenant, row and kind.
 */
public final class EvidenceVault {
    private final KeyManagementService keys;
    private final EvidenceStore store;
    public EvidenceVault(KeyManagementService keys, EvidenceStore store) { this.keys = keys; this.store = store; }

    public record Sealed(byte[] wrappedKey, int keyVersion) {
        @Override public String toString() { return "Sealed[keyVersion=" + keyVersion + "]"; }
    }

    private static byte[] context(UUID tenant, UUID id, EvidenceKind kind) {
        return ("STIR-IDENTITY-EVIDENCE-1|" + tenant + "|" + id + "|" + kind).getBytes(StandardCharsets.UTF_8);
    }
    public Sealed store(UUID tenant, UUID id, EvidenceKind kind, byte[] picture) {
        byte[] context = context(tenant, id, kind);
        var key = keys.newDataKey(context);
        try { store.put(id, LocalKeyManagementService.seal(new SecretKeySpec(key.plaintext(), "AES"), picture, context)); }
        finally { Arrays.fill(key.plaintext(), (byte) 0); }
        return new Sealed(key.wrapped(), key.version());
    }
    /** Null when the picture no longer exists. */
    public byte[] read(UUID tenant, UUID id, EvidenceKind kind, byte[] wrappedKey, int keyVersion) {
        byte[] sealed = store.get(id);
        if (sealed == null || wrappedKey == null) return null;
        byte[] context = context(tenant, id, kind), key = keys.unwrap(wrappedKey, keyVersion, context);
        try { return LocalKeyManagementService.open(new SecretKeySpec(key, "AES"), sealed, context); }
        finally { Arrays.fill(key, (byte) 0); }
    }
    /** The same picture with its key wrapped under the active version, or null when it already is. The file is not touched. */
    public Sealed rewrap(UUID tenant, UUID id, EvidenceKind kind, byte[] wrappedKey, int keyVersion) {
        if (keyVersion == keys.wrappingVersion()) return null;
        var key = keys.rewrap(wrappedKey, keyVersion, context(tenant, id, kind));
        Arrays.fill(key.plaintext(), (byte) 0);
        return new Sealed(key.wrapped(), key.version());
    }
    public int keyVersion() { return keys.wrappingVersion(); }
    public boolean exists(UUID id) { return store.exists(id); }
    public boolean destroy(UUID id) { return store.delete(id); }
    public EvidenceStore files() { return store; }
}
