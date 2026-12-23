package org.stir.identity.evidence;

import java.time.Instant;
import java.util.UUID;

/** Where encrypted pictures wait to be processed and destroyed. Outside the database and outside every backup. */
public interface EvidenceStore {
    void put(UUID id, byte[] sealed);
    /** Null when there is nothing under this id. */
    byte[] get(UUID id);
    boolean exists(UUID id);
    /** True when nothing is left under this id. */
    boolean delete(UUID id);
    /** Deletes whatever was written before {@code limit}, whoever it belongs to: the net under every other rule. */
    int deleteWrittenBefore(Instant limit);
    long countWrittenBefore(Instant limit);
    boolean writable();
}
