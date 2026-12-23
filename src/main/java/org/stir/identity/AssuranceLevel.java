package org.stir.identity;

/**
 * How much evidence there is that an account belongs to a real person whose attributes were checked. It says
 * nothing about honesty, reputation, credit or risk (stir-doc IDENTITY_VERIFICATION.md). STIR's own labels for
 * osTRIS's IdentityAssuranceClaim vocabulary (osTRIS IDENTITY_ASSURANCE.md).
 */
public enum AssuranceLevel {
    /** An account; nothing verified. */
    IA0,
    /** Control of a contact channel. Reserved: no provider in STIR issues it today. */
    IA1,
    /** A document was checked. */
    IA2,
    /** A document was checked and its photograph matched the person in front of the camera. */
    IA3,
    /** Reinforced: chip reading, eID, supervised video or a qualified provider. */
    IA4;

    public boolean atLeast(AssuranceLevel other) { return compareTo(other) >= 0; }
}
