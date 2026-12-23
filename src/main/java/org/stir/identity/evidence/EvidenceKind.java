package org.stir.identity.evidence;

public enum EvidenceKind {
    DOCUMENT_FRONT, DOCUMENT_BACK, SELFIE, SELFIE_CHALLENGE;
    public boolean ofPerson() { return this == SELFIE || this == SELFIE_CHALLENGE; }
}
