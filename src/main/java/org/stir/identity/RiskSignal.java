package org.stir.identity;

/**
 * Something observed. A signal never decides and never means fraud: IdentityVerificationDecisionEngine weighs it, or
 * a reviewer does. Signals stay with the verification; nothing feeds reputation, credit or sanctions from here.
 */
public record RiskSignal(Code code, Severity severity, String source) {
    public enum Severity { INFO, REVIEW, BLOCKING }
    public enum Code {
        DOCUMENT_REUSED, DOCUMENT_EXPIRED, DOCUMENT_UNREADABLE, OCR_MISMATCH, COUNTRY_MISMATCH, TYPE_MISMATCH,
        FACE_MISMATCH, FACE_UNCERTAIN, FACE_NOT_FOUND, LIVENESS_FAILED, HIGH_VELOCITY, REPLAY_SUSPECTED, PROVIDER_REJECTED
    }
    public static RiskSignal info(Code code, String source) { return new RiskSignal(code, Severity.INFO, source); }
    public static RiskSignal review(Code code, String source) { return new RiskSignal(code, Severity.REVIEW, source); }
    public static RiskSignal blocking(Code code, String source) { return new RiskSignal(code, Severity.BLOCKING, source); }
}
