package org.stir.identity.provider;

import java.util.List;
import java.util.Map;
import org.stir.identity.evidence.EvidenceKind;

/** The isolated image service (stir-backend/identity-engine): the only thing that ever decodes a picture. */
public interface IdentityEngine {
    /** The same picture as a clean JPEG: pixels only, bounded size, no metadata. */
    byte[] sanitize(byte[] picture);
    Reading analyze(Map<EvidenceKind, byte[]> pictures);
    /** Null when it does not answer. */
    Map<String, Object> versions();

    /** Raw readings, in memory only. Scores are cosine similarities; no face template ever leaves the engine. */
    record Reading(int documentFaces, List<List<String>> mrz, List<String> tokens, Integer selfieFaces, Double selfieYaw, Integer challengeFaces, Double challengeYaw,
            Double documentSelfie, Double selfieChallenge, String detector, String recognizer) {
        @Override public String toString() { return "Reading[]"; }
    }

    /** The picture was refused by the engine; the code is safe to show. */
    class PictureRefused extends RuntimeException {
        public PictureRefused(String code) { super(code); }
    }
}
