package org.stir.identity.keys;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * The keys cannot be used now: nothing is encrypted, signed, compared or believed with any other. To a person it is the
 * same 503 as any other pause of identity verification; {@code code} says why, for the operator, and never quotes the service.
 */
public final class KeyServiceUnavailable extends ResponseStatusException {
    private final String code;
    public KeyServiceUnavailable(String code) {
        super(HttpStatus.SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE: identity verification is temporarily unavailable");
        this.code = code;
    }
    public String code() { return code; }
}
