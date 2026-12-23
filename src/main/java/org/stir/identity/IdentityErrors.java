package org.stir.identity;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Refusals as "CODE: detail", the form the frontend translates. A detail never carries content or internal signals. */
public final class IdentityErrors {
    private IdentityErrors() {}
    public static ResponseStatusException of(HttpStatus status, String code, String detail) { return new ResponseStatusException(status, code + ": " + detail); }
    static ResponseStatusException notFound() { return of(HttpStatus.NOT_FOUND, "IDENTITY_NOT_FOUND", "no such verification"); }
}
