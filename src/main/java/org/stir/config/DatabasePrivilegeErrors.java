package org.stir.config;

import es.idynamicsax.idax.security.CurrentUser;
import java.sql.SQLException;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.InvalidDataAccessResourceUsageException;
import org.springframework.dao.PermissionDeniedDataAccessException;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.UncategorizedSQLException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * The database itself refuses some writes: since V17 the platform administrator's database role holds no write
 * grant on STIR's tables, so a platform superuser can look at STIR but never act inside it (publish, complete a
 * profile, set up the economic community...). That refusal used to surface as a 500 "service unavailable".
 * Answered here as what it is - a 403 with a stable code the UI translates (PLATFORM_ADMIN_NOT_PARTICIPANT) - and
 * still logged, since for anyone else it means a request reached a privilege boundary it should never reach.
 *
 * Only the exception types a refused privilege (SQLSTATE 42501) arrives as are handled, so other data-access
 * handlers (e.g. ListingErrors' optimistic-lock 409) keep their own. Any other failure of these types is rethrown
 * unchanged.
 */
@RestControllerAdvice
public class DatabasePrivilegeErrors {
    static final String INSUFFICIENT_PRIVILEGE = "42501";
    static final String PLATFORM_ADMIN = "PLATFORM_ADMIN_NOT_PARTICIPANT: a platform administrator cannot act inside STIR; "
        + "sign in with a member account of this community";
    private static final Logger log = LoggerFactory.getLogger(DatabasePrivilegeErrors.class);

    @ExceptionHandler({InvalidDataAccessResourceUsageException.class, PermissionDeniedDataAccessException.class, UncategorizedSQLException.class})
    ResponseEntity<Map<String, String>> refused(DataAccessException failure) {
        if (!insufficientPrivilege(failure)) throw failure;
        boolean platformAdmin = SecurityContextHolder.getContext().getAuthentication() != null
            && SecurityContextHolder.getContext().getAuthentication().getPrincipal() instanceof CurrentUser user && user.isSuperuser();
        log.warn("The database refused a write for lack of privilege (platform administrator: {}): {}", platformAdmin,
            failure.getMostSpecificCause().getMessage());
        return ResponseEntity.status(403).body(Map.of("message", platformAdmin ? PLATFORM_ADMIN : "Not allowed"));
    }

    static boolean insufficientPrivilege(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause() == cause ? null : cause.getCause())
            if (cause instanceof SQLException sql && INSUFFICIENT_PRIVILEGE.equals(sql.getSQLState())) return true;
        return false;
    }
}
