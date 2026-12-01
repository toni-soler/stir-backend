package org.stir.config;

import static org.junit.jupiter.api.Assertions.*;

import es.idynamicsax.idax.security.CurrentUser;
import java.sql.SQLException;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.InvalidDataAccessResourceUsageException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

/** A write the database refuses for lack of privilege is a 403 with a reason, never a 500. */
class DatabasePrivilegeErrorsTest {
    final DatabasePrivilegeErrors errors = new DatabasePrivilegeErrors();

    static InvalidDataAccessResourceUsageException refused(String sqlState) {
        return new InvalidDataAccessResourceUsageException("could not execute statement",
            new RuntimeException("wrapper", new SQLException("ERROR: permission denied for table listing", sqlState)));
    }

    static void signIn(boolean superuser) {
        var user = new CurrentUser(UUID.randomUUID(), "someone@example.org", null, superuser, Set.of());
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(user, null, java.util.List.of()));
    }

    @AfterEach void clear() { SecurityContextHolder.clearContext(); }

    @Test void aPlatformAdministratorIsToldWhyAndWhatToDo() {
        signIn(true);
        var response = errors.refused(refused("42501"));
        assertEquals(403, response.getStatusCode().value());
        assertTrue(response.getBody().get("message").startsWith("PLATFORM_ADMIN_NOT_PARTICIPANT: "), "the UI translates this code");
    }

    @Test void anyoneElseGetsAPlainRefusal() {
        signIn(false);
        var response = errors.refused(refused("42501"));
        assertEquals(403, response.getStatusCode().value());
        assertEquals("Not allowed", response.getBody().get("message"));
    }

    @Test void otherDatabaseFailuresAreNotDisguisedAsRefusals() {
        signIn(true);
        var other = refused("42P01");
        assertSame(other, assertThrows(InvalidDataAccessResourceUsageException.class, () -> errors.refused(other)));
    }
}
