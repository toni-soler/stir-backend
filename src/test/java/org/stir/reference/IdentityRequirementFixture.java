package org.stir.reference;

import static org.mockito.Mockito.mock;

import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;

/** Lets the identity tests build the policy service; the reference service is only asked whether ordinary governance is on. */
public final class IdentityRequirementFixture {
    private IdentityRequirementFixture() {}
    public static IdentityRequirementPolicyService service(JdbcTemplate jdbc, IdentityRequirementPolicyService.Reachability reachability) {
        return new IdentityRequirementPolicyService(jdbc, mock(ReferenceService.class), Optional.of(reachability));
    }
}
