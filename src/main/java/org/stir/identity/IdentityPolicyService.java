package org.stir.identity;

import es.idynamicsax.idax.security.CurrentUser;
import java.math.BigInteger;
import java.time.Duration;
import java.util.UUID;
import org.springframework.transaction.annotation.Transactional;
import org.stir.reference.IdentityRequirementPolicyService;
import org.stir.reference.IdentityRequirementPolicyService.Operation;
import org.stir.reference.IdentityRequirementPolicyService.Rule;

/**
 * Applies what the community decided: does this person's identity allow this operation now? Without a rule everything is
 * allowed. With one, a missing credential refuses, also while verification is switched off.
 */
@Transactional(readOnly = true)
public class IdentityPolicyService {
    private final IdentityAccess access;
    private final IdentityService identities;
    private final IdentityRequirementPolicyService policy;
    public IdentityPolicyService(IdentityAccess access, IdentityService identities, IdentityRequirementPolicyService policy) {
        this.access = access; this.identities = identities; this.policy = policy;
    }

    public void require(CurrentUser user, Operation operation, UUID agreement) {
        policy.rule(operation).ifPresent(rule -> require(user, rule));
        if (operation == Operation.TRADE_SIGN && agreement != null) policy.rule(Operation.HIGH_VALUE_TRADE).ifPresent(rule -> {
            boolean high = access.db.queryForList("select amount from stir.trade where tenant_id=? and agreement_id=?", java.math.BigDecimal.class, IdentityAccess.tenant(), agreement)
                .stream().anyMatch(amount -> amount.toBigInteger().compareTo(new BigInteger(rule.amountFrom())) >= 0);
            if (high) require(user, rule);
        });
    }
    private void require(CurrentUser user, Rule rule) {
        identities.requireAssurance(user, rule.assurance(), rule.maxAgeDays() == null ? null : Duration.ofDays(rule.maxAgeDays()));
    }
}
