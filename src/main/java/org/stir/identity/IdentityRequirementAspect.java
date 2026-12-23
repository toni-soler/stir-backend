package org.stir.identity;

import es.idynamicsax.idax.security.CurrentUser;
import java.util.UUID;
import java.util.stream.Stream;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.springframework.beans.factory.ObjectProvider;
import org.stir.reference.IdentityRequirementPolicyService.Operation;

/**
 * Checks {@link RequiresIdentity} in front of the service method, so it holds for any caller and no module has to know
 * how identity works. For a trade the first UUID argument is the agreement.
 */
@Aspect
public class IdentityRequirementAspect {
    private final ObjectProvider<IdentityPolicyService> policy;
    public IdentityRequirementAspect(ObjectProvider<IdentityPolicyService> policy) { this.policy = policy; }

    @Before("@annotation(required)")
    public void check(JoinPoint call, RequiresIdentity required) {
        CurrentUser user = first(call, CurrentUser.class);
        if (user == null) throw new IllegalStateException("@RequiresIdentity needs a CurrentUser argument: " + call.getSignature().toShortString());
        policy.getObject().require(user, required.value(), required.value() == Operation.TRADE_SIGN ? first(call, UUID.class) : null);
    }
    private static <T> T first(JoinPoint call, Class<T> type) { return Stream.of(call.getArgs()).filter(type::isInstance).map(type::cast).findFirst().orElse(null); }
}
