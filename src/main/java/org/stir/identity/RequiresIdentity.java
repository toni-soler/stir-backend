package org.stir.identity;

import java.lang.annotation.*;
import org.stir.reference.IdentityRequirementPolicyService.Operation;

/** A service method that a community may ask a verified identity for ({@link IdentityRequirementAspect}). */
@Target(ElementType.METHOD) @Retention(RetentionPolicy.RUNTIME)
public @interface RequiresIdentity { Operation value(); }
