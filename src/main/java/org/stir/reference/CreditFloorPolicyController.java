package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import java.time.LocalDate;
import java.util.*;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

/** The governed credit floor of this marketplace (CREDIT_FLOOR_POLICY.md). Any participant reads it
 * with its provenance; the community authority sets it directly only while ordinary governance is
 * off (afterwards: an ordinary CREDIT_FLOOR_POLICY_CHANGE proposal). */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/credit-floor")
public class CreditFloorPolicyController {
    private final CreditFloorPolicyService service;
    public CreditFloorPolicyController(CreditFloorPolicyService service) { this.service = service; }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(ReferenceService.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }

    @GetMapping @PreAuthorize("@permissionService.hasPermission('stir.economic.read')")
    public Object view() { return service.viewBound(); }
    @GetMapping("/history") @PreAuthorize("@permissionService.hasPermission('stir.economic.read')")
    public Object history() { return service.historyBound(); }
    @PutMapping @PreAuthorize("@permissionService.hasPermission('stir.governance.manage')")
    public Object set(@AuthenticationPrincipal CurrentUser user, @RequestBody PolicyRequest r) {
        return service.setDirectBound(user, new CreditFloorPolicyService.PolicyRequest(r.creditFloorMinor(), r.reviewBy(), r.explanation()));
    }
    public record PolicyRequest(String creditFloorMinor, LocalDate reviewBy, String explanation) {}
}
