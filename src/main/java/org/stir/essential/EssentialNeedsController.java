package org.stir.essential;

import es.idynamicsax.idax.security.CurrentUser;
import java.time.LocalDate;
import java.util.*;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.stir.reference.EssentialNeedsPolicyService;

/** Essential needs (ESSENTIAL_NEEDS.md): the community's policy, private claims and their public status. */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/essential-needs")
public class EssentialNeedsController {
    private final EssentialNeedsPolicyService policies;
    private final EssentialNeedClaimService claims;
    public EssentialNeedsController(EssentialNeedsPolicyService policies, EssentialNeedClaimService claims) { this.policies = policies; this.claims = claims; }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(EssentialNeedClaimService.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }

    @GetMapping("/policy") @PreAuthorize("@permissionService.hasPermission('stir.listings.read')")
    public Object policy() { return policies.viewBound(); }
    @PutMapping("/policy") @PreAuthorize("@permissionService.hasPermission('stir.governance.manage')")
    public Object setPolicy(@AuthenticationPrincipal CurrentUser user, @RequestBody PolicyRequest r) { return policies.setDirect(user, r.toService()); }

    @PostMapping("/claims") @PreAuthorize("@permissionService.hasPermission('stir.listings.create')")
    public Object claim(@AuthenticationPrincipal CurrentUser user, @RequestBody EssentialNeedClaimService.ClaimRequest r) { return claims.claim(user, r); }
    @GetMapping("/claims/mine") @PreAuthorize("@permissionService.hasPermission('stir.listings.read')")
    public Object mine(@AuthenticationPrincipal CurrentUser user) { return claims.mine(user); }
    @GetMapping("/claims/pending") @PreAuthorize("@permissionService.hasPermission('stir.references.publish') or @permissionService.hasPermission('stir.governance.vote')")
    public Object pending(@AuthenticationPrincipal CurrentUser user) { return claims.pending(user); }
    @PostMapping("/claims/{claimId}/withdraw") @PreAuthorize("@permissionService.hasPermission('stir.listings.read')")
    public Object withdraw(@PathVariable UUID claimId, @AuthenticationPrincipal CurrentUser user) { return claims.withdraw(user, claimId); }
    @PostMapping("/claims/{claimId}/decision") @PreAuthorize("@permissionService.hasPermission('stir.references.publish') or @permissionService.hasPermission('stir.governance.vote')")
    public Object decide(@PathVariable UUID claimId, @AuthenticationPrincipal CurrentUser user, @RequestBody EssentialNeedClaimService.DecisionRequest r) {
        return claims.decide(user, claimId, r);
    }

    @GetMapping("/listings/{listingId}") @PreAuthorize("@permissionService.hasPermission('stir.listings.read')")
    public Object status(@PathVariable UUID listingId) { return claims.publicStatus(listingId); }
    @GetMapping("/listings") @PreAuthorize("@permissionService.hasPermission('stir.listings.read')")
    public Object statuses(@RequestParam(name = "ids", required = false) List<UUID> ids) {
        return claims.publicStatuses(ids == null ? List.of() : ids.stream().limit(200).toList());
    }

    public record PolicyRequest(List<EssentialNeedsPolicyService.Category> categories, LocalDate reviewBy) {
        public EssentialNeedsPolicyService.PolicyRequest toService() { return new EssentialNeedsPolicyService.PolicyRequest(categories, reviewBy); }
    }
}
