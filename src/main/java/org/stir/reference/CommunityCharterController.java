package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import java.time.LocalDate;
import java.util.UUID;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

/** Who decides what, and the community's own statement (COMMUNITY_CHARTER.md). Any reader sees it;
 * the statement is set directly only by the community authority while ordinary governance is off. */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/charter")
public class CommunityCharterController {
    private final CommunityCharterService service;
    public CommunityCharterController(CommunityCharterService service) { this.service = service; }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(ReferenceService.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }
    @GetMapping @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object overview() { return service.overview(); }
    @GetMapping("/history") @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object history() { return service.historyBound(); }
    @PutMapping("/statement") @PreAuthorize("@permissionService.hasPermission('stir.governance.manage')")
    public Object set(@AuthenticationPrincipal CurrentUser user, @RequestBody StatementRequest r) { return service.setDirect(user, r.toService()); }
    public record StatementRequest(String scope, String exclusions, String initialConvention, String conventionNote, LocalDate reviewBy) {
        CommunityCharterService.StatementRequest toService() { return new CommunityCharterService.StatementRequest(scope, exclusions, initialConvention, conventionNote, reviewBy); }
    }
}
