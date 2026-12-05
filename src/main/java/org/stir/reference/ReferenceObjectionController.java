package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import java.util.UUID;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

/** Objections to a community value reference and their reasoned answers (REFERENCE_OBJECTIONS.md).
 * Objecting is every reader's right; answering is the community authority's, checked again in the
 * service (requireCommunityAuthority), never by the permission alone. */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/references")
public class ReferenceObjectionController {
    private final ReferenceObjectionService service;
    public ReferenceObjectionController(ReferenceObjectionService service) { this.service = service; }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(ReferenceService.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }

    @GetMapping("/{definitionId}/objections") @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object list(@PathVariable UUID definitionId, @AuthenticationPrincipal CurrentUser user) { return service.list(user, definitionId); }
    @GetMapping("/{definitionId}/objections/summary") @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object summary(@PathVariable UUID definitionId) { return service.summary(definitionId); }
    @PostMapping("/{definitionId}/objections") @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object object(@PathVariable UUID definitionId, @AuthenticationPrincipal CurrentUser user, @RequestBody ReferenceObjectionService.ObjectionRequest r) {
        return service.object(user, definitionId, r);
    }
    @PostMapping("/objections/{objectionId}/withdraw") @PreAuthorize("@permissionService.hasPermission('stir.references.read')")
    public Object withdraw(@PathVariable UUID objectionId, @AuthenticationPrincipal CurrentUser user) { return service.withdraw(user, objectionId); }
    @PostMapping("/objections/{objectionId}/answer") @PreAuthorize("@permissionService.hasPermission('stir.references.publish') or @permissionService.hasPermission('stir.governance.vote')")
    public Object answer(@PathVariable UUID objectionId, @AuthenticationPrincipal CurrentUser user, @RequestBody ReferenceObjectionService.AnswerRequest r) {
        return service.answer(user, objectionId, r);
    }
}
