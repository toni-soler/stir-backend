package org.stir.identity;

import es.idynamicsax.idax.security.CurrentUser;
import java.util.*;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.stir.identity.IdentityAccess.Role;
import org.stir.ratelimit.RateLimited;

/**
 * Operating identity verification. The permission here only says "a member of this community"; who may do what is the
 * roster's business, checked inside each service, so a platform administrator gets no further than anyone else.
 */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/identity/v1")
@Profile("!governed-verifier")
@PreAuthorize("@permissionService.hasPermission('stir.participants.read')")
public class IdentityOperationsController {
    private final IdentityReviewService reviews;
    private final IdentityAdminService admin;
    public IdentityOperationsController(IdentityReviewService reviews, IdentityAdminService admin) { this.reviews = reviews; this.admin = admin; }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(IdentityAccess.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }

    @GetMapping("/operators") public Object operators(@AuthenticationPrincipal CurrentUser user) { return admin.roster(user); }
    public record RolesRequest(Set<Role> roles) {}
    @PutMapping("/operators/{userId}")
    public Object name(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID userId, @RequestBody RolesRequest r) { return admin.name(user, userId, r.roles()); }

    @GetMapping("/reviews") public Object queue(@AuthenticationPrincipal CurrentUser user) { return reviews.queue(user); }
    @PostMapping("/reviews/{id}/take") @RateLimited(key = "identityReview", limit = 60, windowSeconds = 3600)
    public Object take(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id) { return reviews.take(user, id); }
    @GetMapping("/reviews/{id}/pictures/{pictureId}") @RateLimited(key = "identityPicture", limit = 120, windowSeconds = 3600)
    public ResponseEntity<byte[]> picture(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id, @PathVariable UUID pictureId) {
        return ResponseEntity.ok().contentType(MediaType.IMAGE_JPEG).cacheControl(CacheControl.noStore()).body(reviews.picture(user, id, pictureId));
    }
    @PostMapping("/reviews/{id}/decision") @RateLimited(key = "identityDecision", limit = 60, windowSeconds = 3600)
    public Object decide(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id, @RequestBody IdentityReviewService.DecisionRequest r) {
        reviews.decide(user, id, r);
        return reviews.queue(user);
    }

    @GetMapping("/admin/settings") public Object settings(@AuthenticationPrincipal CurrentUser user) { return admin.settings(user); }
    @PutMapping("/admin/settings") public Object configure(@AuthenticationPrincipal CurrentUser user, @RequestBody IdentityAdminService.SettingsRequest r) { return admin.configure(user, r); }
    @GetMapping("/admin/verifications")
    public Object verifications(@AuthenticationPrincipal CurrentUser user, @RequestParam(required = false) String status, @RequestParam(defaultValue = "0") int page) {
        return admin.verifications(user, status, page);
    }
    @PostMapping("/admin/credentials/{id}/revoke")
    public Object revoke(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id) { return affected(admin.revoke(user, id)); }

    @GetMapping("/security/dashboard") public Object dashboard(@AuthenticationPrincipal CurrentUser user) { return admin.dashboard(user); }
    @GetMapping("/security/retention-status") public Object retention(@AuthenticationPrincipal CurrentUser user) { return admin.retentionStatus(user); }
    @GetMapping("/security/audit") public Object audit(@AuthenticationPrincipal CurrentUser user, @RequestParam(defaultValue = "0") int page) { return admin.audit(user, page); }
    public record StateRequest(String state) {}
    @PutMapping("/security/providers/{provider}")
    public Object provider(@AuthenticationPrincipal CurrentUser user, @PathVariable String provider, @RequestBody StateRequest r) { return affected(admin.providerState(user, provider, r.state())); }
    @PostMapping("/security/invalidate-sessions") public Object sessions(@AuthenticationPrincipal CurrentUser user) { return affected(admin.invalidateSessions(user)); }
    @PostMapping("/security/force-reverification") public Object reverify(@AuthenticationPrincipal CurrentUser user) { return affected(admin.forceReverification(user)); }
    @PostMapping("/security/purge-evidence") public Object purge(@AuthenticationPrincipal CurrentUser user) { return affected(admin.purgeAll(user)); }
    @PostMapping("/security/fingerprints/{version}/retire")
    public Object retire(@AuthenticationPrincipal CurrentUser user, @PathVariable int version) { return affected(admin.retireFingerprints(user, version)); }
    private static Map<String, Integer> affected(int count) { return Map.of("affected", count); }
}
