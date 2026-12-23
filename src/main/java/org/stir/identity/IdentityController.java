package org.stir.identity;

import static org.springframework.http.HttpStatus.*;

import es.idynamicsax.idax.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.ratelimit.RateLimited;
import org.stir.reference.IdentityRequirementPolicyService;

/**
 * Identity verification, version 1, as a person uses it. Every lookup is their own; anything else is "not found".
 * Pictures arrive as a raw body, never as a multipart form, so the server never spools one to a temporary file.
 */
@RestController @RequestMapping("/api/stir/tenants/{tenantId}/identity/v1")
@Profile("!governed-verifier")
public class IdentityController {
    private final IdentityVerificationService verifications;
    private final IdentityProcessor processor;
    private final IdentityService identities;
    private final IdentityRequirementPolicyService requirements;
    private final int maxBytes;

    public IdentityController(IdentityVerificationService verifications, IdentityProcessor processor, IdentityService identities, IdentityRequirementPolicyService requirements,
            IdentityProperties properties) {
        this.verifications = verifications; this.processor = processor; this.identities = identities; this.requirements = requirements; this.maxBytes = properties.upload().maxBytes();
    }
    @ModelAttribute public void tenant(@PathVariable UUID tenantId) {
        if (!tenantId.equals(IdentityAccess.tenant())) throw new AccessDeniedException("Tenant context mismatch");
    }

    @GetMapping("/me") @PreAuthorize("@permissionService.hasPermission('stir.participants.read')")
    @RateLimited(key = "identityMe", limit = 120, windowSeconds = 60)
    public IdentityVerificationService.Me me(@AuthenticationPrincipal CurrentUser user) { return verifications.me(user); }

    /** Limited per account and day here, because erasing an identity gives the account a new subject. */
    @PostMapping("/verifications") @ResponseStatus(CREATED) @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    @RateLimited(key = "identityStart", limit = 12, windowSeconds = 86400)
    public IdentityVerificationService.Session start(@AuthenticationPrincipal CurrentUser user, @RequestBody IdentityVerificationService.StartRequest r) { return verifications.start(user, r); }

    @GetMapping("/verifications/{id}") @PreAuthorize("@permissionService.hasPermission('stir.participants.read')")
    @RateLimited(key = "identityStatus", limit = 120, windowSeconds = 60)
    public IdentityVerificationService.VerificationView status(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id) { return verifications.view(user, id); }

    public record SlotRequest(EvidenceKind kind) {}
    @PostMapping("/verifications/{id}/uploads") @ResponseStatus(CREATED) @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    @RateLimited(key = "identityUploadSlot", limit = 40, windowSeconds = 3600)
    public IdentityVerificationService.Slot slot(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id, @RequestHeader("X-Identity-Session") String session, @RequestBody SlotRequest r) {
        return verifications.slot(user, id, session, r.kind());
    }
    @PutMapping(value = "/verifications/{id}/uploads/{uploadId}", consumes = {MediaType.IMAGE_JPEG_VALUE, MediaType.IMAGE_PNG_VALUE, MediaType.APPLICATION_OCTET_STREAM_VALUE})
    @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    @RateLimited(key = "identityUpload", limit = 40, windowSeconds = 3600)
    public Map<String, Object> upload(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id, @PathVariable UUID uploadId, @RequestHeader("X-Identity-Upload") String token,
            HttpServletRequest request) throws IOException {
        if (request.getContentLengthLong() > maxBytes) throw IdentityErrors.of(PAYLOAD_TOO_LARGE, "IDENTITY_IMAGE_TOO_LARGE", "the picture is too large");
        byte[] body;
        // One byte more than allowed is enough to know, whatever the declared length said.
        try (InputStream in = request.getInputStream()) { body = in.readNBytes(maxBytes + 1); }
        return Map.of("kind", processor.upload(user, id, uploadId, token, body), "accepted", true);
    }
    @PostMapping("/verifications/{id}/submit") @ResponseStatus(ACCEPTED) @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    @RateLimited(key = "identitySubmit", limit = 20, windowSeconds = 3600)
    public IdentityVerificationService.VerificationView submit(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id, @RequestHeader("X-Identity-Session") String session) {
        verifications.submit(user, id, session);
        processor.enqueue(IdentityAccess.tenant(), id);
        return verifications.view(user, id);
    }
    @PostMapping("/verifications/{id}/cancel") @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    public IdentityVerificationService.VerificationView cancel(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID id) {
        verifications.cancel(user, id);
        return verifications.view(user, id);
    }
    @DeleteMapping("/me") @ResponseStatus(NO_CONTENT) @PreAuthorize("@permissionService.hasPermission('stir.participants.update')")
    @RateLimited(key = "identityErase", limit = 5, windowSeconds = 86400)
    public void erase(@AuthenticationPrincipal CurrentUser user) { verifications.erase(user); }

    /** What others may know about someone: verified or not. No level, date, country or reason. */
    @GetMapping("/participants/{userId}") @PreAuthorize("@permissionService.hasPermission('stir.participants.read')")
    @RateLimited(key = "identityBadge", limit = 120, windowSeconds = 60)
    public Map<String, Object> badge(@AuthenticationPrincipal CurrentUser user, @PathVariable UUID userId) {
        return Map.of("verified", identities.subjectOf(userId).map(identities::isVerified).orElse(false));
    }

    @GetMapping("/requirements") @PreAuthorize("@permissionService.hasPermission('stir.participants.read')")
    public Object requirements() { return requirements.view(); }
    @PutMapping("/requirements") @PreAuthorize("@permissionService.hasPermission('stir.governance.manage')")
    public Object setRequirements(@AuthenticationPrincipal CurrentUser user, @RequestBody IdentityRequirementPolicyService.PolicyRequest r) { return requirements.setDirect(user, r); }
}
