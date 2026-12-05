package org.stir.essential;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.time.Instant;
import java.util.*;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.stir.listing.ListingRepository;
import org.stir.notification.NotificationService;
import org.stir.reference.EssentialNeedsPolicyService;
import org.stir.reference.ReferenceService;
import static org.springframework.http.HttpStatus.*;

/**
 * Claims that a published need is essential (ESSENTIAL_NEEDS.md, R13). Proving a need never means
 * exposing it:
 * <ul>
 *   <li>the owner of a WANTED listing claims it under a category of the policy in force, with a private
 *   statement;</li>
 *   <li>only the community authority verifies or declines it (never the claimant), and only they and the
 *   claimant read the statement and the decision note;</li>
 *   <li>everyone else sees only "verified essential need" with the category and its declared access
 *   policy, and nothing at all while a claim is pending or after it was declined.</li>
 * </ul>
 * One live claim (pending or verified) per listing. The claimant is notified of the decision.
 */
@Service @Transactional
public class EssentialNeedClaimService {
    static final Set<String> LIVE = Set.of("PENDING", "VERIFIED");
    private final EssentialNeedClaimRepository claims;
    private final ListingRepository listings;
    private final EssentialNeedsPolicyService policies;
    private final NotificationService notifications;
    private final JdbcTemplate db;

    public EssentialNeedClaimService(EssentialNeedClaimRepository claims, ListingRepository listings, EssentialNeedsPolicyService policies,
            NotificationService notifications, JdbcTemplate db) {
        this.claims = claims; this.listings = listings; this.policies = policies; this.notifications = notifications; this.db = db;
    }

    public record ClaimRequest(UUID listingId, String categoryCode, String statement) {}
    public record DecisionRequest(String decision, String note) {}

    static UUID tenant() {
        var context = TenantContext.get();
        if (context == null || context.getTenantId() == null) throw new AccessDeniedException("Tenant required");
        return context.getTenantId();
    }
    static UUID person(CurrentUser user) {
        if (user == null || user.isService() || user.getUserId() == null) throw new AccessDeniedException("PERSON_ONLY");
        return user.getUserId();
    }

    public Map<String, Object> claim(CurrentUser user, ClaimRequest r) {
        UUID claimant = person(user), tenant = tenant();
        if (r == null || r.listingId() == null) throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_LISTING_REQUIRED: choose the need you published");
        var listing = listings.findByIdAndTenantId(r.listingId(), tenant).orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "Listing not found"));
        if (!claimant.equals(listing.ownerId)) throw new AccessDeniedException("Only the person who published the need may claim it is essential");
        if (!"WANTED".equals(listing.direction) || !"ACTIVE".equals(listing.status))
            throw new ResponseStatusException(CONFLICT, "ESSENTIAL_NOT_A_NEED: only an open need can be claimed as essential");
        var category = policies.category(r.categoryCode());
        if (category == null) throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_CATEGORY_UNKNOWN: choose a category the community named");
        String statement = r.statement() == null ? "" : r.statement().trim();
        if (statement.length() < 10 || statement.length() > 2000)
            throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_STATEMENT_REQUIRED: explain your situation (10 to 2000 characters); only the community authority reads it");
        if (claims.findFirstByTenantIdAndListingIdAndStatusIn(tenant, listing.id, LIVE).isPresent())
            throw new ResponseStatusException(CONFLICT, "ESSENTIAL_ALREADY_CLAIMED: this need already has a claim");
        var claim = new EssentialNeedClaim();
        claim.id = UUID.randomUUID(); claim.tenantId = tenant; claim.listingId = listing.id; claim.claimantUserId = claimant;
        claim.categoryCode = r.categoryCode(); claim.policyVersion = ((Number) category.get("policyVersion")).intValue();
        claim.privateStatement = statement; claim.status = "PENDING"; claim.createdAt = Instant.now();
        try { claims.saveAndFlush(claim); }
        catch (DataIntegrityViolationException race) { throw new ResponseStatusException(CONFLICT, "ESSENTIAL_ALREADY_CLAIMED: this need already has a claim"); }
        return full(claim);
    }

    public Map<String, Object> withdraw(CurrentUser user, UUID claimId) {
        UUID actor = person(user);
        var claim = claims.findByIdAndTenantId(claimId, tenant()).orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "Claim not found"));
        if (!actor.equals(claim.claimantUserId)) throw new AccessDeniedException("Only the claimant may withdraw a claim");
        if (!LIVE.contains(claim.status)) throw new ResponseStatusException(CONFLICT, "ESSENTIAL_CLAIM_CLOSED: this claim is no longer open");
        claim.status = "WITHDRAWN";
        return full(claims.saveAndFlush(claim));
    }

    public Map<String, Object> decide(CurrentUser user, UUID claimId, DecisionRequest r) {
        ReferenceService.requireCommunityAuthority(db, user, null);
        UUID actor = person(user);
        var claim = claims.findByIdAndTenantId(claimId, tenant()).orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "Claim not found"));
        if (actor.equals(claim.claimantUserId)) throw new ResponseStatusException(CONFLICT, "ESSENTIAL_OWN_CLAIM: someone else in the community authority must decide your own claim");
        if (!"PENDING".equals(claim.status)) throw new ResponseStatusException(CONFLICT, "ESSENTIAL_CLAIM_CLOSED: this claim is no longer pending");
        if (r == null || !Set.of("VERIFIED", "DECLINED").contains(r.decision()))
            throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_DECISION_INVALID: verify or decline");
        String note = r.note() == null ? "" : r.note().trim();
        if ("DECLINED".equals(r.decision()) && note.length() < 10)
            throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_NOTE_REQUIRED: say why it is declined (only the claimant reads it)");
        if (note.length() > 1000) throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_NOTE_REQUIRED: at most 1000 characters");
        claim.status = r.decision(); claim.decidedBy = actor; claim.decidedAt = Instant.now(); claim.decisionNote = note.isEmpty() ? null : note;
        claims.saveAndFlush(claim);
        notifications.create(claim.tenantId, claim.claimantUserId, "ESSENTIAL_CLAIM_DECIDED", "LISTING", claim.listingId);
        return full(claim);
    }

    /** The claimant's own claims, with their statements and decision notes. */
    public List<Map<String, Object>> mine(CurrentUser user) {
        return claims.findByTenantIdAndClaimantUserIdOrderByCreatedAtDesc(tenant(), person(user)).stream().map(this::full).toList();
    }

    /** Pending claims, for the community authority that verifies them. */
    public List<Map<String, Object>> pending(CurrentUser user) {
        ReferenceService.requireCommunityAuthority(db, user, null);
        return claims.findByTenantIdAndStatusOrderByCreatedAtAsc(tenant(), "PENDING").stream().map(this::full).toList();
    }

    /** What anyone may see about a listing: a verified essential need and its declared access, or nothing. */
    public Map<String, Object> publicStatus(UUID listingId) {
        return claims.findFirstByTenantIdAndListingIdAndStatusIn(tenant(), listingId, Set.of("VERIFIED")).map(this::publicView).orElse(null);
    }
    /** The same, for several listings at once (a market page). */
    public Map<UUID, Map<String, Object>> publicStatuses(Collection<UUID> listingIds) {
        if (listingIds == null || listingIds.isEmpty()) return Map.of();
        var out = new LinkedHashMap<UUID, Map<String, Object>>();
        for (var claim : claims.findByTenantIdAndListingIdInAndStatus(tenant(), listingIds, "VERIFIED")) out.put(claim.listingId, publicView(claim));
        return out;
    }

    private Map<String, Object> publicView(EssentialNeedClaim claim) {
        var category = policies.category(claim.categoryCode);
        var out = new LinkedHashMap<String, Object>();
        out.put("listingId", claim.listingId); out.put("verified", true); out.put("categoryCode", claim.categoryCode);
        out.put("categoryName", category == null ? claim.categoryCode : category.get("name"));
        out.put("access", category == null ? null : category.get("access"));
        out.put("accessNote", category == null ? null : category.get("accessNote"));
        out.put("cost", category == null ? null : category.get("cost"));
        out.put("policyVersion", claim.policyVersion); out.put("verifiedAt", claim.decidedAt);
        return out;
    }
    private Map<String, Object> full(EssentialNeedClaim c) {
        var out = new LinkedHashMap<String, Object>();
        out.put("id", c.id); out.put("listingId", c.listingId); out.put("claimantUserId", c.claimantUserId); out.put("categoryCode", c.categoryCode);
        out.put("policyVersion", c.policyVersion); out.put("statement", c.privateStatement); out.put("status", c.status);
        out.put("decidedAt", c.decidedAt); out.put("decisionNote", c.decisionNote); out.put("createdAt", c.createdAt);
        return out;
    }
}
