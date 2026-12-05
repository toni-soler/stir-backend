package org.stir.essential;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.util.*;
import org.junit.jupiter.api.*;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ResponseStatusException;
import org.stir.listing.Listing;
import org.stir.listing.ListingRepository;
import org.stir.notification.NotificationService;
import org.stir.reference.EssentialNeedsPolicyService;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Claim rules (ESSENTIAL_NEEDS.md): only the owner of an open need claims it, only under a named category,
 * with a private statement; nobody but the claimant and the authority sees that statement. The community
 * authority check itself runs against PostgreSQL in the HTTP E2E (essential_needs_e2e.py). */
class EssentialNeedClaimServiceTest {
    UUID tenant = UUID.randomUUID(), owner = UUID.randomUUID(), other = UUID.randomUUID();
    EssentialNeedClaimRepository claims = mock(EssentialNeedClaimRepository.class);
    ListingRepository listings = mock(ListingRepository.class);
    EssentialNeedsPolicyService policies = mock(EssentialNeedsPolicyService.class);
    NotificationService notifications = mock(NotificationService.class);
    EssentialNeedClaimService service = new EssentialNeedClaimService(claims, listings, policies, notifications, null);
    Listing need;

    @BeforeEach void setUp() {
        TenantContext.set(new TenantContext(tenant, null, owner, "test", TenantContext.DbRole.IDAX_APP));
        need = new Listing(); need.id = UUID.randomUUID(); need.tenantId = tenant; need.ownerId = owner; need.direction = "WANTED"; need.status = "ACTIVE";
        when(listings.findByIdAndTenantId(need.id, tenant)).thenReturn(Optional.of(need));
        when(policies.category("FOOD")).thenReturn(Map.of("code", "FOOD", "name", "Food", "access", "PRIORITY", "accessNote", "served first", "cost", "others may wait", "policyVersion", 3));
        when(policies.category("YACHT")).thenReturn(null); // Mockito would answer an empty map
        when(claims.findFirstByTenantIdAndListingIdAndStatusIn(eq(tenant), any(), any())).thenReturn(Optional.empty());
        when(claims.saveAndFlush(any())).thenAnswer(call -> call.getArgument(0));
    }
    @AfterEach void clear() { TenantContext.clear(); }
    CurrentUser as(UUID id) { var u = mock(CurrentUser.class); when(u.getUserId()).thenReturn(id); return u; }
    int status(Runnable call) { return assertThrows(ResponseStatusException.class, call::run).getStatusCode().value(); }

    @Test void theOwnerOfAnOpenNeedClaimsItUnderANamedCategory() {
        var claim = service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "Three children and no income this month"));
        assertEquals("PENDING", claim.get("status")); assertEquals(3, claim.get("policyVersion"));
        assertThrows(AccessDeniedException.class, () -> service.claim(as(other), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "Not my need at all, though")));
        assertEquals(400, status(() -> service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "YACHT", "A category nobody named"))));
        assertEquals(400, status(() -> service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "short"))));
        need.direction = "OFFER";
        assertEquals(409, status(() -> service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "An offer is not a need here"))));
        need.direction = "WANTED"; need.status = "CLOSED";
        assertEquals(409, status(() -> service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "A closed need cannot be claimed"))));
    }

    @Test void onlyALiveClaimPerNeedAndOnlyTheClaimantWithdraws() {
        var existing = new EssentialNeedClaim(); existing.id = UUID.randomUUID(); existing.tenantId = tenant; existing.listingId = need.id;
        existing.claimantUserId = owner; existing.status = "PENDING";
        when(claims.findFirstByTenantIdAndListingIdAndStatusIn(eq(tenant), eq(need.id), any())).thenReturn(Optional.of(existing));
        assertEquals(409, status(() -> service.claim(as(owner), new EssentialNeedClaimService.ClaimRequest(need.id, "FOOD", "A second claim on the same need"))));
        when(claims.findByIdAndTenantId(existing.id, tenant)).thenReturn(Optional.of(existing));
        assertThrows(AccessDeniedException.class, () -> service.withdraw(as(other), existing.id));
        assertEquals("WITHDRAWN", service.withdraw(as(owner), existing.id).get("status"));
        assertEquals(409, status(() -> service.withdraw(as(owner), existing.id)));
    }

    @Test void thePublicSeesOnlyAVerifiedNeedNeverItsStatement() {
        var verified = new EssentialNeedClaim(); verified.id = UUID.randomUUID(); verified.tenantId = tenant; verified.listingId = need.id;
        verified.claimantUserId = owner; verified.categoryCode = "FOOD"; verified.policyVersion = 3; verified.status = "VERIFIED";
        verified.privateStatement = "Three children and no income this month"; verified.decisionNote = "Confirmed with the neighbourhood association";
        when(claims.findFirstByTenantIdAndListingIdAndStatusIn(eq(tenant), eq(need.id), eq(Set.of("VERIFIED")))).thenReturn(Optional.of(verified));
        var seen = service.publicStatus(need.id);
        assertEquals(true, seen.get("verified")); assertEquals("Food", seen.get("categoryName")); assertEquals("PRIORITY", seen.get("access"));
        assertFalse(seen.toString().contains("Three children")); assertFalse(seen.toString().contains("association"));
        assertFalse(seen.containsKey("claimantUserId"));
        when(claims.findFirstByTenantIdAndListingIdAndStatusIn(eq(tenant), eq(need.id), eq(Set.of("VERIFIED")))).thenReturn(Optional.empty());
        assertNull(service.publicStatus(need.id), "a pending or declined claim shows nothing");
    }
}
