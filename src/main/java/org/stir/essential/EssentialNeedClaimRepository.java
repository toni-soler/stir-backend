package org.stir.essential;

import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;

public interface EssentialNeedClaimRepository extends JpaRepository<EssentialNeedClaim, UUID> {
    Optional<EssentialNeedClaim> findByIdAndTenantId(UUID id, UUID tenantId);
    List<EssentialNeedClaim> findByTenantIdAndClaimantUserIdOrderByCreatedAtDesc(UUID tenantId, UUID claimantUserId);
    List<EssentialNeedClaim> findByTenantIdAndStatusOrderByCreatedAtAsc(UUID tenantId, String status);
    Optional<EssentialNeedClaim> findFirstByTenantIdAndListingIdAndStatusIn(UUID tenantId, UUID listingId, Collection<String> statuses);
    List<EssentialNeedClaim> findByTenantIdAndListingIdInAndStatus(UUID tenantId, Collection<UUID> listingIds, String status);
}
