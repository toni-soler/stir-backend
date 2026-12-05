package org.stir.essential;

import jakarta.persistence.*;
import org.hibernate.annotations.DynamicUpdate;
import java.time.Instant;
import java.util.UUID;

/** A person's claim that their published need is essential under a community category (ESSENTIAL_NEEDS.md).
 * The statement is private to the claimant and the community authority that verifies it. Only the lifecycle
 * columns are ever updated (the database grants nothing else), hence @DynamicUpdate and updatable=false. */
@Entity @DynamicUpdate @Table(schema="stir", name="essential_need_claim")
public class EssentialNeedClaim {
    @Id public UUID id;
    @Column(name="tenant_id", nullable=false, updatable=false) public UUID tenantId;
    @Column(name="listing_id", nullable=false, updatable=false) public UUID listingId;
    @Column(name="claimant_user_id", nullable=false, updatable=false) public UUID claimantUserId;
    @Column(name="category_code", nullable=false, updatable=false, length=30) public String categoryCode;
    @Column(name="policy_version", nullable=false, updatable=false) public int policyVersion;
    @Column(name="private_statement", nullable=false, updatable=false, length=2000) public String privateStatement;
    @Column(nullable=false, length=16) public String status;
    @Column(name="decided_by") public UUID decidedBy;
    @Column(name="decided_at") public Instant decidedAt;
    @Column(name="decision_note", length=1000) public String decisionNote;
    @Column(name="created_at", nullable=false, updatable=false) public Instant createdAt;
    @Version public long version;
}
