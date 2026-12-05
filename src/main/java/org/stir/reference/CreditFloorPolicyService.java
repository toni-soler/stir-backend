package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import java.math.BigInteger;
import java.sql.Date;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.stir.economic.EconomicActivationService;
import org.stir.economic.OstrisClient;
import static org.springframework.http.HttpStatus.*;

/**
 * The governed credit floor (CREDIT_FLOOR_POLICY.md): how far below zero a participant account of
 * this marketplace may go. It is community policy with an author, an explanation and a review date,
 * decided in two levels:
 * <ul>
 *   <li>the market constitution (seven keys, 7-of-7) bounds it: the lowest floor allowed and the
 *   longest a policy may go unreviewed (schema 2; a schema-1 constitution uses the defaults);</li>
 *   <li>within those bounds, the community decides the actual floor: the community authority
 *   directly while ordinary governance is off, or an approved CREDIT_FLOOR_POLICY_CHANGE proposal
 *   once it is on (the direct path is then refused).</li>
 * </ul>
 * STIR keeps the decision (stir.credit_floor_policy, append-only); osTRIS applies the floor to every
 * participant account and to later activations, and keeps the decision's digest next to it. The
 * floor never moves a balance: an account left below a raised floor can still receive.
 */
@Service @Transactional
public class CreditFloorPolicyService {
    static final String SCHEMA = "STIR-CREDIT-FLOOR-POLICY-1";
    private final JdbcTemplate db;
    private final ReferenceService references;
    private final EconomicActivationService economics;
    private final OstrisClient ostris;

    public CreditFloorPolicyService(JdbcTemplate db, ReferenceService references, EconomicActivationService economics, OstrisClient ostris) {
        this.db = db; this.references = references; this.economics = economics; this.ostris = ostris;
    }

    public record PolicyRequest(String creditFloorMinor, LocalDate reviewBy, String explanation) {}
    record Bounds(BigInteger lowestAllowedMinor, int reviewMaxDays, int constitutionVersion, boolean fromConstitution) {}

    /** The constitutional bounds in force for this community. */
    Bounds bounds(UUID community) {
        var constitution = references.constitution(community);
        var fields = ReferenceService.parse((String) constitution.get("canonical_json"));
        int version = ((Number) constitution.get("version")).intValue();
        // Version 0 is the initial constitution of a community whose seven keys were never set up: its
        // bounds are defaults, not a constitutional decision.
        if (version > 0 && SevenKeysService.SCHEMA_2.equals(fields.get("schema")))
            return new Bounds(new BigInteger((String) fields.get("creditFloorLowestAllowedMinor")), (int) fields.get("creditFloorReviewMaxDays"), version, true);
        return new Bounds(new BigInteger(SevenKeysService.DEFAULT_CREDIT_FLOOR_LOWEST_MINOR), SevenKeysService.DEFAULT_CREDIT_FLOOR_REVIEW_MAX_DAYS, version, false);
    }

    /** Refuses a policy outside the constitution or without a reason; returns the floor. */
    BigInteger validate(UUID community, PolicyRequest r) {
        if (r == null || r.creditFloorMinor() == null || !r.creditFloorMinor().matches("0|-[1-9][0-9]{0,29}"))
            throw new ResponseStatusException(BAD_REQUEST, "CREDIT_FLOOR_INVALID: the floor is zero or a negative whole number of minor units");
        BigInteger floor = new BigInteger(r.creditFloorMinor());
        Bounds bounds = bounds(community);
        if (floor.compareTo(bounds.lowestAllowedMinor()) < 0)
            throw new ResponseStatusException(BAD_REQUEST, "CREDIT_FLOOR_BELOW_CONSTITUTION: the constitution allows no floor below " + bounds.lowestAllowedMinor());
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        if (r.reviewBy() == null || !r.reviewBy().isAfter(today) || r.reviewBy().isAfter(today.plusDays(bounds.reviewMaxDays())))
            throw new ResponseStatusException(BAD_REQUEST, "CREDIT_FLOOR_REVIEW_DATE: the review date must be within the next " + bounds.reviewMaxDays() + " days");
        if (r.explanation() == null || r.explanation().isBlank() || r.explanation().length() > 2000)
            throw new ResponseStatusException(BAD_REQUEST, "CREDIT_FLOOR_EXPLANATION_REQUIRED: say why (at most 2000 characters)");
        return floor;
    }

    /** The tenant's bound community, resolved inside the transaction (RLS needs the tenant set there). */
    UUID boundCommunity() { return ReferenceService.requireBoundCommunity(db, null); }
    public Map<String, Object> viewBound() { return view(boundCommunity()); }
    public List<Map<String, Object>> historyBound() { return history(boundCommunity()); }
    public Map<String, Object> setDirectBound(CurrentUser user, PolicyRequest r) { return setDirect(user, boundCommunity(), r); }

    /** The community authority sets the floor directly; refused once ordinary governance is on. */
    public Map<String, Object> setDirect(CurrentUser user, UUID community, PolicyRequest r) {
        ReferenceService.requireCommunityAuthority(db, user, community);
        references.requireDirectMutationAllowed(community);
        UUID actor = ReferenceService.actor(user);
        return apply(actor, community, r, actor, "COMMUNITY_AUTHORITY", null);
    }

    /** Only from here and from OrdinaryGovernanceService.execute() for an approved proposal. */
    Map<String, Object> apply(UUID executor, UUID community, PolicyRequest r, UUID proposer, String decidedVia, UUID proposalId) {
        lock(community);
        BigInteger floor = validate(community, r);
        Bounds bounds = bounds(community);
        int version = db.queryForObject("select coalesce(max(version),0)+1 from stir.credit_floor_policy where tenant_id=? and community_id=?",
            Integer.class, ReferenceService.tenant(), community);
        var canonical = new LinkedHashMap<String, Object>();
        canonical.put("schema", SCHEMA); canonical.put("communityId", community.toString()); canonical.put("version", version);
        canonical.put("creditFloorMinor", floor.toString()); canonical.put("reviewBy", r.reviewBy().toString());
        canonical.put("explanation", r.explanation().trim()); canonical.put("proposedBy", proposer.toString());
        canonical.put("decidedVia", decidedVia); canonical.put("ordinaryProposalId", proposalId == null ? null : proposalId.toString());
        canonical.put("constitutionVersion", bounds.constitutionVersion());
        String json = ReferenceService.canonical(canonical), digest = ReferenceService.digest(json);
        var marketplace = economics.requireMarketplaceBinding(ReferenceService.tenant());
        // osTRIS last but one: if it refuses, nothing is stored here; if storing here then fails, the
        // same decision (same digest) is idempotent in osTRIS when retried.
        var applied = ostris.setCreditFloor(community, marketplace.unitId, floor, "STIR credit floor policy v" + version, digest);
        UUID id = UUID.randomUUID();
        db.update("insert into stir.credit_floor_policy (id,tenant_id,community_id,version,credit_floor_minor,review_by,explanation,proposed_by,decided_via,"
                + "ordinary_proposal_id,constitution_version,canonical_json,digest_sha256,ostris_policy_id,ostris_policy_version,accounts_updated,created_by,created_at)"
                + " values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            id, ReferenceService.tenant(), community, version, new java.math.BigDecimal(floor), Date.valueOf(r.reviewBy()), r.explanation().trim(), proposer,
            decidedVia, proposalId, bounds.constitutionVersion(), json, digest, applied.policyId(), applied.version(), applied.accountsUpdated(), executor,
            Timestamp.from(Instant.now()));
        return view(community);
    }

    /** What a participant or the community sees: the floor in force, who decided it and why, when it
     * is due for review, and the constitutional bounds. */
    public Map<String, Object> view(UUID community) {
        ReferenceService.requireBoundCommunity(db, community);
        var marketplace = economics.marketplace();
        Bounds bounds = bounds(community);
        var out = new LinkedHashMap<String, Object>();
        out.put("communityId", community);
        out.put("unitCode", marketplace.unitCode()); out.put("unitScale", marketplace.unitScale());
        var current = current(community);
        out.put("policy", current);
        if (current == null) {
            out.put("creditFloorMinor", ostris.creditFloor(community, marketplace.unitId()).creditFloor());
            out.put("governed", false);
            out.put("reviewOverdue", false);
        } else {
            out.put("creditFloorMinor", current.get("credit_floor_minor").toString());
            out.put("governed", true);
            out.put("reviewOverdue", !((Date) current.get("review_by")).toLocalDate().isAfter(LocalDate.now(ZoneOffset.UTC)));
        }
        var b = new LinkedHashMap<String, Object>();
        b.put("lowestAllowedMinor", bounds.lowestAllowedMinor().toString()); b.put("reviewMaxDays", bounds.reviewMaxDays());
        b.put("constitutionVersion", bounds.constitutionVersion()); b.put("fromConstitution", bounds.fromConstitution());
        out.put("bounds", b);
        var settings = db.queryForList("select ordinary_governance_enabled from stir.community_governance_settings where tenant_id=? and community_id=?",
            ReferenceService.tenant(), community);
        out.put("ordinaryGovernanceEnabled", !settings.isEmpty() && Boolean.TRUE.equals(settings.getFirst().get("ordinary_governance_enabled")));
        return out;
    }

    public Map<String, Object> current(UUID community) {
        var rows = history(community);
        return rows.isEmpty() ? null : rows.getFirst();
    }
    public List<Map<String, Object>> history(UUID community) {
        return db.queryForList("select id,version,credit_floor_minor,review_by,explanation,proposed_by,decided_via,ordinary_proposal_id,constitution_version,"
                + "digest_sha256,ostris_policy_version,accounts_updated,created_by,created_at from stir.credit_floor_policy"
                + " where tenant_id=? and community_id=? order by version desc", ReferenceService.tenant(), community);
    }
    /** Staleness for an ordinary proposal: the policy version it was frozen against. */
    String stateDigest(UUID community) {
        var current = current(community);
        return ReferenceService.digest(ReferenceService.canonical(Map.of("creditFloorPolicyVersion", current == null ? 0 : current.get("version"))));
    }
    private void lock(UUID community) {
        db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", ReferenceService.tenant() + ":credit-floor:" + community);
    }
}
