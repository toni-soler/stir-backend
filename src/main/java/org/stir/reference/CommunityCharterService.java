package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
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
import static org.springframework.http.HttpStatus.*;

/**
 * Who decides what, and what the community says about itself (COMMUNITY_CHARTER.md, R14/R15).
 *
 * <p>The <b>statement</b> is the community's own: what it accounts for, what it deliberately does not,
 * the initial convention it starts from without history, and when it will review it. Decided like the
 * credit floor: the community authority while ordinary governance is off, an approved
 * COMMUNITY_CHARTER_CHANGE proposal once it is on. Append-only.
 *
 * <p>The <b>overview</b> is read-only and computed, never stored: who holds each kind of authority
 * right now (ordinary governance, seven keys, credit floor, retention, case review) and the
 * "known / proposed / pending" view a community needs before its first agreement: what has been decided,
 * what is being proposed, and what is waiting (objections, votes, reviews due). A technical role is
 * never presented as a vote.
 */
@Service @Transactional
public class CommunityCharterService {
    static final String SCHEMA = "STIR-COMMUNITY-CHARTER-1";
    static final Set<String> CONVENTIONS = Set.of("FIAT_ORIENTATION", "TIME", "BASKET", "NO_NUMBER");
    static final int MAX_REVIEW_DAYS = 730;
    private final JdbcTemplate db;
    private final ReferenceService references;

    public CommunityCharterService(JdbcTemplate db, ReferenceService references) { this.db = db; this.references = references; }

    public record StatementRequest(String scope, String exclusions, String initialConvention, String conventionNote, LocalDate reviewBy) {}

    void validate(StatementRequest r) {
        if (r == null || blank(r.scope(), 10) || blank(r.exclusions(), 10))
            throw new ResponseStatusException(BAD_REQUEST, "CHARTER_SCOPE_REQUIRED: say what the community accounts for and what it does not (10 to 2000 characters each)");
        if (r.scope().trim().length() > 2000 || r.exclusions().trim().length() > 2000 || (r.conventionNote() != null && r.conventionNote().trim().length() > 2000))
            throw new ResponseStatusException(BAD_REQUEST, "CHARTER_TOO_LONG: at most 2000 characters per field");
        if (r.initialConvention() == null || !CONVENTIONS.contains(r.initialConvention()))
            throw new ResponseStatusException(BAD_REQUEST, "CHARTER_CONVENTION_INVALID: choose the initial convention");
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        if (r.reviewBy() == null || !r.reviewBy().isAfter(today) || r.reviewBy().isAfter(today.plusDays(MAX_REVIEW_DAYS)))
            throw new ResponseStatusException(BAD_REQUEST, "CHARTER_REVIEW_DATE: the review date must be within the next " + MAX_REVIEW_DAYS + " days");
    }
    private static boolean blank(String text, int min) { return text == null || text.trim().length() < min; }

    UUID boundCommunity() { return ReferenceService.requireBoundCommunity(db, null); }

    public Map<String, Object> setDirect(CurrentUser user, StatementRequest r) {
        UUID community = boundCommunity();
        ReferenceService.requireCommunityAuthority(db, user, community);
        references.requireDirectMutationAllowed(community);
        UUID actor = ReferenceService.actor(user);
        apply(actor, community, r, actor, "COMMUNITY_AUTHORITY", null);
        return overview();
    }

    /** Only from setDirect and OrdinaryGovernanceService.execute() for an approved proposal. */
    Map<String, Object> apply(UUID executor, UUID community, StatementRequest r, UUID proposer, String decidedVia, UUID proposalId) {
        db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", ReferenceService.tenant() + ":charter:" + community);
        validate(r);
        int version = db.queryForObject("select coalesce(max(version),0)+1 from stir.community_charter where tenant_id=? and community_id=?",
            Integer.class, ReferenceService.tenant(), community);
        var canonical = new LinkedHashMap<String, Object>();
        canonical.put("schema", SCHEMA); canonical.put("communityId", community.toString()); canonical.put("version", version);
        canonical.put("scope", r.scope().trim()); canonical.put("exclusions", r.exclusions().trim());
        canonical.put("initialConvention", r.initialConvention()); canonical.put("conventionNote", r.conventionNote() == null ? "" : r.conventionNote().trim());
        canonical.put("reviewBy", r.reviewBy().toString()); canonical.put("proposedBy", proposer.toString());
        canonical.put("decidedVia", decidedVia); canonical.put("ordinaryProposalId", proposalId == null ? null : proposalId.toString());
        String json = ReferenceService.canonical(canonical);
        UUID id = UUID.randomUUID();
        db.update("insert into stir.community_charter (id,tenant_id,community_id,version,scope,exclusions,initial_convention,convention_note,review_by,"
                + "proposed_by,decided_via,ordinary_proposal_id,canonical_json,digest_sha256,created_by,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            id, ReferenceService.tenant(), community, version, r.scope().trim(), r.exclusions().trim(), r.initialConvention(),
            r.conventionNote() == null ? "" : r.conventionNote().trim(), Date.valueOf(r.reviewBy()), proposer, decidedVia, proposalId,
            json, ReferenceService.digest(json), executor, Timestamp.from(Instant.now()));
        return statement(community);
    }

    Map<String, Object> statement(UUID community) {
        var rows = history(community);
        return rows.isEmpty() ? null : rows.getFirst();
    }
    public List<Map<String, Object>> historyBound() { return history(boundCommunity()); }
    List<Map<String, Object>> history(UUID community) {
        return db.queryForList("select id,version,scope,exclusions,initial_convention,convention_note,review_by,proposed_by,decided_via,ordinary_proposal_id,"
            + "digest_sha256,created_by,created_at from stir.community_charter where tenant_id=? and community_id=? order by version desc",
            ReferenceService.tenant(), community);
    }
    String stateDigest(UUID community) {
        var current = statement(community);
        return ReferenceService.digest(ReferenceService.canonical(Map.of("communityCharterVersion", current == null ? 0 : current.get("version"))));
    }

    /** Who decides what right now, and what is known, proposed and pending. Read-only, computed. */
    public Map<String, Object> overview() {
        UUID community = boundCommunity();
        UUID tenant = ReferenceService.tenant();
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        var out = new LinkedHashMap<String, Object>();
        out.put("communityId", community);

        var statement = statement(community);
        out.put("statement", statement);

        var ordinary = new LinkedHashMap<String, Object>();
        var settings = db.queryForList("select ordinary_governance_enabled from stir.community_governance_settings where tenant_id=? and community_id=?", tenant, community);
        boolean governanceOn = !settings.isEmpty() && Boolean.TRUE.equals(settings.getFirst().get("ordinary_governance_enabled"));
        ordinary.put("enabled", governanceOn);
        ordinary.put("electorateSize", count("select count(*) from stir.community_governance_member where tenant_id=? and community_id=? and removed_at is null", tenant, community));
        ordinary.put("policy", first("select version,quorum_numerator,quorum_denominator,approval_numerator,approval_denominator,voting_window_hours,abstention_rule,created_at "
            + "from stir.ordinary_governance_policy where tenant_id=? and community_id=? order by version desc limit 1", tenant, community));
        out.put("ordinaryGovernance", ordinary);
        // While ordinary governance is off the community authority is the workspace owner/admin. Said
        // plainly, with no names: a technical role is not a vote.
        out.put("communityAuthority", governanceOn ? "ELECTORATE" : "WORKSPACE_OWNERS_AND_ADMINS");

        var keys = new LinkedHashMap<String, Object>();
        var authority = first("select id,guardian_status,created_at from stir.constitutional_authority where tenant_id=? and community_id=?", tenant, community);
        keys.put("bootstrapped", authority != null);
        if (authority != null) {
            keys.put("activeSeats", count("select count(*) from stir.constitutional_seat where tenant_id=? and authority_id=? and status='ACTIVE'", tenant, authority.get("id")));
            keys.put("guardianStatus", authority.get("guardian_status"));
        }
        var constitution = references.constitution(community);
        keys.put("constitutionVersion", constitution.get("version"));
        keys.put("constitutionSchema", ReferenceService.parse((String) constitution.get("canonical_json")).get("schema"));
        out.put("sevenKeys", keys);

        var credit = first("select version,credit_floor_minor,review_by,decided_via,created_at from stir.credit_floor_policy where tenant_id=? and community_id=? order by version desc limit 1", tenant, community);
        out.put("creditFloor", credit);
        out.put("retention", first("select version,retention_period_days,created_at from stir.retention_policy where tenant_id=? and community_id=? order by version desc limit 1", tenant, community));
        var review = first("select appeal_window_hours,authority_threshold from stir.case_review_settings where tenant_id=?", tenant);
        var cases = new LinkedHashMap<String, Object>();
        cases.put("configured", review != null);
        cases.put("reviewers", count("select count(*) from stir.case_reviewer where tenant_id=? and removed_at is null", tenant));
        if (review != null) { cases.put("threshold", review.get("authority_threshold")); cases.put("appealWindowHours", review.get("appeal_window_hours")); }
        out.put("caseReview", cases);

        // Known / proposed / pending.
        var known = new LinkedHashMap<String, Object>();
        known.put("statement", statement != null);
        known.put("references", count("select count(distinct r.definition_id) from stir.community_reference r where r.tenant_id=? and r.valid_until > now()", tenant));
        known.put("seeds", count("select count(distinct s.definition_id) from stir.community_seed s where s.tenant_id=? and s.valid_until > now()", tenant));
        known.put("definitions", count("select count(*) from stir.reference_definition where tenant_id=? and community_id=?", tenant, community));
        known.put("creditFloorDecided", credit != null);
        var essential = first("select version,categories_json,review_by from stir.essential_needs_policy where tenant_id=? and community_id=? order by version desc limit 1", tenant, community);
        known.put("essentialCategories", essential == null ? 0 : EssentialNeedsPolicyService.read((String) essential.get("categories_json")).size());
        out.put("known", known);
        var proposed = new LinkedHashMap<String, Object>();
        proposed.put("referenceProposals", count("select count(*) from stir.reference_proposal p where p.tenant_id=? and not exists "
            + "(select 1 from stir.community_reference r where r.tenant_id=p.tenant_id and r.proposal_id=p.id)", tenant));
        proposed.put("openVotes", count("select count(*) from stir.ordinary_proposal where tenant_id=? and community_id=? and status='OPEN'", tenant, community));
        out.put("proposed", proposed);
        var pending = new LinkedHashMap<String, Object>();
        pending.put("openObjections", count("select count(*) from stir.reference_objection where tenant_id=? and status='OPEN'", tenant));
        pending.put("essentialClaims", count("select count(*) from stir.essential_need_claim where tenant_id=? and status='PENDING'", tenant));
        pending.put("approvedNotExecuted", count("select count(*) from stir.ordinary_proposal where tenant_id=? and community_id=? and status='APPROVED'", tenant, community));
        var reviews = new ArrayList<Map<String, Object>>();
        if (statement != null) reviews.add(due("CHARTER", ((Date) statement.get("review_by")).toLocalDate(), today));
        if (credit != null) reviews.add(due("CREDIT_FLOOR", ((Date) credit.get("review_by")).toLocalDate(), today));
        if (essential != null) reviews.add(due("ESSENTIAL_NEEDS", ((Date) essential.get("review_by")).toLocalDate(), today));
        pending.put("reviews", reviews);
        out.put("pending", pending);
        out.put("readyForFirstAgreement", statement != null && ((int) known.get("references") > 0 || (int) known.get("seeds") > 0 || "NO_NUMBER".equals(statement.get("initial_convention"))));
        return out;
    }

    private static Map<String, Object> due(String what, LocalDate reviewBy, LocalDate today) {
        var m = new LinkedHashMap<String, Object>();
        m.put("what", what); m.put("reviewBy", reviewBy.toString()); m.put("overdue", !reviewBy.isAfter(today));
        return m;
    }
    private int count(String sql, Object... args) { Integer n = db.queryForObject(sql, Integer.class, args); return n == null ? 0 : n; }
    private Map<String, Object> first(String sql, Object... args) { var rows = db.queryForList(sql, args); return rows.isEmpty() ? null : rows.getFirst(); }
}
