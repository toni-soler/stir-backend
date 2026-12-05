package org.stir.reference;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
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
 * Which needs the community treats as essential, and how access to them works (ESSENTIAL_NEEDS.md, R13).
 * Each category has a name, the reasons it is essential, its scope, an access policy (priority, turns,
 * reserves or a provisional response) with a note on how it works, and the cost it puts on everyone else,
 * stated plainly. Decided like the credit floor and the charter: the community authority while ordinary
 * governance is off, an approved ESSENTIAL_NEEDS_POLICY_CHANGE proposal once it is on. Append-only.
 *
 * <p>The access policies are declared, not automated: STIR shows them next to verified needs and never
 * allocates, ranks or refuses anything by itself.
 */
@Service @Transactional
public class EssentialNeedsPolicyService {
    static final String SCHEMA = "STIR-ESSENTIAL-NEEDS-POLICY-1";
    public static final Set<String> ACCESS = Set.of("PRIORITY", "TURNS", "RESERVE", "PROVISIONAL");
    static final int MAX_CATEGORIES = 20, MAX_REVIEW_DAYS = 730;
    private static final ObjectMapper JSON = new ObjectMapper();
    private final JdbcTemplate db;
    private final ReferenceService references;

    public EssentialNeedsPolicyService(JdbcTemplate db, ReferenceService references) { this.db = db; this.references = references; }

    public record Category(String code, String name, String reason, String scope, String access, String accessNote, String cost) {}
    public record PolicyRequest(List<Category> categories, LocalDate reviewBy) {}

    List<Category> validate(PolicyRequest r) {
        if (r == null || r.categories() == null || r.categories().isEmpty() || r.categories().size() > MAX_CATEGORIES)
            throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_CATEGORIES_REQUIRED: name between 1 and " + MAX_CATEGORIES + " categories");
        var codes = new HashSet<String>();
        var clean = new ArrayList<Category>();
        for (Category c : r.categories()) {
            if (c == null || c.code() == null || !c.code().matches("[A-Z][A-Z0-9_]{1,29}") || !codes.add(c.code()))
                throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_CATEGORY_CODE: each category needs its own code (A-Z, 0-9, _)");
            if (len(c.name()) < 3 || len(c.name()) > 80 || len(c.reason()) < 10 || len(c.reason()) > 500 || len(c.scope()) > 500
                    || len(c.accessNote()) > 500 || len(c.cost()) < 10 || len(c.cost()) > 500)
                throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_CATEGORY_TEXT: each category needs a name, its reasons and the cost it puts on others");
            if (c.access() == null || !ACCESS.contains(c.access()))
                throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_ACCESS_INVALID: choose priority, turns, reserves or a provisional response");
            clean.add(new Category(c.code(), c.name().trim(), c.reason().trim(), trim(c.scope()), c.access(), trim(c.accessNote()), c.cost().trim()));
        }
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        if (r.reviewBy() == null || !r.reviewBy().isAfter(today) || r.reviewBy().isAfter(today.plusDays(MAX_REVIEW_DAYS)))
            throw new ResponseStatusException(BAD_REQUEST, "ESSENTIAL_REVIEW_DATE: the review date must be within the next " + MAX_REVIEW_DAYS + " days");
        return clean;
    }
    private static int len(String s) { return s == null ? 0 : s.trim().length(); }
    private static String trim(String s) { return s == null ? "" : s.trim(); }

    UUID boundCommunity() { return ReferenceService.requireBoundCommunity(db, null); }

    public Map<String, Object> setDirect(CurrentUser user, PolicyRequest r) {
        UUID community = boundCommunity();
        ReferenceService.requireCommunityAuthority(db, user, community);
        references.requireDirectMutationAllowed(community);
        UUID actor = ReferenceService.actor(user);
        apply(actor, community, r, actor, "COMMUNITY_AUTHORITY", null);
        return viewBound();
    }

    Map<String, Object> apply(UUID executor, UUID community, PolicyRequest r, UUID proposer, String decidedVia, UUID proposalId) {
        db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", ReferenceService.tenant() + ":essential:" + community);
        var categories = validate(r);
        int version = db.queryForObject("select coalesce(max(version),0)+1 from stir.essential_needs_policy where tenant_id=? and community_id=?",
            Integer.class, ReferenceService.tenant(), community);
        String categoriesJson = write(categories);
        var canonical = new LinkedHashMap<String, Object>();
        canonical.put("schema", SCHEMA); canonical.put("communityId", community.toString()); canonical.put("version", version);
        canonical.put("categories", JSON.convertValue(categories, new TypeReference<List<Map<String, Object>>>() {}));
        canonical.put("reviewBy", r.reviewBy().toString()); canonical.put("proposedBy", proposer.toString());
        canonical.put("decidedVia", decidedVia); canonical.put("ordinaryProposalId", proposalId == null ? null : proposalId.toString());
        String json = ReferenceService.canonical(canonical);
        db.update("insert into stir.essential_needs_policy (id,tenant_id,community_id,version,categories_json,review_by,proposed_by,decided_via,ordinary_proposal_id,"
                + "canonical_json,digest_sha256,created_by,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            UUID.randomUUID(), ReferenceService.tenant(), community, version, categoriesJson, Date.valueOf(r.reviewBy()), proposer, decidedVia, proposalId,
            json, ReferenceService.digest(json), executor, Timestamp.from(Instant.now()));
        return current(community);
    }

    /** The policy in force with its categories parsed, or null if the community has not named any. */
    public Map<String, Object> current(UUID community) {
        var rows = db.queryForList("select id,version,categories_json,review_by,proposed_by,decided_via,ordinary_proposal_id,digest_sha256,created_at "
            + "from stir.essential_needs_policy where tenant_id=? and community_id=? order by version desc limit 1", ReferenceService.tenant(), community);
        if (rows.isEmpty()) return null;
        var out = new LinkedHashMap<>(rows.getFirst());
        out.put("categories", read((String) out.remove("categories_json")));
        out.put("reviewOverdue", !((Date) out.get("review_by")).toLocalDate().isAfter(LocalDate.now(ZoneOffset.UTC)));
        return out;
    }
    public Map<String, Object> viewBound() {
        UUID community = boundCommunity();
        var out = new LinkedHashMap<String, Object>();
        out.put("communityId", community);
        out.put("policy", current(community));
        var settings = db.queryForList("select ordinary_governance_enabled from stir.community_governance_settings where tenant_id=? and community_id=?",
            ReferenceService.tenant(), community);
        out.put("ordinaryGovernanceEnabled", !settings.isEmpty() && Boolean.TRUE.equals(settings.getFirst().get("ordinary_governance_enabled")));
        return out;
    }
    /** A category of the policy in force (with its version), or null. */
    public Map<String, Object> category(String code) {
        var policy = current(boundCommunity());
        if (policy == null) return null;
        @SuppressWarnings("unchecked") var categories = (List<Map<String, Object>>) policy.get("categories");
        return categories.stream().filter(c -> code != null && code.equals(c.get("code"))).findFirst()
            .map(c -> { var m = new LinkedHashMap<>(c); m.put("policyVersion", policy.get("version")); return (Map<String, Object>) m; }).orElse(null);
    }
    String stateDigest(UUID community) {
        var current = current(community);
        return ReferenceService.digest(ReferenceService.canonical(Map.of("essentialNeedsPolicyVersion", current == null ? 0 : current.get("version"))));
    }

    static String write(List<Category> categories) {
        try { return JSON.writeValueAsString(categories); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static List<Map<String, Object>> read(String json) {
        try { return JSON.readValue(json, new TypeReference<List<Map<String, Object>>>() {}); } catch (Exception e) { throw new IllegalStateException(e); }
    }
}
