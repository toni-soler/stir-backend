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
import org.stir.identity.AssuranceLevel;
import static org.springframework.http.HttpStatus.*;

/**
 * Which operations of this community ask for a verified identity, at which level and how recent (IDENTITY_VERIFICATION.md).
 * Nothing asks for one until the community decides it: the community authority while ordinary governance is off, an
 * approved IDENTITY_REQUIREMENT_CHANGE proposal once it is on. Append-only, with a reason and a review date.
 */
@Service @Transactional
public class IdentityRequirementPolicyService {
    static final String SCHEMA = "STIR-IDENTITY-REQUIREMENTS-1";
    static final int MAX_REVIEW_DAYS = 730;
    private static final ObjectMapper JSON = new ObjectMapper();

    public enum Operation { LISTING_PUBLISH, OFFER_MAKE, ECONOMIC_ACTIVATION, TRADE_SIGN, HIGH_VALUE_TRADE }
    /** maxAgeDays: how recent the verification must be, or null. amountFrom: HIGH_VALUE_TRADE only, in the unit's smallest part. */
    public record Rule(Operation operation, AssuranceLevel assurance, Integer maxAgeDays, String amountFrom) {}
    public record PolicyRequest(List<Rule> rules, String explanation, LocalDate reviewBy) {}
    /** The highest level a person can reach here now. A requirement above it would shut everyone out. */
    public interface Reachability { AssuranceLevel reachable(); }

    private final JdbcTemplate db;
    private final ReferenceService references;
    private final Optional<Reachability> reachability;

    public IdentityRequirementPolicyService(JdbcTemplate db, ReferenceService references, Optional<Reachability> reachability) {
        this.db = db; this.references = references; this.reachability = reachability;
    }

    private static ResponseStatusException invalid(String code, String detail) { return new ResponseStatusException(BAD_REQUEST, code + ": " + detail); }

    List<Rule> validate(PolicyRequest r) {
        if (r == null || r.rules() == null || r.rules().size() > Operation.values().length) throw invalid("IDENTITY_RULES_INVALID", "one rule per operation at most");
        var reachable = reachability.map(Reachability::reachable).orElse(AssuranceLevel.IA0);
        var seen = EnumSet.noneOf(Operation.class);
        for (Rule rule : r.rules()) {
            if (rule == null || rule.operation() == null || rule.assurance() == null || !seen.add(rule.operation())
                    || rule.maxAgeDays() != null && (rule.maxAgeDays() < 1 || rule.maxAgeDays() > 365)
                    || (rule.operation() == Operation.HIGH_VALUE_TRADE) != (rule.amountFrom() != null && rule.amountFrom().matches("[1-9][0-9]{0,29}")))
                throw invalid("IDENTITY_RULES_INVALID", "each operation once, with a level; a high-value trade also needs the amount it starts at");
            if (!rule.assurance().atLeast(AssuranceLevel.IA2) || !reachable.atLeast(rule.assurance()))
                throw invalid("IDENTITY_LEVEL_UNREACHABLE", "nobody could reach that level here today");
        }
        if (r.explanation() == null || r.explanation().isBlank() || r.explanation().length() > 2000) throw invalid("IDENTITY_EXPLANATION_REQUIRED", "say why (at most 2000 characters)");
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        if (r.reviewBy() == null || !r.reviewBy().isAfter(today) || r.reviewBy().isAfter(today.plusDays(MAX_REVIEW_DAYS)))
            throw invalid("IDENTITY_REVIEW_DATE", "the review date must be within the next " + MAX_REVIEW_DAYS + " days");
        return List.copyOf(r.rules());
    }

    public Map<String, Object> setDirect(CurrentUser user, PolicyRequest r) {
        UUID community = ReferenceService.requireBoundCommunity(db, null);
        ReferenceService.requireCommunityAuthority(db, user, community);
        references.requireDirectMutationAllowed(community);
        UUID actor = ReferenceService.actor(user);
        apply(actor, community, r, actor, "COMMUNITY_AUTHORITY", null);
        return view();
    }

    /** Only from here and from OrdinaryGovernanceService.execute() for an approved proposal. */
    Map<String, Object> apply(UUID executor, UUID community, PolicyRequest r, UUID proposer, String decidedVia, UUID proposalId) {
        db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", ReferenceService.tenant() + ":identity-requirements:" + community);
        var rules = validate(r);
        int version = db.queryForObject("select coalesce(max(version),0)+1 from stir.identity_requirement_policy where tenant_id=? and community_id=?", Integer.class, ReferenceService.tenant(), community);
        var canonical = new LinkedHashMap<String, Object>();
        canonical.put("schema", SCHEMA); canonical.put("communityId", community.toString()); canonical.put("version", version); canonical.put("rules", plain(rules));
        canonical.put("explanation", r.explanation().trim()); canonical.put("reviewBy", r.reviewBy().toString()); canonical.put("proposedBy", proposer.toString());
        canonical.put("decidedVia", decidedVia); canonical.put("ordinaryProposalId", proposalId == null ? null : proposalId.toString());
        String json = ReferenceService.canonical(canonical);
        db.update("insert into stir.identity_requirement_policy(id,tenant_id,community_id,version,rules_json,explanation,review_by,proposed_by,decided_via,ordinary_proposal_id,canonical_json,digest_sha256,"
                + "created_by,created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", UUID.randomUUID(), ReferenceService.tenant(), community, version, write(rules), r.explanation().trim(), Date.valueOf(r.reviewBy()),
            proposer, decidedVia, proposalId, json, ReferenceService.digest(json), executor, Timestamp.from(Instant.now()));
        return current();
    }

    /** The rules in force, or null while the community has decided none. */
    public Map<String, Object> current() {
        var rows = db.queryForList("select version,rules_json,explanation,review_by,proposed_by,decided_via,digest_sha256,created_at from stir.identity_requirement_policy where tenant_id=? "
            + "order by version desc limit 1", ReferenceService.tenant());
        if (rows.isEmpty()) return null;
        var out = new LinkedHashMap<>(rows.getFirst());
        out.put("rules", read((String) out.remove("rules_json")));
        out.put("reviewOverdue", !((Date) out.get("review_by")).toLocalDate().isAfter(LocalDate.now(ZoneOffset.UTC)));
        return out;
    }
    public Optional<Rule> rule(Operation operation) {
        return db.queryForList("select rules_json from stir.identity_requirement_policy where tenant_id=? order by version desc limit 1", String.class, ReferenceService.tenant())
            .stream().flatMap(json -> read(json).stream()).filter(rule -> rule.operation() == operation).findFirst();
    }
    public Map<String, Object> view() {
        UUID community = ReferenceService.requireBoundCommunity(db, null);
        var out = new LinkedHashMap<String, Object>();
        out.put("communityId", community); out.put("policy", current());
        out.put("reachable", reachability.map(Reachability::reachable).orElse(AssuranceLevel.IA0));
        var settings = db.queryForList("select ordinary_governance_enabled from stir.community_governance_settings where tenant_id=? and community_id=?", ReferenceService.tenant(), community);
        out.put("ordinaryGovernanceEnabled", !settings.isEmpty() && Boolean.TRUE.equals(settings.getFirst().get("ordinary_governance_enabled")));
        return out;
    }
    String stateDigest() {
        var current = current();
        return ReferenceService.digest(ReferenceService.canonical(Map.of("identityRequirementPolicyVersion", current == null ? 0 : current.get("version"))));
    }

    static List<Map<String, Object>> plain(List<Rule> rules) { return JSON.convertValue(rules, new TypeReference<>() {}); }
    static List<Rule> rules(Object plain) { return JSON.convertValue(plain, new TypeReference<>() {}); }
    private static String write(List<Rule> rules) { try { return JSON.writeValueAsString(rules); } catch (Exception e) { throw new IllegalStateException(e); } }
    private static List<Rule> read(String json) { try { return JSON.readValue(json, new TypeReference<>() {}); } catch (Exception e) { throw new IllegalStateException(e); } }
}
