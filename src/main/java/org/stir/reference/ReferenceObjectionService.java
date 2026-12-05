package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.stir.notification.NotificationService;
import static org.springframework.http.HttpStatus.*;

/**
 * "Why this band?" as a route (REFERENCE_OBJECTIONS.md, R3). A participant objects to a community value
 * reference (its value or band, its category, the eligibility of its evidence) and the community
 * authority gives a reasoned answer: upheld, partly upheld or not upheld, with the follow-up an upheld
 * objection leads to. The answer never rewrites a reference: a follow-up goes through the existing
 * governed paths (policy, a new reference proposal, a definition review).
 *
 * <ul>
 *   <li>Any person who can read references may object; a service principal may not.</li>
 *   <li>Only the community authority answers (ReferenceService.requireCommunityAuthority: owner/admin
 *   while ordinary governance is off, an electorate member once it is on), never the objector, never
 *   the platform superuser by virtue of being one.</li>
 *   <li>Answers are visible to every reader; who objected is visible to the objector and to the
 *   community authority only.</li>
 *   <li>At most three open objections per person and reference, so the route cannot be flooded.</li>
 * </ul>
 */
@Service @Transactional
public class ReferenceObjectionService {
    static final Set<String> GROUNDS = Set.of("VALUE", "BAND", "CATEGORY", "ELIGIBILITY", "OTHER");
    static final Set<String> OUTCOMES = Set.of("UPHELD", "PARTLY_UPHELD", "NOT_UPHELD");
    static final Set<String> FOLLOW_UPS = Set.of("NONE", "POLICY_REVIEW", "REFERENCE_REVIEW", "CATEGORY_REVIEW");
    static final int MAX_OPEN_PER_PERSON = 3;

    private final JdbcTemplate db;
    private final ReferenceService references;
    private final NotificationService notifications;

    public ReferenceObjectionService(JdbcTemplate db, ReferenceService references, NotificationService notifications) {
        this.db = db; this.references = references; this.notifications = notifications;
    }

    public record ObjectionRequest(String ground, String statement) {}
    public record AnswerRequest(String outcome, String reasoning, String followUp) {}

    static UUID person(CurrentUser user) {
        if (user == null || user.isService() || user.getUserId() == null) throw new AccessDeniedException("PERSON_ONLY");
        return user.getUserId();
    }

    public Map<String, Object> object(CurrentUser user, UUID definitionId, ObjectionRequest r) {
        UUID objector = person(user);
        references.definition(definitionId);
        if (r == null || r.ground() == null || !GROUNDS.contains(r.ground()))
            throw new ResponseStatusException(BAD_REQUEST, "OBJECTION_GROUND_INVALID: say what you object to");
        String statement = r.statement() == null ? "" : r.statement().trim();
        if (statement.length() < 10 || statement.length() > 4000)
            throw new ResponseStatusException(BAD_REQUEST, "OBJECTION_STATEMENT_REQUIRED: explain your objection (10 to 4000 characters)");
        lock(definitionId);
        Integer open = db.queryForObject("select count(*) from stir.reference_objection where tenant_id=? and definition_id=? and objector_user_id=? and status='OPEN'",
            Integer.class, ReferenceService.tenant(), definitionId, objector);
        if (open != null && open >= MAX_OPEN_PER_PERSON)
            throw new ResponseStatusException(CONFLICT, "OBJECTION_LIMIT: wait for an answer to your open objections first");
        var current = references.current(definitionId);
        UUID id = UUID.randomUUID();
        db.update("insert into stir.reference_objection (id,tenant_id,definition_id,reference_id,ground,statement,objector_user_id,status,created_at)"
                + " values (?,?,?,?,?,?,?, 'OPEN', ?)",
            id, ReferenceService.tenant(), definitionId, current == null ? null : current.get("id"), r.ground(), statement, objector, Timestamp.from(Instant.now()));
        return one(user, id);
    }

    public Map<String, Object> withdraw(CurrentUser user, UUID objectionId) {
        UUID actor = person(user);
        var row = row(objectionId);
        if (!actor.equals(row.get("objector_user_id"))) throw new AccessDeniedException("Only the objector may withdraw an objection");
        if (!"OPEN".equals(row.get("status"))) throw new ResponseStatusException(CONFLICT, "OBJECTION_CLOSED: this objection is no longer open");
        db.update("update stir.reference_objection set status='WITHDRAWN', closed_at=? where tenant_id=? and id=?",
            Timestamp.from(Instant.now()), ReferenceService.tenant(), objectionId);
        return one(user, objectionId);
    }

    public Map<String, Object> answer(CurrentUser user, UUID objectionId, AnswerRequest r) {
        ReferenceService.requireCommunityAuthority(db, user, null);
        UUID actor = ReferenceService.actor(user);
        lock(objectionId);
        var row = row(objectionId);
        if (actor.equals(row.get("objector_user_id")))
            throw new ResponseStatusException(CONFLICT, "OBJECTION_OWN: someone else in the community authority must answer your own objection");
        if (!"OPEN".equals(row.get("status"))) throw new ResponseStatusException(CONFLICT, "OBJECTION_CLOSED: this objection is no longer open");
        if (r == null || !OUTCOMES.contains(r.outcome()) || !FOLLOW_UPS.contains(r.followUp()))
            throw new ResponseStatusException(BAD_REQUEST, "OBJECTION_ANSWER_INVALID: choose an outcome and a follow-up");
        if (!"NOT_UPHELD".equals(r.outcome()) && "NONE".equals(r.followUp()))
            throw new ResponseStatusException(BAD_REQUEST, "OBJECTION_FOLLOW_UP_REQUIRED: an upheld objection names what will be reviewed");
        String reasoning = r.reasoning() == null ? "" : r.reasoning().trim();
        if (reasoning.length() < 10 || reasoning.length() > 4000)
            throw new ResponseStatusException(BAD_REQUEST, "OBJECTION_REASONING_REQUIRED: give your reasons (10 to 4000 characters)");
        Instant now = Instant.now();
        db.update("insert into stir.reference_objection_answer (id,tenant_id,objection_id,outcome,reasoning,follow_up,answered_by,answered_at) values (?,?,?,?,?,?,?,?)",
            UUID.randomUUID(), ReferenceService.tenant(), objectionId, r.outcome(), reasoning, r.followUp(), actor, Timestamp.from(now));
        db.update("update stir.reference_objection set status='ANSWERED', closed_at=? where tenant_id=? and id=?",
            Timestamp.from(now), ReferenceService.tenant(), objectionId);
        notifications.create(ReferenceService.tenant(), (UUID) row.get("objector_user_id"), "OBJECTION_ANSWERED", "REFERENCE", (UUID) row.get("definition_id"));
        return one(user, objectionId);
    }

    /** Every objection about this reference, newest first, with its answer. */
    public List<Map<String, Object>> list(CurrentUser user, UUID definitionId) {
        references.definition(definitionId);
        boolean authority = isAuthority(user);
        UUID viewer = user == null ? null : user.getUserId();
        return db.queryForList(SELECT + " where o.tenant_id=? and o.definition_id=? order by o.created_at desc limit 200", ReferenceService.tenant(), definitionId)
            .stream().map(row -> shape(row, viewer, authority)).toList();
    }

    /** How many objections about this reference are waiting for an answer. */
    public Map<String, Object> summary(UUID definitionId) {
        references.definition(definitionId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("open", db.queryForObject("select count(*) from stir.reference_objection where tenant_id=? and definition_id=? and status='OPEN'",
            Integer.class, ReferenceService.tenant(), definitionId));
        out.put("answered", db.queryForObject("select count(*) from stir.reference_objection where tenant_id=? and definition_id=? and status='ANSWERED'",
            Integer.class, ReferenceService.tenant(), definitionId));
        return out;
    }

    private Map<String, Object> one(CurrentUser user, UUID id) {
        var rows = db.queryForList(SELECT + " where o.tenant_id=? and o.id=?", ReferenceService.tenant(), id);
        if (rows.isEmpty()) throw new ResponseStatusException(NOT_FOUND, "Objection not found");
        return shape(rows.getFirst(), user == null ? null : user.getUserId(), isAuthority(user));
    }
    private Map<String, Object> row(UUID id) {
        var rows = db.queryForList("select * from stir.reference_objection where tenant_id=? and id=?", ReferenceService.tenant(), id);
        if (rows.isEmpty()) throw new ResponseStatusException(NOT_FOUND, "Objection not found");
        return rows.getFirst();
    }
    private static Map<String, Object> shape(Map<String, Object> row, UUID viewer, boolean authority) {
        var out = new LinkedHashMap<>(row);
        boolean mine = viewer != null && viewer.equals(row.get("objector_user_id"));
        out.put("mine", mine);
        if (!mine && !authority) out.remove("objector_user_id");
        return out;
    }
    private boolean isAuthority(CurrentUser user) {
        try { ReferenceService.requireCommunityAuthority(db, user, null); return true; }
        catch (RuntimeException notAuthority) { return false; }
    }
    private void lock(UUID key) {
        db.queryForList("select pg_advisory_xact_lock(hashtextextended(?,0))", ReferenceService.tenant() + ":objection:" + key);
    }

    private static final String SELECT = "select o.id, o.definition_id, o.reference_id, o.ground, o.statement, o.objector_user_id, o.status, o.created_at, o.closed_at,"
        + " a.outcome, a.reasoning, a.follow_up, a.answered_by, a.answered_at"
        + " from stir.reference_objection o left join stir.reference_objection_answer a on a.objection_id=o.id and a.tenant_id=o.tenant_id";
}
