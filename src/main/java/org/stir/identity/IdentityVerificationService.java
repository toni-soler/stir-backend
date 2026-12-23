package org.stir.identity;

import static org.springframework.http.HttpStatus.*;

import es.idynamicsax.idax.security.CurrentUser;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.transaction.annotation.Transactional;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.evidence.EvidenceVault;
import org.stir.identity.keys.KeyManagementService;
import org.stir.identity.provider.IdentityVerificationProvider;
import org.stir.identity.provider.InternalIdentityProvider;
import org.stir.negotiation.CanonicalJson;

/**
 * A person's own verification: a short session bound to them, one-use upload slots, and nothing readable back but the
 * state. Someone else's verification does not exist here: the lookup runs under the caller's own row scope.
 */
@Transactional
public class IdentityVerificationService {
    /** The text people accept (frontend, idConsent*). A new text is a new version. */
    public static final String CONSENT_VERSION = "2026-1";
    static final Set<String> DOCUMENT_TYPES = Set.of("PASSPORT", "ID_CARD", "RESIDENCE_PERMIT");
    static final String LIVE = "('COLLECTING','SUBMITTED','PROCESSING','PENDING_REVIEW')";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final IdentityAccess access;
    private final IdentityProviders providers;
    private final IdentityService identities;
    private final IdentityCredentialService credentials;
    private final IdentityPurgeService purge;
    private final KeyManagementService keys;
    private final EvidenceVault vault;
    private final IdentityProperties properties;

    public IdentityVerificationService(IdentityAccess access, IdentityProviders providers, IdentityService identities, IdentityCredentialService credentials,
            IdentityPurgeService purge, KeyManagementService keys, EvidenceVault vault, IdentityProperties properties) {
        this.access = access; this.providers = providers; this.identities = identities; this.credentials = credentials;
        this.purge = purge; this.keys = keys; this.vault = vault; this.properties = properties;
    }

    public record StartRequest(AssuranceLevel assurance, String documentType, String documentCountry, String consentVersion) {}
    /** sessionToken is shown once and never stored. challenge: which side to turn the head to in the second selfie. */
    public record Session(UUID id, String sessionToken, Instant expiresAt, Set<EvidenceKind> required, String challenge) {
        @Override public String toString() { return "Session[" + id + "]"; }
    }
    public record Slot(UUID uploadId, String uploadToken, Instant expiresAt) {
        @Override public String toString() { return "Slot[" + uploadId + "]"; }
    }
    public record VerificationView(UUID id, String status, String outcomeCode, AssuranceLevel requested, Instant createdAt, Instant completedAt, Instant sessionExpiresAt,
            Set<EvidenceKind> required, Set<EvidenceKind> uploaded, String challenge, boolean evidenceDeleted) {}
    public record Me(boolean available, AssuranceLevel reachable, String consentVersion, AssuranceLevel assurance, Instant verifiedAt, Instant expiresAt,
            Map<String, Object> claims, VerificationView verification, Set<IdentityAccess.Role> operatorRoles) {}
    record Row(UUID id, UUID subject, String status, String provider, String reference, AssuranceLevel requested, String declaredType, String sessionDigest,
            Instant sessionExpiresAt, String challenge) {}

    // --- reading ---
    public Me me(CurrentUser user) {
        UUID person = IdentityAccess.person(user), subject = identities.subjectOf(person).orElse(null);
        var credential = identities.current(subject).orElse(null);
        var latest = subject == null ? null : access.db.queryForList("select id from stir.identity_verification where subject_id=? order by created_at desc limit 1", UUID.class, subject)
            .stream().findFirst().orElse(null);
        return new Me(providers.available(), providers.reachable(), CONSENT_VERSION, credential == null ? AssuranceLevel.IA0 : credential.assurance(),
            credential == null ? null : credential.issuedAt(), credential == null ? null : credential.expiresAt(), credential == null ? Map.of() : credential.claims(),
            latest == null ? null : view(user, latest), access.roles(person));
    }

    public VerificationView view(CurrentUser user, UUID id) {
        Row row = own(user, id);
        var v = access.db.queryForMap("select outcome_code,created_at,completed_at,evidence_purged_at from stir.identity_verification where id=?", id);
        var kinds = new TreeSet<EvidenceKind>();
        access.asSystem(() -> access.db.queryForList("select kind from stir.identity_evidence where verification_id=? and status<>'PURGED'", String.class, id))
            .forEach(kind -> kinds.add(EvidenceKind.valueOf(kind)));
        return new VerificationView(id, row.status(), (String) v.get("outcome_code"), row.requested(), IdentityAccess.instant(v.get("created_at")),
            IdentityAccess.instant(v.get("completed_at")), row.sessionExpiresAt(), required(row), kinds, row.challenge(), v.get("evidence_purged_at") != null);
    }

    /** Runs without any elevated scope: row level security shows a person only their own. */
    private Row own(CurrentUser user, UUID id) {
        UUID person = IdentityAccess.person(user);
        return access.db.query("select v.id,v.subject_id,v.status,v.provider,v.provider_reference,v.requested_assurance,v.declared_type,v.session_digest,v.session_expires_at,v.challenge "
                + "from stir.identity_verification v join stir.identity_subject s on s.id=v.subject_id where v.tenant_id=? and v.id=? and s.user_id=?",
            (rs, i) -> new Row(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3), rs.getString(4), rs.getString(5), AssuranceLevel.valueOf(rs.getString(6)),
                rs.getString(7), rs.getString(8), rs.getTimestamp(9).toInstant(), rs.getString(10)), IdentityAccess.tenant(), id, person)
            .stream().findFirst().orElseThrow(IdentityErrors::notFound);
    }
    private Set<EvidenceKind> required(Row row) {
        return row.declaredType() == null ? Set.of() : InternalIdentityProvider.required(row.declaredType(), row.requested());
    }

    // --- session ---
    public Session start(CurrentUser user, StartRequest r) {
        UUID person = IdentityAccess.person(user), tenant = IdentityAccess.tenant();
        var provider = providers.current();
        var descriptor = provider.descriptor();
        if (r == null || !CONSENT_VERSION.equals(r.consentVersion()))
            throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_CONSENT_REQUIRED", "accept how your pictures are processed first");
        if (r.assurance() == null || !descriptor.assurance().contains(r.assurance()))
            throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_LEVEL_UNAVAILABLE", "this level cannot be verified here");
        boolean pictures = descriptor.collectsEvidenceInStir();
        if (pictures && (r.documentType() == null || !DOCUMENT_TYPES.contains(r.documentType()) || r.documentCountry() == null
                || !Set.of(Locale.getISOCountries()).contains(r.documentCountry())))
            throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_DOCUMENT_INVALID", "choose the document and its country");
        return access.asSystem(() -> {
            access.lock("subject:" + person);
            UUID subject = subject(person);
            // Per subject; the controller's rate limit is per account, so erasing and starting again gains nothing.
            int today = access.db.queryForObject("select count(*) from stir.identity_verification where subject_id=? and created_at>?", Integer.class, subject,
                Timestamp.from(access.now().minusSeconds(86400)));
            if (today >= properties.session().maxPerDay()) throw IdentityErrors.of(TOO_MANY_REQUESTS, "IDENTITY_TOO_MANY_ATTEMPTS", "too many attempts today; try again tomorrow");
            for (var live : access.db.queryForList("select id,status from stir.identity_verification where subject_id=? and status in " + LIVE, subject)) {
                if (!"COLLECTING".equals(live.get("status"))) throw IdentityErrors.of(CONFLICT, "IDENTITY_IN_PROGRESS", "your verification is already being processed");
                finish((UUID) live.get("id"), "CANCELLED", "RESTARTED");
            }
            UUID id = UUID.randomUUID();
            String token = token(), challenge = pictures && r.assurance().atLeast(AssuranceLevel.IA3) ? RANDOM.nextBoolean() ? "TURN_LEFT" : "TURN_RIGHT" : null;
            Instant expires = access.now().plus(properties.session().duration());
            String reference = provider.startVerification(new IdentityVerificationProvider.Start(id, r.assurance()));
            access.db.update("insert into stir.identity_verification(id,tenant_id,subject_id,provider,provider_reference,method,requested_assurance,declared_type,declared_country,status,"
                    + "session_digest,session_expires_at,challenge,consent_version,created_at) values (?,?,?,?,?,?,?,?,?,'COLLECTING',?,?,?,?,?)",
                id, tenant, subject, descriptor.key(), reference, !pictures ? "EXTERNAL" : r.assurance().atLeast(AssuranceLevel.IA3) ? "DOCUMENT_SELFIE" : "DOCUMENT", r.assurance().name(),
                pictures ? r.documentType() : null, pictures ? r.documentCountry() : null, digest(token), Timestamp.from(expires), challenge, CONSENT_VERSION, access.stamp());
            access.audit(Actor.SUBJECT, subject, id, "VERIFICATION_CREATED", r.assurance().name());
            if (today + 1 >= properties.session().highVelocityPerDay()) access.signal(id, subject, RiskSignal.review(RiskSignal.Code.HIGH_VELOCITY, "STIR"));
            return new Session(id, token, expires, pictures ? InternalIdentityProvider.required(r.documentType(), r.assurance()) : Set.of(), challenge);
        });
    }
    private UUID subject(UUID person) {
        return identities.subjectOf(person).orElseGet(() -> {
            UUID id = UUID.randomUUID();
            access.db.update("insert into stir.identity_subject(id,tenant_id,user_id,status,created_at) values (?,?,?,'ACTIVE',?)", id, IdentityAccess.tenant(), person, access.stamp());
            return id;
        });
    }

    private Row collecting(CurrentUser user, UUID id, String sessionToken) {
        Row row = own(user, id);
        boolean open = "COLLECTING".equals(row.status()) && row.sessionExpiresAt().isAfter(access.now());
        if (!open || !matches(sessionToken, row.sessionDigest())) throw IdentityErrors.of(CONFLICT, "IDENTITY_SESSION_EXPIRED", "this session is over; start again");
        return row;
    }

    /** A one-use permission to upload one picture of one kind. Asking again withdraws the previous one. */
    public Slot slot(CurrentUser user, UUID id, String sessionToken, EvidenceKind kind) {
        providers.current();
        Row row = collecting(user, id, sessionToken);
        if (kind == null || !required(row).contains(kind)) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_PICTURE_UNEXPECTED", "this verification does not use that picture");
        UUID slot = UUID.randomUUID();
        String token = token();
        Instant expires = access.now().plus(properties.session().uploadSlot());
        access.asSystem(() -> {
            access.db.update("update stir.identity_upload_slot set used_at=? where verification_id=? and kind=? and used_at is null", access.stamp(), id, kind.name());
            access.db.update("insert into stir.identity_upload_slot(id,tenant_id,verification_id,subject_id,kind,token_digest,expires_at) values (?,?,?,?,?,?,?)",
                slot, IdentityAccess.tenant(), id, row.subject(), kind.name(), digest(token), Timestamp.from(expires));
        });
        return new Slot(slot, token, expires);
    }

    /** Spends the slot before anything looks at the bytes, so a slot can never be tried twice. */
    public EvidenceKind spendSlot(CurrentUser user, UUID id, UUID slot, String token) {
        providers.current();
        Row row = own(user, id);
        return access.asSystem(() -> {
            var found = access.db.queryForList("select kind,token_digest from stir.identity_upload_slot where id=? and verification_id=? and used_at is null and expires_at>? for update",
                slot, id, access.stamp());
            if (found.isEmpty() || !"COLLECTING".equals(row.status()) || !row.sessionExpiresAt().isAfter(access.now()) || !matches(token, (String) found.getFirst().get("token_digest")))
                throw IdentityErrors.of(CONFLICT, "IDENTITY_UPLOAD_REFUSED", "this upload is no longer valid; take the picture again");
            access.db.update("update stir.identity_upload_slot set used_at=? where id=?", access.stamp(), slot);
            return EvidenceKind.valueOf((String) found.getFirst().get("kind"));
        });
    }

    /**
     * Keeps a sanitised picture, encrypted. Returns false, and keeps nothing, when a picture of the person has the
     * pixels of one sent before: a selfie is taken for one session and is worth nothing in another.
     */
    public boolean keep(CurrentUser user, UUID id, EvidenceKind kind, byte[] clean) {
        Row row = own(user, id);
        UUID tenant = IdentityAccess.tenant();
        return access.asSystem(() -> {
            // Held until this ends: a picture cannot be exchanged once the verification has been submitted.
            if (!"COLLECTING".equals(access.db.queryForObject("select status from stir.identity_verification where id=? for update", String.class, id)))
                throw IdentityErrors.of(CONFLICT, "IDENTITY_SESSION_EXPIRED", "this session is over; start again");
            // What was drawn and not what was sent: other metadata, a trailer or another container do not make it another picture.
            byte[] content = sha256(clean);
            boolean otherSubject = false, before = false;
            for (int version : keys.macVersions()) {
                for (var seen : access.db.queryForList("select subject_id,verification_id,kind from stir.identity_evidence where tenant_id=? and content_mac=?", tenant, keys.mac(version, mac(tenant), content))) {
                    otherSubject |= !row.subject().equals(seen.get("subject_id"));
                    before |= !id.equals(seen.get("verification_id")) || !kind.name().equals(seen.get("kind"));
                }
            }
            if (before && kind.ofPerson()) {
                access.signal(id, row.subject(), RiskSignal.review(RiskSignal.Code.REPLAY_SUSPECTED, "STIR"));
                access.audit(Actor.SUBJECT, row.subject(), id, "EVIDENCE_REFUSED", "REPLAY_SUSPECTED");
                return false;
            }
            if (otherSubject) access.signal(id, row.subject(), RiskSignal.review(RiskSignal.Code.DOCUMENT_REUSED, "STIR"));
            purge.purge(access.db.queryForList("select id from stir.identity_evidence where verification_id=? and kind=? and status<>'PURGED'", UUID.class, id, kind.name()), Actor.SUBJECT, "REPLACED");
            UUID evidence = UUID.randomUUID();
            var sealed = vault.store(tenant, evidence, kind, clean);
            var tag = keys.mac(mac(tenant), content);
            try {
                access.db.update("insert into stir.identity_evidence(id,tenant_id,verification_id,subject_id,kind,status,size_bytes,content_mac,mac_key_version,wrapped_key,key_version,created_at,retain_until) "
                        + "values (?,?,?,?,?,'UPLOADED',?,?,?,?,?,?,?)", evidence, tenant, id, row.subject(), kind.name(), clean.length, tag.value(), tag.version(), sealed.wrappedKey(), sealed.keyVersion(),
                    access.stamp(), Timestamp.from(access.now().plus(properties.retention().evidence())));
            } catch (RuntimeException e) { vault.destroy(evidence); throw e; }
            access.audit(Actor.SUBJECT, row.subject(), id, "EVIDENCE_UPLOADED", kind.name());
            return true;
        });
    }

    /** Closes the session: its token is spent and nothing more can be added. */
    public void submit(CurrentUser user, UUID id, String sessionToken) {
        providers.current();
        Row row = collecting(user, id, sessionToken);
        access.asSystem(() -> {
            var present = new HashSet<>(access.db.queryForList("select kind from stir.identity_evidence where verification_id=? and status='UPLOADED'", String.class, id));
            if (!required(row).stream().allMatch(kind -> present.contains(kind.name()))) throw IdentityErrors.of(CONFLICT, "IDENTITY_PICTURES_MISSING", "some pictures are missing");
            int moved = access.db.update("update stir.identity_verification set status='SUBMITTED',session_digest=null,submitted_at=? where id=? and status='COLLECTING'", access.stamp(), id);
            if (moved != 1) throw IdentityErrors.of(CONFLICT, "IDENTITY_IN_PROGRESS", "your verification is already being processed");
            access.audit(Actor.SUBJECT, row.subject(), id, "VERIFICATION_SUBMITTED", "OK");
        });
    }

    /** Withdraws a verification at any moment before its result; its pictures are destroyed in the same step. */
    public void cancel(CurrentUser user, UUID id) {
        Row row = own(user, id);
        if (!Set.of("COLLECTING", "SUBMITTED", "PENDING_REVIEW").contains(row.status())) throw IdentityErrors.of(CONFLICT, "IDENTITY_IN_PROGRESS", "this verification can no longer be cancelled");
        access.asSystem(() -> finish(id, "CANCELLED", "CANCELLED_BY_PERSON"));
    }
    private void finish(UUID id, String status, String code) {
        access.db.update("update stir.identity_verification set status=?,outcome_code=?,session_digest=null,completed_at=? where id=? and status in " + LIVE, status, code, access.stamp(), id);
        UUID subject = access.db.queryForObject("select subject_id from stir.identity_verification where id=?", UUID.class, id);
        access.audit(Actor.SUBJECT, subject, id, "VERIFICATION_" + status, code);
        purge.purgeVerification(id, Actor.SUBJECT, status);
    }

    /**
     * Erases a person's identity: pictures, credentials and claims go, and the link between the account and the subject is
     * cut. What stays hangs from a random id nobody can trace back: risk signals, results without attributes, and the
     * keyed fingerprint of the document for a limited time, so an exclusion cannot be undone by erasing and starting again.
     */
    public void erase(CurrentUser user) {
        UUID person = IdentityAccess.person(user), subject = identities.subjectOf(person).orElseThrow(IdentityErrors::notFound);
        access.asSystem(() -> {
            access.lock("subject:" + person);
            for (var live : access.db.queryForList("select id,provider,provider_reference from stir.identity_verification where subject_id=? and status in " + LIVE, subject))
                finish((UUID) live.get("id"), "CANCELLED", "ERASED");
            for (var v : access.db.queryForList("select provider,provider_reference from stir.identity_verification where subject_id=? and provider_reference is not null", subject))
                providers.all().stream().filter(p -> p.descriptor().key().equals(v.get("provider"))).forEach(p -> p.cancel((String) v.get("provider_reference")));
            credentials.revoke(Actor.SUBJECT, "subject_id", subject, "ERASED");
            access.db.update("update stir.identity_verification set document_type=null,document_country=null,declared_type=null,declared_country=null,claims_json=null,face_score=null,provider_reference=null,"
                + "erasure_salt=null where subject_id=?", subject);
            access.db.update("update stir.identity_document_fingerprint set retain_until=? where subject_id=?", Timestamp.from(access.now().plus(properties.retention().erasedFingerprint())), subject);
            access.audit(Actor.SUBJECT, subject, null, "SUBJECT_ERASED", "OK");
            access.db.update("update stir.identity_subject set user_id=null,status='ERASED',erased_at=?,erasure_salt=null where id=?", access.stamp(), subject);
            // Only now: the database keeps a credential for as long as its subject has an account.
            access.db.update("delete from stir.identity_credential where subject_id=?", subject);
            credentials.forget(person);
        });
    }

    // --- tokens ---
    static String mac(UUID tenant) { return "STIR-IDENTITY-CONTENT-1|" + tenant; }
    private static String token() {
        byte[] bytes = new byte[32]; RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    /** 256 random bits: a plain digest is enough, there is nothing to guess. */
    private static String digest(String token) { return CanonicalJson.sha256Hex(token.getBytes(StandardCharsets.US_ASCII)); }
    private static boolean matches(String token, String digest) {
        return token != null && digest != null && token.length() <= 100 && MessageDigest.isEqual(digest(token).getBytes(StandardCharsets.US_ASCII), digest.getBytes(StandardCharsets.US_ASCII));
    }
    private static byte[] sha256(byte[] bytes) {
        try { return MessageDigest.getInstance("SHA-256").digest(bytes); } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
