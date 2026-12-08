package org.stir.reference;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.security.*;
import java.sql.*;
import java.time.*;
import java.util.*;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.function.Executable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.web.server.ResponseStatusException;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** REPLACE_CONTROLLER with a public notice period and the replaced holder's right to object
 * (CREDENTIAL_RECOVERY.md), against the real migration chain. The notice period is seven days; a
 * controllable clock lets the tests move past it without waiting. */
@Testcontainers
class ControllerReplacementPostgresTest {
    @Container static PostgreSQLContainer<?> postgres=new PostgreSQLContainer<>("postgres:17-alpine");

    static final class MutableClock extends Clock {
        Instant now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
        void advance(Duration d) { now=now.plus(d); }
    }

    Connection connection; JdbcTemplate jdbc; SevenKeysService service; CurrentUser user; MutableClock clock;
    UUID tenant=UUID.randomUUID(), community=UUID.randomUUID(), authority=UUID.randomUUID();
    KeyPair[] keys=new KeyPair[7]; KeyPair guardian; UUID[] credentials=new UUID[7],controllers=new UUID[7];
    UUID guardianCredential=UUID.randomUUID();
    KeyPair incoming; UUID incomingCredential, incomingController;

    @BeforeAll static void migrate() throws Exception {
        try(var c=DriverManager.getConnection(postgres.getJdbcUrl(),postgres.getUsername(),postgres.getPassword());var s=c.createStatement()) {
            s.execute("create role idax_app; create role idax_admin");
        }
        IdaxCoreMembershipFixture.install(postgres);
        Flyway.configure().dataSource(postgres.getJdbcUrl(),postgres.getUsername(),postgres.getPassword())
            .schemas("stir").locations("classpath:db/migration-stir").load().migrate();
    }
    @BeforeEach void setup() throws Exception {
        connection=DriverManager.getConnection(postgres.getJdbcUrl(),postgres.getUsername(),postgres.getPassword());
        connection.setAutoCommit(false); jdbc=new JdbcTemplate(new SingleConnectionDataSource(connection,true));
        jdbc.update("insert into stir.marketplace_economic_binding values (?,?,?,now())",tenant,community,UUID.randomUUID());
        jdbc.execute("set local role idax_governed_verifier");
        jdbc.queryForObject("select set_config('app.tenant_id',?,true)",String.class,tenant.toString());
        TenantContext.set(new TenantContext(tenant,null,UUID.randomUUID(),"test",TenantContext.DbRole.IDAX_APP));
        user=mock(CurrentUser.class); UUID actorId=UUID.randomUUID(); when(user.getUserId()).thenReturn(actorId);
        IdaxCoreMembershipFixture.member(connection,tenant,actorId,"owner");
        clock=new MutableClock();
        service=new SevenKeysService(jdbc,new WebAuthnCredentialService(jdbc),clock);
        for(int i=0;i<7;i++) { keys[i]=key();credentials[i]=UUID.randomUUID();controllers[i]=UUID.randomUUID(); }
        guardian=key(); incoming=key(); incomingCredential=UUID.randomUUID(); incomingController=UUID.randomUUID();
        bootstrap();
    }
    @AfterEach void close() throws Exception { connection.rollback();connection.close();TenantContext.clear(); }

    static KeyPair key() throws Exception { return KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); }
    static String publicKey(KeyPair pair) {
        byte[] encoded=pair.getPublic().getEncoded();
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOfRange(encoded,encoded.length-32,encoded.length));
    }
    static String sign(KeyPair pair,byte[] bytes) throws Exception {
        Signature s=Signature.getInstance("Ed25519");s.initSign(pair.getPrivate());s.update(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
    }
    static String reason(Executable call) {
        var e=assertThrows(ResponseStatusException.class,call);
        return e.getReason();
    }

    void bootstrap() throws Exception {
        var pub=new ArrayList<Map<String,Object>>();
        for(int i=0;i<7;i++) pub.add(Map.of("ordinal",i+1,"controllerId",controllers[i].toString(),
            "credentialId",credentials[i].toString(),"publicKey",publicKey(keys[i])));
        var payload=new LinkedHashMap<String,Object>();
        payload.put("format","STIR-SEVEN-KEYS-BOOTSTRAP-1");payload.put("tenantId",tenant.toString());
        payload.put("communityId",community.toString());payload.put("authorityId",authority.toString());
        payload.put("seats",pub);payload.put("guardianCredentialId",guardianCredential.toString());
        payload.put("guardianPublicKey",publicKey(guardian));
        payload.put("constitutionDigest",ReferenceService.digest(ReferenceService.canonical(SevenKeysService.initialConstitution())));
        byte[] message=SevenKeysCrypto.message(SevenKeysCrypto.BOOTSTRAP_DOMAIN,payload);
        var seats=new ArrayList<SevenKeysService.SeatInput>();
        for(int i=0;i<7;i++) seats.add(new SevenKeysService.SeatInput(i+1,controllers[i],credentials[i],publicKey(keys[i]),sign(keys[i],message)));
        service.bootstrap(user,new SevenKeysService.Bootstrap(authority,community,seats,guardianCredential,publicKey(guardian),sign(guardian,message)));
    }
    void suspend(int seat) throws Exception {
        long sequence=((Number)service.view(community).get("nextSequence")).longValue(); var at=Instant.now();
        var payload=Map.<String,Object>of("format","STIR-KEY-SUSPENSION-1","tenantId",tenant.toString(),
            "communityId",community.toString(),"authorityId",authority.toString(),"seat",seat,
            "credentialId",credentials[seat-1].toString(),"reasonCode","HOLDER_LEFT",
            "evidenceRefs",List.of("assembly-minutes-12"),"sequence",sequence,"declaredAt",at.toString());
        service.suspend(community,new SevenKeysService.SuspensionInput(seat,credentials[seat-1],sequence,at,"HOLDER_LEFT",
            List.of("assembly-minutes-12"),sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,payload))));
    }
    Map<String,Object> replacementAfter(int seat,UUID newController,UUID newCredential,KeyPair newKey) {
        var after=new LinkedHashMap<String,Object>();
        after.put("affectedSeat",seat); after.put("oldControllerId",controllers[seat-1].toString());
        after.put("oldCredentialId",credentials[seat-1].toString()); after.put("controllerId",newController.toString());
        after.put("newCredentialId",newCredential.toString()); after.put("newPublicKey",publicKey(newKey));
        after.put("replacementEvidenceRefs",List.of("assembly-minutes-12")); after.put("reason","The holder of seat "+seat+" left the community");
        after.put("noticePeriodDays",7);
        return after;
    }
    UUID propose(Map<String,Object> after) {
        UUID id=UUID.randomUUID();
        service.propose(user,community,new SevenKeysService.ProposalInput(id,"REPLACE_CONTROLLER",after,
            List.of("controllerId","credentialId"),"Seat holder left for good",List.of("assembly-minutes-12")));
        return id;
    }
    UUID proposeReplacement() { return propose(replacementAfter(4,incomingController,incomingCredential,incoming)); }
    Map<String,Object> payload(UUID id) { return ReferenceService.parse((String)service.proposal(id).get("payloadJson")); }
    void signSeat(UUID id,int seat) throws Exception {
        service.sign(id,new SevenKeysService.SignatureInput(seat,credentials[seat-1],
            sign(keys[seat-1],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(id)))));
    }
    void signOthers(UUID id,int except) throws Exception { for(int s=1;s<=7;s++) if(s!=except) signSeat(id,s); }
    SevenKeysService.ExecutionInput execution(UUID id,KeyPair newKey) throws Exception {
        return new SevenKeysService.ExecutionInput(
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,payload(id))),
            sign(newKey,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id))));
    }
    Map<String,Object> objectionPayload(UUID id) {
        return ReferenceService.parse((String)service.objectionPayload(id).get("payloadJson"));
    }
    String objection(KeyPair signer,UUID id) throws Exception {
        return sign(signer,SevenKeysCrypto.message(SevenKeysCrypto.OBJECTION_DOMAIN,objectionPayload(id)));
    }
    @SuppressWarnings("unchecked") Map<String,Object> seat(int ordinal) {
        return ((List<Map<String,Object>>)service.view(community).get("seats")).get(ordinal-1);
    }
    @SuppressWarnings("unchecked") Map<String,Object> replacement(UUID id) {
        return (Map<String,Object>)service.publicProposal(id).get("replacement");
    }
    UUID amendment() {
        var after=new LinkedHashMap<>(SevenKeysService.initialConstitution()); after.put("independenceChecksRequired",false);
        UUID id=UUID.randomUUID();
        service.propose(user,community,new SevenKeysService.ProposalInput(id,"AMEND_CONSTITUTION",after,
            List.of("independenceChecksRequired"),"Amendment after replacement",List.of("assembly-record")));
        return id;
    }

    @Test void sixOtherSeatsGuardianAndNoticeReplaceTheControllerAndEndTheFreeze() throws Exception {
        suspend(4); UUID id=proposeReplacement(); signOthers(id,4);
        assertEquals("PARTIALLY_SIGNED",service.proposal(id).get("state"));
        assertEquals("NOTICE_PERIOD_NOT_STARTED",reason(()->service.activate(id,new SevenKeysService.ExecutionInput(null,null))));
        assertEquals("NOTICE_PERIOD",service.startReplacementNotice(id,execution(id,incoming)).get("state"));

        // Public notice: everyone sees the seat, the controllers, the reason and when it ends.
        var notice=replacement(id); var publicView=service.publicProposal(id);
        assertEquals("NOTICE_PERIOD",publicView.get("state"));
        assertFalse(publicView.containsKey("payloadJson"));
        assertEquals("Seat holder left for good",publicView.get("reason"));
        assertEquals(4,((Number)notice.get("affectedSeat")).intValue());
        assertEquals(controllers[3].toString(),notice.get("oldControllerId"));
        assertEquals(incomingController.toString(),notice.get("newControllerId"));
        assertEquals(clock.now.plus(Duration.ofDays(7)).toString(),notice.get("noticeEndsAt"));
        assertEquals(false,notice.get("noticeElapsed"));

        clock.advance(Duration.ofDays(7).minusSeconds(1));
        assertEquals("NOTICE_PERIOD_NOT_ELAPSED",reason(()->service.activate(id,new SevenKeysService.ExecutionInput(null,null))));
        assertEquals("EMERGENCY_SUSPENDED",seat(4).get("status"));
        clock.advance(Duration.ofSeconds(1));
        assertEquals(true,replacement(id).get("noticeElapsed"));
        assertEquals("ACTIVATED",service.activate(id,new SevenKeysService.ExecutionInput(null,null)).get("state"));

        var replaced=seat(4);
        assertEquals("ACTIVE",replaced.get("status"));
        assertEquals(incomingController,replaced.get("controller_id"));
        assertEquals(incomingCredential,replaced.get("credential_id"));
        assertEquals(publicKey(incoming),replaced.get("public_key"));
        var history=service.credentialHistory(community);
        assertTrue(history.stream().anyMatch(h->"REVOKED".equals(h.get("status"))&&controllers[3].equals(h.get("controller_id"))&&credentials[3].equals(h.get("credential_id"))));
        assertTrue(history.stream().anyMatch(h->"ACTIVE".equals(h.get("status"))&&incomingController.equals(h.get("controller_id"))&&incomingCredential.equals(h.get("credential_id"))));
        var events=service.events(community).stream().map(e->(String)e.get("event_type")).toList();
        assertTrue(events.containsAll(List.of("CONTROLLER_REPLACEMENT_NOTICE_STARTED","CONTROLLER_REPLACED","ACTIVATED")));
        assertEquals(true,service.audit(community).get("valid"));
        assertEquals("Already activated",reason(()->service.activate(id,new SevenKeysService.ExecutionInput(null,null))));

        // Freeze ended: all seven seats active, the new holder's key counts for a 7-of-7 amendment.
        UUID amend=amendment();
        for(int s=1;s<=7;s++) if(s!=4) signSeat(amend,s);
        assertThrows(ResponseStatusException.class,()->service.sign(amend,new SevenKeysService.SignatureInput(4,credentials[3],
            sign(keys[3],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(amend))))));
        service.sign(amend,new SevenKeysService.SignatureInput(4,incomingCredential,
            sign(incoming,SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(amend)))));
        assertEquals("ACTIVATED",service.activate(amend,new SevenKeysService.ExecutionInput(null,null)).get("state"));
        assertEquals(2,service.view(community).get("constitutionVersion"));
    }

    @Test void theReplacedHoldersObjectionCancelsTheReplacementForGood() throws Exception {
        suspend(4); UUID id=proposeReplacement(); signOthers(id,4);
        service.startReplacementNotice(id,execution(id,incoming));
        clock.advance(Duration.ofDays(3));
        assertEquals("OBJECTED",service.object(id,new SevenKeysService.ObjectionInput(credentials[3],objection(keys[3],id))).get("state"));
        assertNotNull(replacement(id).get("objectedAt"));
        assertEquals("OBJECTED",service.publicProposal(id).get("state"));
        assertThrows(ResponseStatusException.class,()->service.object(id,new SevenKeysService.ObjectionInput(credentials[3],objection(keys[3],id))));
        clock.advance(Duration.ofDays(10));
        assertEquals("CONTROLLER_REPLACEMENT_OBJECTED",reason(()->service.activate(id,new SevenKeysService.ExecutionInput(null,null))));
        assertEquals("EMERGENCY_SUSPENDED",seat(4).get("status"));
        assertEquals(controllers[3],seat(4).get("controller_id"));
        assertTrue(service.events(community).stream().anyMatch(e->"CONTROLLER_REPLACEMENT_OBJECTED".equals(e.get("event_type"))));
        // The objection is the only thing the suspended credential could sign: it still governs nothing.
        UUID amend=amendment();
        assertEquals("Seat credential is not active",reason(()->service.sign(amend,new SevenKeysService.SignatureInput(4,credentials[3],
            sign(keys[3],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(amend)))))));
        // A cancelled replacement no longer blocks a new one; that one starts its own full notice.
        UUID again=propose(replacementAfter(4,incomingController,incomingCredential,incoming));
        signOthers(again,4);
        assertEquals("NOTICE_PERIOD",service.startReplacementNotice(again,execution(again,incoming)).get("state"));
        assertEquals("NOTICE_PERIOD_NOT_ELAPSED",reason(()->service.activate(again,new SevenKeysService.ExecutionInput(null,null))));
    }

    @Test void anObjectionIsAcceptedBeforeTheNoticeStartsButNotAfterItEnds() throws Exception {
        suspend(4); UUID early=proposeReplacement(); signSeat(early,1);
        assertEquals("OBJECTED",service.object(early,new SevenKeysService.ObjectionInput(credentials[3],objection(keys[3],early))).get("state"));
        assertEquals("CONTROLLER_REPLACEMENT_OBJECTED",reason(()->signSeat(early,2)));

        UUID late=proposeReplacement(); signOthers(late,4);
        service.startReplacementNotice(late,execution(late,incoming));
        clock.advance(Duration.ofDays(7));
        assertEquals("NOTICE_PERIOD_ENDED",reason(()->service.object(late,new SevenKeysService.ObjectionInput(credentials[3],objection(keys[3],late)))));
        assertEquals("ACTIVATED",service.activate(late,new SevenKeysService.ExecutionInput(null,null)).get("state"));
    }

    @Test void wrongSignerCountsNeverStartTheNotice() throws Exception {
        suspend(4); UUID id=proposeReplacement();
        // Five of the six other seats are not enough.
        for(int s:List.of(1,2,3,5,6)) signSeat(id,s);
        assertEquals("Replacement requires all six other active seats",reason(()->service.startReplacementNotice(id,execution(id,incoming))));
        // The seat being replaced cannot sign its own replacement, with its own key or anyone else's.
        assertThrows(ResponseStatusException.class,()->service.sign(id,new SevenKeysService.SignatureInput(4,credentials[3],
            sign(keys[3],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(id))))));
        // A seat cannot sign twice, nor sign for another seat.
        assertThrows(ResponseStatusException.class,()->signSeat(id,1));
        assertThrows(ResponseStatusException.class,()->service.sign(id,new SevenKeysService.SignatureInput(7,credentials[6],
            sign(keys[0],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(id))))));
        signSeat(id,7);
        assertEquals("NOTICE_PERIOD",service.startReplacementNotice(id,execution(id,incoming)).get("state"));
        assertEquals(6,service.proposal(id).get("signatureCount"));
    }

    @Test void theGuardianCannotForgeAlterOrSubstitute() throws Exception {
        suspend(4); UUID id=proposeReplacement();
        // The Guardian's key is not a seat key.
        assertThrows(ResponseStatusException.class,()->service.sign(id,new SevenKeysService.SignatureInput(1,credentials[0],
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(id))))));
        for(int s:List.of(1,2,3,5,6)) signSeat(id,s);
        // With a missing seat, the Guardian's execution signature changes nothing.
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,execution(id,incoming)));
        signSeat(id,7);
        // An altered payload (different new controller) signed by the Guardian is refused.
        var altered=new LinkedHashMap<>(payload(id));
        @SuppressWarnings("unchecked") var alteredAfter=new LinkedHashMap<>((Map<String,Object>)altered.get("after"));
        alteredAfter.put("controllerId",UUID.randomUUID().toString()); altered.put("after",alteredAfter);
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,altered)),
            sign(incoming,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id))))));
        // The Guardian cannot prove possession of the new key for it, nor object for the old holder.
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,payload(id))),
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id))))));
        assertThrows(ResponseStatusException.class,()->service.object(id,new SevenKeysService.ObjectionInput(credentials[3],objection(guardian,id))));
        assertEquals("PARTIALLY_SIGNED",service.proposal(id).get("state"));
        // Without the Guardian the notice cannot start either.
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(
            null,sign(incoming,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id))))));
        assertEquals("NOTICE_PERIOD",service.startReplacementNotice(id,execution(id,incoming)).get("state"));
    }

    @Test void aGuardianRemovedDuringTheNoticeStopsTheActivation() throws Exception {
        suspend(4); UUID id=proposeReplacement(); signOthers(id,4);
        service.startReplacementNotice(id,execution(id,incoming));
        UUID removal=UUID.randomUUID();
        service.propose(user,community,new SevenKeysService.ProposalInput(removal,"REMOVE_GUARDIAN",
            Map.of("guardianCredentialId",guardianCredential.toString(),"status","REMOVED"),List.of("guardianStatus"),"Guardian abuse",List.of("case")));
        for(int s:List.of(1,2,3,5,6)) signSeat(removal,s);
        service.activate(removal,new SevenKeysService.ExecutionInput(null,null));
        clock.advance(Duration.ofDays(8));
        assertEquals("Replacement requires an active Guardian",reason(()->service.activate(id,new SevenKeysService.ExecutionInput(null,null))));
        assertEquals("EMERGENCY_SUSPENDED",seat(4).get("status"));
    }

    @Test void onlyOneReplacementAtATime() throws Exception {
        suspend(4);
        UUID first=proposeReplacement();
        UUID otherController=UUID.randomUUID(),otherCredential=UUID.randomUUID(); KeyPair otherKey=key();
        // A second draft may exist while the first is still collecting signatures...
        UUID second=propose(replacementAfter(4,otherController,otherCredential,otherKey));
        signOthers(first,4); signOthers(second,4);
        service.startReplacementNotice(first,execution(first,incoming));
        // ...but only one replacement can be in its notice period, and no new one can be proposed meanwhile.
        assertEquals("Another controller replacement is already in its notice period",
            reason(()->service.startReplacementNotice(second,execution(second,otherKey))));
        assertEquals("Another controller replacement is already in its notice period",
            reason(()->propose(replacementAfter(4,UUID.randomUUID(),UUID.randomUUID(),key()))));
        // One suspension at a time still holds, so no other seat can be put up for replacement.
        assertThrows(ResponseStatusException.class,()->suspend(5));
        clock.advance(Duration.ofDays(7));
        service.activate(first,new SevenKeysService.ExecutionInput(null,null));
        // Once the first has replaced the seat, the second draft no longer matches it.
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(second,execution(second,otherKey)));
    }

    @Test void theSameSubmissionTwiceIsRefusedButAnotherCandidateIsNot() throws Exception {
        suspend(4);
        var after=replacementAfter(4,incomingController,incomingCredential,incoming);
        UUID first=propose(after);
        // A double click sends the same new key again under a fresh proposal id.
        assertEquals("CREDENTIAL_ALREADY_PROPOSED: this new key is already offered in an open proposal",reason(()->propose(after)));
        var sameKeyOtherId=replacementAfter(4,UUID.randomUUID(),UUID.randomUUID(),incoming);
        assertEquals("CREDENTIAL_ALREADY_PROPOSED: this new key is already offered in an open proposal",reason(()->propose(sameKeyOtherId)));
        // A competing candidate with its own key is still allowed.
        propose(replacementAfter(4,UUID.randomUUID(),UUID.randomUUID(),key()));
        // Once the first is cancelled by the holder's objection, its key is free again.
        service.object(first,new SevenKeysService.ObjectionInput(credentials[3],objection(keys[3],first)));
        propose(replacementAfter(4,UUID.randomUUID(),UUID.randomUUID(),incoming));
    }
    @Test void signaturesCannotBeReplayedAcrossDomainsOrProposals() throws Exception {
        suspend(4); UUID id=proposeReplacement(); signOthers(id,4);
        // A seat-domain (CONSTITUTION) signature by the old key is not an objection.
        assertThrows(ResponseStatusException.class,()->service.object(id,new SevenKeysService.ObjectionInput(credentials[3],
            sign(keys[3],SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload(id))))));
        // An objection-domain signature over the right object but by a non-replaced seat is refused.
        assertThrows(ResponseStatusException.class,()->service.object(id,new SevenKeysService.ObjectionInput(credentials[0],objection(keys[0],id))));
        // The Guardian's execution signature is not a possession proof, and vice versa.
        var guardianSig=sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,payload(id)));
        var possessionSig=sign(incoming,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id)));
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(possessionSig,guardianSig)));
        assertThrows(ResponseStatusException.class,()->service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(
            sign(guardian,SevenKeysCrypto.message(SevenKeysCrypto.POSSESSION_DOMAIN,payload(id))),possessionSig)));
        // A valid objection to one proposal cannot cancel another.
        UUID other=propose(replacementAfter(4,UUID.randomUUID(),UUID.randomUUID(),key()));
        String objectionToOther=objection(keys[3],other);
        assertThrows(ResponseStatusException.class,()->service.object(id,new SevenKeysService.ObjectionInput(credentials[3],objectionToOther)));
        // An objection-domain signature is not a seat signature either.
        UUID amend=amendment();
        assertThrows(ResponseStatusException.class,()->service.sign(amend,new SevenKeysService.SignatureInput(1,credentials[0],
            sign(keys[0],SevenKeysCrypto.message(SevenKeysCrypto.OBJECTION_DOMAIN,payload(amend))))));
        assertEquals("NOTICE_PERIOD",service.startReplacementNotice(id,new SevenKeysService.ExecutionInput(guardianSig,possessionSig)).get("state"));
        assertEquals("PROPOSED",service.proposal(other).get("state"));
    }

    @Test void theProposalMustNameARealReplacement() throws Exception {
        // Without a prior Guardian suspension there is nothing to replace.
        assertThrows(ResponseStatusException.class,this::proposeReplacement);
        suspend(4);
        var same=replacementAfter(4,controllers[3],incomingCredential,incoming);
        assertThrows(ResponseStatusException.class,()->propose(same));
        var seated=replacementAfter(4,controllers[0],incomingCredential,incoming);
        assertEquals("The new controller already holds a seat",reason(()->propose(seated)));
        var shortNotice=replacementAfter(4,incomingController,incomingCredential,incoming); shortNotice.put("noticePeriodDays",1);
        assertThrows(ResponseStatusException.class,()->propose(shortNotice));
        var noEvidence=replacementAfter(4,incomingController,incomingCredential,incoming); noEvidence.put("replacementEvidenceRefs",List.of());
        assertThrows(ResponseStatusException.class,()->propose(noEvidence));
        var wrongOld=replacementAfter(4,incomingController,incomingCredential,incoming); wrongOld.put("oldControllerId",UUID.randomUUID().toString());
        assertThrows(ResponseStatusException.class,()->propose(wrongOld));
        var reusedKey=replacementAfter(4,incomingController,incomingCredential,keys[0]);
        assertThrows(ResponseStatusException.class,()->propose(reusedKey));
        var guardianKey=replacementAfter(4,incomingController,incomingCredential,guardian);
        assertThrows(ResponseStatusException.class,()->propose(guardianKey));
        var notSuspended=replacementAfter(5,incomingController,incomingCredential,incoming);
        assertThrows(ResponseStatusException.class,()->propose(notSuspended));
        proposeReplacement();
    }

    @Test void ordinaryRuntimeRolesCannotWriteNoticeOrObjection() throws Exception {
        suspend(4); UUID id=proposeReplacement(); signOthers(id,4);
        service.startReplacementNotice(id,execution(id,incoming));
        jdbc.execute("set local role idax_app");
        var sp=connection.setSavepoint();
        var e=assertThrows(org.springframework.dao.DataAccessException.class,()->jdbc.update("insert into stir.constitutional_replacement_objection values (?,?,?,?,4,?,'x',null,null,now())",
            UUID.randomUUID(),tenant,authority,id,credentials[3]));
        assertEquals("42501",((SQLException)e.getMostSpecificCause()).getSQLState(),"insufficient privilege, not some other failure");
        connection.rollback(sp);
        assertEquals(1,jdbc.queryForObject("select count(*) from stir.constitutional_replacement_notice",Integer.class));
        jdbc.execute("set local role idax_governed_verifier");
        var sp2=connection.setSavepoint();
        assertThrows(Exception.class,()->jdbc.update("update stir.constitutional_replacement_notice set notice_ends_at=now() where proposal_id=?",id));
        connection.rollback(sp2);
        var sp3=connection.setSavepoint();
        assertThrows(Exception.class,()->jdbc.update("delete from stir.constitutional_replacement_notice where proposal_id=?",id));
        connection.rollback(sp3);
    }
}
