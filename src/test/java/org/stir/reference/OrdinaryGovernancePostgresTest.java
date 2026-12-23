package org.stir.reference;

import java.math.BigDecimal;
import java.sql.*;
import java.time.*;
import java.util.*;
import es.idynamicsax.idax.tenant.TenantContext;
import es.idynamicsax.idax.security.CurrentUser;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ResponseStatusException;
import org.stir.economic.OstrisClient;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** Ordinary community governance: a quorum-based, non-constitutional decision process, explicitly
 * separate from Seven Keys (ORDINARY_GOVERNANCE.md). No approveProposal(id) exists anywhere in
 * this service - the only path to APPROVED is the deterministic tally in lazyClose(), reproducible
 * from the frozen electorate and recorded votes alone. */
@Testcontainers
class OrdinaryGovernancePostgresTest {
    @Container static PostgreSQLContainer<?> db=new PostgreSQLContainer<>("postgres:17-alpine");
    Connection connection; JdbcTemplate jdbc; ReferenceService reference; OrdinaryGovernanceService governance;
    CreditFloorPolicyService creditFloor; CommunityCharterService charter; EssentialNeedsPolicyService essentialNeeds; IdentityRequirementPolicyService identityRequirements; org.stir.economic.EconomicActivationService economics; OstrisClient ostris; UUID unit=UUID.randomUUID();
    UUID tenant=UUID.randomUUID(), userId=UUID.randomUUID(), community;
    UUID m1=UUID.randomUUID(), m2=UUID.randomUUID(), m3=UUID.randomUUID(), m4=UUID.randomUUID();
    CurrentUser proposer, superadmin;
    @BeforeAll static void migrate() throws Exception {
        try(var c=DriverManager.getConnection(db.getJdbcUrl(),db.getUsername(),db.getPassword());var s=c.createStatement()) { s.execute("create role idax_app; create role idax_admin"); }
        IdaxCoreMembershipFixture.install(db);
        Flyway.configure().dataSource(db.getJdbcUrl(),db.getUsername(),db.getPassword()).schemas("stir").locations("classpath:db/migration-stir").load().migrate();
    }
    @BeforeEach void setup() throws Exception {
        connection=DriverManager.getConnection(db.getJdbcUrl(),db.getUsername(),db.getPassword());connection.setAutoCommit(false);
        IdaxCoreMembershipFixture.member(connection,tenant,userId,"owner");
        jdbc=new JdbcTemplate(new SingleConnectionDataSource(connection,true));
        jdbc.execute("set local role idax_app"); jdbc.queryForObject("select set_config('app.tenant_id',?,true)",String.class,tenant.toString());
        TenantContext.set(new TenantContext(tenant,null,userId,"test",TenantContext.DbRole.IDAX_APP));
        var independence=new ParticipantIndependenceService(jdbc,mock(OstrisClient.class));
        reference=new ReferenceService(jdbc,independence); economics=org.mockito.Mockito.mock(org.stir.economic.EconomicActivationService.class); ostris=org.mockito.Mockito.mock(org.stir.economic.OstrisClient.class);
        creditFloor=new CreditFloorPolicyService(jdbc,reference,economics,ostris);
        charter=new CommunityCharterService(jdbc,reference);
        essentialNeeds=new EssentialNeedsPolicyService(jdbc,reference);
        governance=new OrdinaryGovernanceService(jdbc,reference,new RetentionService(jdbc,reference),creditFloor,charter,essentialNeeds,identityRequirements=new IdentityRequirementPolicyService(jdbc,reference,java.util.Optional.of(()->org.stir.identity.AssuranceLevel.IA3)));
        proposer=mock(CurrentUser.class); when(proposer.getUserId()).thenReturn(userId);
        superadmin=mock(CurrentUser.class); when(superadmin.getUserId()).thenReturn(UUID.randomUUID()); when(superadmin.isSuperuser()).thenReturn(true);
        community=UUID.randomUUID();
        jdbc.update("insert into stir.marketplace_economic_binding values (?,?,?,now())",tenant,community,UUID.randomUUID());
        for(UUID m:List.of(userId,m1,m2,m3,m4)) governance.addMember(proposer,community,m);
        governance.setPolicy(proposer,community,new OrdinaryGovernanceService.PolicyRequest(1,2,2,3,1,"COUNTS_TOWARD_QUORUM_NOT_APPROVAL","v0.1 initial policy"));
    }
    @AfterEach void close() throws Exception {connection.rollback();connection.close();TenantContext.clear();}
    UUID definition() { return (UUID)reference.create(proposer,new ReferenceController.DefinitionRequest("Wool","1kg raw wool",Map.of(),BigDecimal.ONE,"kg")).get("id"); }
    UUID referenceProposal(UUID definitionId) {
        var p=reference.propose(proposer,definitionId,new ReferenceController.ProposalRequest("CONVENTION",new BigDecimal("10"),new BigDecimal("10"),"Community convention, not statistics","Assembly",90));
        return (UUID)p.get("id");
    }
    void expireVotingWindow(UUID proposalId) throws Exception {
        // Simulate the voting window elapsing: reset to the real Postgres superuser (bypasses both
        // RLS and the narrow column grant on voting_closes_at) purely to backdate this one test
        // fixture's timer - the same "reset role" technique ReferencePostgresTest already uses to
        // probe privilege boundaries, here used to fast-forward past a real time-based deadline
        // without a Clock abstraction anywhere in this codebase.
        Timestamp opensAt=jdbc.queryForObject("select voting_opens_at from stir.ordinary_proposal where tenant_id=? and id=?",Timestamp.class,tenant,proposalId);
        jdbc.execute("reset role");
        // Must stay > voting_opens_at (CHECK constraint) while already being in the past by the
        // time lazyClose() next reads Instant.now() - a few millis after opens_at always qualifies.
        jdbc.update("update stir.ordinary_proposal set voting_closes_at=? where tenant_id=? and id=?",new Timestamp(opensAt.getTime()+1),tenant,proposalId);
        jdbc.execute("set local role idax_app");
    }
    CurrentUser as(UUID id) { var u=mock(CurrentUser.class); when(u.getUserId()).thenReturn(id); return u; }

    // --- Governed credit floor (CREDIT_FLOOR_POLICY.md) ---
    void creditFloorFixtures() {
        var binding=new org.stir.economic.MarketplaceEconomicBinding(); binding.tenantId=tenant; binding.communityId=community; binding.unitId=unit;
        when(economics.requireMarketplaceBinding(tenant)).thenReturn(binding);
        when(economics.marketplace()).thenReturn(new org.stir.economic.EconomicActivationService.MarketplaceEconomicView(community,"Square",unit,"FFC",2));
        when(ostris.creditFloor(community,unit)).thenReturn(new OstrisClient.CreditFloorCurrent("-100000",false,null));
        when(ostris.setCreditFloor(eq(community),eq(unit),any(),any(),any())).thenAnswer(call->new OstrisClient.CreditFloorPolicy(UUID.randomUUID(),community,unit,1,
            call.getArgument(2).toString(),call.getArgument(3),call.getArgument(4),3,userId,Instant.now()));
    }
    CreditFloorPolicyService.PolicyRequest floor(String minor,int reviewInDays,String why) {
        return new CreditFloorPolicyService.PolicyRequest(minor,LocalDate.now(ZoneOffset.UTC).plusDays(reviewInDays),why);
    }
    int status(Executable call) { return assertThrows(ResponseStatusException.class,call::run).getStatusCode().value(); }
    interface Executable { void run(); }

    @Test void creditFloorIsSetByTheCommunityAuthorityWithinTheConstitutionThenOnlyByVote() throws Exception {
        creditFloorFixtures();
        var before=creditFloor.view(community);
        assertEquals("-100000",before.get("creditFloorMinor")); assertEquals(false,before.get("governed"));
        @SuppressWarnings("unchecked") var bounds=(Map<String,Object>)before.get("bounds");
        assertEquals("-100000",bounds.get("lowestAllowedMinor")); assertEquals(365,bounds.get("reviewMaxDays"));

        assertEquals(400,status(()->creditFloor.setDirect(proposer,community,floor("-100001",90,"too deep"))),"below the constitutional bound");
        assertEquals(400,status(()->creditFloor.setDirect(proposer,community,floor("-50000",366,"too late"))),"review beyond the constitutional period");
        assertEquals(400,status(()->creditFloor.setDirect(proposer,community,floor("-50000",0,"today"))),"a review date must be in the future");
        assertEquals(400,status(()->creditFloor.setDirect(proposer,community,floor("-50000",90," "))),"a reason is required");
        assertEquals(400,status(()->creditFloor.setDirect(proposer,community,floor("500",90,"positive"))),"a floor above zero is not a floor");
        assertThrows(AccessDeniedException.class,()->creditFloor.setDirect(as(m1),community,floor("-50000",90,"not an owner")));

        var direct=creditFloor.setDirect(proposer,community,floor("-50000",90,"Start small while we learn"));
        @SuppressWarnings("unchecked") var policy=(Map<String,Object>)direct.get("policy");
        assertEquals(1,policy.get("version")); assertEquals("COMMUNITY_AUTHORITY",policy.get("decided_via"));
        assertEquals(userId,policy.get("proposed_by")); assertEquals("-50000",direct.get("creditFloorMinor"));
        verify(ostris).setCreditFloor(eq(community),eq(unit),eq(new java.math.BigInteger("-50000")),eq("STIR credit floor policy v1"),eq((String)policy.get("digest_sha256")));

        governance.setEnabled(proposer,community,true);
        assertEquals(409,status(()->creditFloor.setDirect(proposer,community,floor("-60000",90,"direct again"))),"ordinary governance on: only by vote");
        assertEquals(400,status(()->governance.proposeCreditFloorChange(proposer,community,floor("-200000",90,"beyond the constitution"))));

        var proposal=governance.proposeCreditFloorChange(proposer,community,floor("-80000",180,"More room for newcomers"));
        UUID proposalId=UUID.fromString(proposal.get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"REJECT");
        expireVotingWindow(proposalId);
        governance.execute(proposer,proposalId);
        var voted=creditFloor.current(community);
        assertEquals(2,voted.get("version")); assertEquals("ORDINARY_GOVERNANCE",voted.get("decided_via"));
        assertEquals(proposalId,voted.get("ordinary_proposal_id")); assertEquals(0,new BigDecimal("-80000").compareTo((BigDecimal)voted.get("credit_floor_minor")));
        assertEquals(2,creditFloor.history(community).size());
        assertThrows(Exception.class,()->jdbc.update("update stir.credit_floor_policy set explanation='rewritten' where tenant_id=?",tenant),"append-only");
    }

    @Test void aCreditFloorVoteGoesStaleWhenAnotherPolicyLandsFirst() throws Exception {
        creditFloorFixtures();
        governance.setEnabled(proposer,community,true);
        UUID first=UUID.fromString(governance.proposeCreditFloorChange(proposer,community,floor("-10000",90,"first")).get("id").toString());
        UUID second=UUID.fromString(governance.proposeCreditFloorChange(proposer,community,floor("-20000",90,"second")).get("id").toString());
        for(UUID p:List.of(first,second)) { governance.vote(as(m1),p,"APPROVE"); governance.vote(as(m2),p,"APPROVE"); governance.vote(as(m3),p,"APPROVE"); expireVotingWindow(p); }
        governance.execute(proposer,first);
        assertEquals(409,status(()->governance.execute(proposer,second)),"voted against a policy that is no longer current");
        assertEquals(1,creditFloor.history(community).size());
    }

    // --- Community charter (COMMUNITY_CHARTER.md) ---
    CommunityCharterService.StatementRequest statement(String convention,int reviewInDays) {
        return new CommunityCharterService.StatementRequest("Goods and services between neighbours of the square",
            "Rent, wages and anything paid by an employer","FIAT_ORIENTATION".equals(convention)?convention:convention,
            "We start from euro prices as orientation only",LocalDate.now(ZoneOffset.UTC).plusDays(reviewInDays));
    }

    @Test void theCharterStatementIsDecidedLikeTheCreditFloorAndTheOverviewSaysWhoDecidesWhat() throws Exception {
        var empty=charter.overview();
        assertNull(empty.get("statement")); assertEquals("WORKSPACE_OWNERS_AND_ADMINS",empty.get("communityAuthority"));
        assertEquals(false,empty.get("readyForFirstAgreement"));
        @SuppressWarnings("unchecked") var keys=(Map<String,Object>)empty.get("sevenKeys");
        assertEquals(false,keys.get("bootstrapped")); assertEquals(0,keys.get("constitutionVersion"));

        assertEquals(400,status(()->charter.setDirect(proposer,new CommunityCharterService.StatementRequest("short","Rent and wages","TIME","",LocalDate.now(ZoneOffset.UTC).plusDays(30)))));
        assertEquals(400,status(()->charter.setDirect(proposer,statement("GOLD",30))),"unknown convention");
        assertEquals(400,status(()->charter.setDirect(proposer,statement("TIME",731))),"review too far");
        assertThrows(AccessDeniedException.class,()->charter.setDirect(as(m1),statement("TIME",30)),"not the community authority");

        var direct=charter.setDirect(proposer,statement("NO_NUMBER",180));
        @SuppressWarnings("unchecked") var first=(Map<String,Object>)direct.get("statement");
        assertEquals(1,first.get("version")); assertEquals("COMMUNITY_AUTHORITY",first.get("decided_via")); assertEquals("NO_NUMBER",first.get("initial_convention"));
        assertEquals(true,direct.get("readyForFirstAgreement"),"no number at all is a valid start");
        @SuppressWarnings("unchecked") var pending=(Map<String,Object>)direct.get("pending");
        assertEquals(1,((List<?>)pending.get("reviews")).size());

        governance.setEnabled(proposer,community,true);
        assertEquals(409,status(()->charter.setDirect(proposer,statement("TIME",90))),"ordinary governance on: only by vote");
        assertEquals("ELECTORATE",charter.overview().get("communityAuthority"));
        var proposal=governance.proposeCharterChange(proposer,community,statement("TIME",365));
        UUID proposalId=UUID.fromString(proposal.get("id").toString());
        @SuppressWarnings("unchecked") var proposed=(Map<String,Object>)charter.overview().get("proposed");
        assertEquals(1,proposed.get("openVotes"));
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        governance.execute(proposer,proposalId);
        var voted=charter.historyBound().getFirst();
        assertEquals(2,voted.get("version")); assertEquals("ORDINARY_GOVERNANCE",voted.get("decided_via")); assertEquals("TIME",voted.get("initial_convention"));
        assertEquals(proposalId,voted.get("ordinary_proposal_id"));
        assertThrows(Exception.class,()->jdbc.update("update stir.community_charter set scope='rewritten afterwards' where tenant_id=?",tenant),"append-only");
    }

    // --- Essential needs policy (ESSENTIAL_NEEDS.md) ---
    EssentialNeedsPolicyService.Category food(String access) {
        return new EssentialNeedsPolicyService.Category("FOOD","Food","Nobody in the square goes without a meal","Basic groceries for a household",
            access,"Needs are served before other wants of the same kind","Other buyers may wait a little longer for the same goods");
    }
    @Test void theEssentialNeedsPolicyIsDecidedLikeTheCharter() throws Exception {
        LocalDate review=LocalDate.now(ZoneOffset.UTC).plusDays(120);
        assertNull(essentialNeeds.viewBound().get("policy"));
        assertEquals(400,status(()->essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(),review))));
        assertEquals(400,status(()->essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(food("LOTTERY")),review))),"unknown access");
        assertEquals(400,status(()->essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(food("PRIORITY"),food("TURNS")),review))),"duplicate code");
        var noCost=new EssentialNeedsPolicyService.Category("CARE","Care","Someone to look after a child","",
            "TURNS","","");
        assertEquals(400,status(()->essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(noCost),review))),"the cost must be stated");
        assertThrows(AccessDeniedException.class,()->essentialNeeds.setDirect(as(m1),new EssentialNeedsPolicyService.PolicyRequest(List.of(food("PRIORITY")),review)));

        var view=essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(food("PRIORITY")),review));
        @SuppressWarnings("unchecked") var policy=(Map<String,Object>)view.get("policy");
        assertEquals(1,policy.get("version")); assertEquals("COMMUNITY_AUTHORITY",policy.get("decided_via"));
        assertEquals("PRIORITY",((List<Map<String,Object>>)policy.get("categories")).getFirst().get("access"));
        assertEquals("Food",essentialNeeds.category("FOOD").get("name")); assertEquals(1,essentialNeeds.category("FOOD").get("policyVersion"));
        assertNull(essentialNeeds.category("HOUSING"));
        @SuppressWarnings("unchecked") var known=(Map<String,Object>)charter.overview().get("known");
        assertEquals(1,known.get("essentialCategories"));

        governance.setEnabled(proposer,community,true);
        assertEquals(409,status(()->essentialNeeds.setDirect(proposer,new EssentialNeedsPolicyService.PolicyRequest(List.of(food("TURNS")),review))));
        var proposal=governance.proposeEssentialNeedsChange(proposer,community,new EssentialNeedsPolicyService.PolicyRequest(List.of(food("RESERVE")),review));
        UUID proposalId=UUID.fromString(proposal.get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        governance.execute(proposer,proposalId);
        assertEquals("RESERVE",essentialNeeds.category("FOOD").get("access")); assertEquals(2,essentialNeeds.category("FOOD").get("policyVersion"));
        assertThrows(Exception.class,()->jdbc.update("update stir.essential_needs_policy set categories_json='[]' where tenant_id=?",tenant),"append-only");
    }

    // --- Identity requirements (IDENTITY_VERIFICATION.md) ---
    @Test void whatNeedsAnIdentityChangesOnlyByVoteOnceGovernanceIsOn() throws Exception {
        LocalDate review=LocalDate.now(ZoneOffset.UTC).plusDays(120);
        var publish=IdentityRequirementPolicyService.Operation.LISTING_PUBLISH; var high=IdentityRequirementPolicyService.Operation.HIGH_VALUE_TRADE;
        var request=new IdentityRequirementPolicyService.PolicyRequest(List.of(new IdentityRequirementPolicyService.Rule(publish,org.stir.identity.AssuranceLevel.IA2,null,null),
            new IdentityRequirementPolicyService.Rule(high,org.stir.identity.AssuranceLevel.IA3,30,"500")),"To know there is a person behind",review);
        assertEquals(400,status(()->identityRequirements.setDirect(proposer,new IdentityRequirementPolicyService.PolicyRequest(
            List.of(new IdentityRequirementPolicyService.Rule(high,org.stir.identity.AssuranceLevel.IA3,null,null)),"x",review))),"a high value needs its amount");
        assertThrows(AccessDeniedException.class,()->identityRequirements.setDirect(superadmin,request));
        governance.setEnabled(proposer,community,true);
        assertEquals(409,status(()->identityRequirements.setDirect(proposer,request)));
        assertThrows(AccessDeniedException.class,()->governance.proposeIdentityRequirementChange(superadmin,community,request));
        UUID proposalId=UUID.fromString(governance.proposeIdentityRequirementChange(proposer,community,request).get("id").toString());
        assertTrue(identityRequirements.rule(publish).isEmpty(),"a proposal asks nobody for anything");
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        governance.execute(proposer,proposalId);
        assertEquals(new IdentityRequirementPolicyService.Rule(high,org.stir.identity.AssuranceLevel.IA3,30,"500"),identityRequirements.rule(high).orElseThrow());
        assertEquals("ORDINARY_GOVERNANCE",identityRequirements.current().get("decided_via"));
        assertThrows(Exception.class,()->jdbc.update("update stir.identity_requirement_policy set rules_json='[]' where tenant_id=?",tenant),"append-only");
    }

    @Test void fullLifecycleApprovedProposalPublishesExactlyTheVotedReference() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        var proposal=governance.proposePublishReference(proposer,id,rp);
        UUID proposalId=UUID.fromString(proposal.get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"REJECT");
        expireVotingWindow(proposalId);
        assertEquals("APPROVED",governance.close(proposalId).get("status"));
        var result=governance.execute(proposer,proposalId);
        assertEquals("EXECUTED",result.get("status"));
        var published=reference.current(id);
        assertEquals(rp.toString(),published.get("proposal_id").toString());
        assertEquals(1,jdbc.queryForObject("select count(*) from stir.ordinary_proposal_execution where tenant_id=? and proposal_id=?",Integer.class,tenant,proposalId));
    }
    @Test void quorumNotMetExpiresWithoutActivation() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); // 1 of 5 electors - quorum needs 2/5*... quorum=1/2 of 5 -> need participants*2>=1*5 => need >=3 (integer ceil via cross-mult: p*2>=5 means p>=2.5 -> p>=3)
        expireVotingWindow(proposalId);
        assertEquals("EXPIRED",governance.close(proposalId).get("status"));
        assertThrows(ResponseStatusException.class,()->governance.execute(proposer,proposalId));
        assertNull(reference.current(id));
    }
    @Test void quorumMetButNoMajorityIsRejected() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.vote(as(userId),proposalId,"APPROVE"); governance.vote(as(m1),proposalId,"REJECT"); governance.vote(as(m2),proposalId,"REJECT");
        expireVotingWindow(proposalId);
        assertEquals("REJECTED",governance.close(proposalId).get("status"));
        assertThrows(ResponseStatusException.class,()->governance.execute(proposer,proposalId));
    }
    @Test void doubleVoteIsRejected() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE");
        assertThrows(ResponseStatusException.class,()->governance.vote(as(m1),proposalId,"APPROVE"));
        assertThrows(ResponseStatusException.class,()->governance.vote(as(m1),proposalId,"REJECT"));
    }
    @Test void userRemovedAfterVotingOpensCanStillVoteFromTheFrozenElectorate() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.removeMember(proposer,community,m1);
        assertDoesNotThrow(()->governance.vote(as(m1),proposalId,"APPROVE"));
    }
    @Test void userAddedAfterVotingOpensCannotVoteOnAnAlreadyFrozenElectorate() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        UUID newcomer=UUID.randomUUID();
        governance.addMember(proposer,community,newcomer);
        assertThrows(ResponseStatusException.class,()->governance.vote(as(newcomer),proposalId,"APPROVE"));
    }
    @Test void nonElectorCannotProposeOrVote() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID stranger=UUID.randomUUID();
        assertThrows(org.springframework.security.access.AccessDeniedException.class,()->governance.proposePublishReference(as(stranger),id,rp));
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        assertThrows(ResponseStatusException.class,()->governance.vote(as(stranger),proposalId,"APPROVE"));
    }
    @Test void crossTenantVoteIsInvisibleUnderRls() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        UUID otherTenant=UUID.randomUUID();
        jdbc.execute("set local role idax_admin"); jdbc.queryForObject("select set_config('app.tenant_id',?,true)",String.class,otherTenant.toString());
        assertEquals(0,jdbc.queryForObject("select count(*) from stir.ordinary_proposal where id=?",Integer.class,proposalId));
        assertEquals(0,jdbc.queryForObject("select count(*) from stir.ordinary_proposal_electorate where proposal_id=?",Integer.class,proposalId));
    }
    @Test void doubleExecutionIsRejected() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        governance.execute(proposer,proposalId);
        assertThrows(ResponseStatusException.class,()->governance.execute(proposer,proposalId));
    }
    @Test void twoOpenProposalsCannotTargetTheSameReferenceProposal() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        governance.proposePublishReference(proposer,id,rp);
        assertThrows(ResponseStatusException.class,()->governance.proposePublishReference(proposer,id,rp));
    }
    @Test void publisherCannotBypassAnEnabledGovernanceGate() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        assertThrows(ResponseStatusException.class,()->reference.publish(proposer,rp,"Direct bypass attempt"));
    }
    @Test void withoutGovernanceEnabledDirectPublishStillWorksExactlyAsBefore() {
        UUID id=definition(); UUID rp=referenceProposal(id);
        assertDoesNotThrow(()->reference.publish(proposer,rp,"Ordinary delegated publisher, unaffected"));
    }
    @Test void platformSuperAdminCannotVoteOrExecuteRegardlessOfPermissionBypass() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->governance.vote(superadmin,proposalId,"APPROVE"));
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        assertThrows(AccessDeniedException.class,()->governance.execute(superadmin,proposalId));
    }
    @Test void aProposalCrossingTheConstitutionalFloorCannotBeExecutedEvenUnanimouslyApproved() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition();
        // minimumParticipants=3 is below the constitutional floor (6) - unreachable via the real
        // controller's own @Min(6) bean validation, but the SAME governance execute() path any
        // future caller could reach must still refuse it once it arrives as a Java object, exactly
        // like the ordinary direct-policy path already does (SevenKeysPostgresTest.ordinaryPolicyCannotCrossNewConstitutionalFloor).
        var below=new ReferenceController.PolicyRequest(90,5,3,new BigDecimal("0.40"),30,"Attempt to lower below constitutional floor");
        UUID proposalId=UUID.fromString(governance.proposePolicyChange(proposer,id,below).get("id").toString());
        governance.vote(as(userId),proposalId,"APPROVE"); governance.vote(as(m1),proposalId,"APPROVE");
        governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE"); governance.vote(as(m4),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        assertEquals("APPROVED",governance.close(proposalId).get("status"));
        assertThrows(ResponseStatusException.class,()->governance.execute(proposer,proposalId));
        assertEquals(6,reference.currentPolicy(id).get("minimum_participants"));
    }
    @Test void policyChangedAfterProposalCreationVoidsExecutionAsStale() throws Exception {
        governance.setEnabled(proposer,community,true);
        UUID id=definition();
        var change=new ReferenceController.PolicyRequest(90,5,6,new BigDecimal("0.40"),30,"Tighten freshness");
        UUID proposalId=UUID.fromString(governance.proposePolicyChange(proposer,id,change).get("id").toString());
        // A direct (non-governance) policy edit happens in between - still legal since governance
        // gating in this test only wraps publish()/policy() by convention of always routing through
        // it; simulate the underlying state moving by disabling governance briefly and editing directly.
        governance.setEnabled(proposer,community,false);
        reference.policy(proposer,id,new ReferenceController.PolicyRequest(90,5,6,new BigDecimal("0.35"),30,"Someone else's direct edit"));
        governance.setEnabled(proposer,community,true);
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"APPROVE"); governance.vote(as(m3),proposalId,"APPROVE");
        expireVotingWindow(proposalId);
        assertEquals("APPROVED",governance.close(proposalId).get("status"));
        assertThrows(ResponseStatusException.class,()->governance.execute(proposer,proposalId));
        // Status stays APPROVED - the vote outcome itself is never rewritten - but staleness is
        // now visibly true, so a caller/UI knows this approval can no longer be executed as-is.
        var reread=governance.proposal(proposalId);
        assertEquals("APPROVED",reread.get("status"));
        assertEquals(true,reread.get("stale"));
    }
    @Test void electorateAndVotesReconstructExactlyWhoCouldVoteAndWhoDid() {
        governance.setEnabled(proposer,community,true);
        UUID id=definition(); UUID rp=referenceProposal(id);
        UUID proposalId=UUID.fromString(governance.proposePublishReference(proposer,id,rp).get("id").toString());
        governance.vote(as(m1),proposalId,"APPROVE"); governance.vote(as(m2),proposalId,"ABSTAIN");
        assertEquals(5,governance.electorate(proposalId).size());
        var votes=governance.votes(proposalId);
        assertEquals(2,votes.size());
        assertTrue(votes.stream().anyMatch(v->m1.equals(v.get("voter_id")) && "APPROVE".equals(v.get("choice"))));
    }
}
