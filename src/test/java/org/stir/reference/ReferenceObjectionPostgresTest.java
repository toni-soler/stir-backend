package org.stir.reference;

import java.math.BigDecimal;
import java.sql.*;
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
import org.stir.notification.NotificationService;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** "Why this band?" as a route (REFERENCE_OBJECTIONS.md): any reader objects, only the community
 * authority answers with reasons, the answer is append-only and public, the objector's identity is
 * not, and the objector is told. */
@Testcontainers
class ReferenceObjectionPostgresTest {
    @Container static PostgreSQLContainer<?> db=new PostgreSQLContainer<>("postgres:17-alpine");
    Connection connection; JdbcTemplate jdbc; ReferenceService reference; ReferenceObjectionService objections; NotificationService notifications;
    UUID tenant=UUID.randomUUID(), owner=UUID.randomUUID(), pedro=UUID.randomUUID(), carla=UUID.randomUUID(), community, definition;
    @BeforeAll static void migrate() throws Exception {
        try(var c=DriverManager.getConnection(db.getJdbcUrl(),db.getUsername(),db.getPassword());var s=c.createStatement()) { s.execute("create role idax_app; create role idax_admin"); }
        IdaxCoreMembershipFixture.install(db);
        Flyway.configure().dataSource(db.getJdbcUrl(),db.getUsername(),db.getPassword()).schemas("stir").locations("classpath:db/migration-stir").load().migrate();
    }
    @BeforeEach void setup() throws Exception {
        connection=DriverManager.getConnection(db.getJdbcUrl(),db.getUsername(),db.getPassword());connection.setAutoCommit(false);
        IdaxCoreMembershipFixture.member(connection,tenant,owner,"owner");
        IdaxCoreMembershipFixture.member(connection,tenant,pedro,"user");
        IdaxCoreMembershipFixture.member(connection,tenant,carla,"user");
        jdbc=new JdbcTemplate(new SingleConnectionDataSource(connection,true));
        jdbc.execute("set local role idax_app"); jdbc.queryForObject("select set_config('app.tenant_id',?,true)",String.class,tenant.toString());
        TenantContext.set(new TenantContext(tenant,null,owner,"test",TenantContext.DbRole.IDAX_APP));
        reference=new ReferenceService(jdbc,new ParticipantIndependenceService(jdbc,mock(OstrisClient.class)));
        notifications=mock(NotificationService.class);
        objections=new ReferenceObjectionService(jdbc,reference,notifications);
        community=UUID.randomUUID();
        jdbc.update("insert into stir.marketplace_economic_binding values (?,?,?,now())",tenant,community,UUID.randomUUID());
        definition=(UUID)reference.create(as(owner),new ReferenceController.DefinitionRequest("Bread","One 500 g loaf",Map.of(),BigDecimal.ONE,"loaf")).get("id");
    }
    @AfterEach void close() throws Exception {connection.rollback();connection.close();TenantContext.clear();}
    CurrentUser as(UUID id) { var u=mock(CurrentUser.class); when(u.getUserId()).thenReturn(id); return u; }
    int status(Runnable call) { return assertThrows(ResponseStatusException.class,call::run).getStatusCode().value(); }
    ReferenceObjectionService.ObjectionRequest objection(String ground,String text) { return new ReferenceObjectionService.ObjectionRequest(ground,text); }

    @Test void anyReaderObjectsAndOnlyTheCommunityAuthorityAnswersWithReasons() {
        var raised=objections.object(as(pedro),definition,objection("BAND","The band ignores the bakery prices in the old town"));
        UUID id=(UUID)raised.get("id");
        assertEquals("OPEN",raised.get("status")); assertEquals(true,raised.get("mine")); assertEquals(pedro,raised.get("objector_user_id"));

        assertEquals(400,status(()->objections.object(as(carla),definition,objection("PRICE","whatever this is"))),"unknown ground");
        assertEquals(400,status(()->objections.object(as(carla),definition,objection("VALUE","short"))),"a statement is required");
        assertThrows(AccessDeniedException.class,()->objections.answer(as(carla),id,new ReferenceObjectionService.AnswerRequest("NOT_UPHELD","Not a member of the authority","NONE")));

        // Another reader sees the objection and later its answer, but not who raised it.
        var seenByCarla=objections.list(as(carla),definition).getFirst();
        assertFalse(seenByCarla.containsKey("objector_user_id")); assertEquals(false,seenByCarla.get("mine"));

        assertEquals(400,status(()->objections.answer(as(owner),id,new ReferenceObjectionService.AnswerRequest("UPHELD","We will look at the old town again","NONE"))),"upheld names a follow-up");
        assertEquals(400,status(()->objections.answer(as(owner),id,new ReferenceObjectionService.AnswerRequest("NOT_UPHELD","no","NONE"))),"reasons are required");
        var answered=objections.answer(as(owner),id,new ReferenceObjectionService.AnswerRequest("PARTLY_UPHELD",
            "The old town bakeries were not in the evidence window; the policy will be reviewed","POLICY_REVIEW"));
        assertEquals("ANSWERED",answered.get("status")); assertEquals("PARTLY_UPHELD",answered.get("outcome")); assertEquals("POLICY_REVIEW",answered.get("follow_up"));
        assertEquals(pedro,answered.get("objector_user_id"),"the authority sees who objected");
        verify(notifications).create(tenant,pedro,"OBJECTION_ANSWERED","REFERENCE",definition);

        assertEquals(409,status(()->objections.answer(as(owner),id,new ReferenceObjectionService.AnswerRequest("NOT_UPHELD","Second thoughts on this","NONE"))),"answered once");
        assertEquals(409,status(()->objections.withdraw(as(pedro),id)),"an answered objection stays");
        assertEquals(Map.of("open",0,"answered",1),objections.summary(definition));
        assertThrows(Exception.class,()->jdbc.update("update stir.reference_objection_answer set reasoning='rewritten later on' where tenant_id=?",tenant),"the answer is append-only");
    }

    @Test void theObjectorWithdrawsTheirOwnAndCannotAnswerIt() {
        UUID own=(UUID)objections.object(as(owner),definition,objection("CATEGORY","A loaf of 500 g is too narrow a category")).get("id");
        assertEquals(409,status(()->objections.answer(as(owner),own,new ReferenceObjectionService.AnswerRequest("NOT_UPHELD","I disagree with myself","NONE"))));
        UUID pedros=(UUID)objections.object(as(pedro),definition,objection("ELIGIBILITY","Gifts between neighbours were counted as sales")).get("id");
        assertThrows(AccessDeniedException.class,()->objections.withdraw(as(carla),pedros));
        assertEquals("WITHDRAWN",objections.withdraw(as(pedro),pedros).get("status"));
    }

    @Test void atMostThreeOpenObjectionsPerPersonAndReference() {
        for(int i=0;i<3;i++) objections.object(as(pedro),definition,objection("OTHER","Objection number "+i+" about this"));
        assertEquals(409,status(()->objections.object(as(pedro),definition,objection("OTHER","One objection too many here"))));
        objections.object(as(carla),definition,objection("OTHER","Someone else may still object"));
    }

    @Test void theOtherTenantSeesNothing() {
        objections.object(as(pedro),definition,objection("VALUE","The value looks too high to me"));
        jdbc.queryForObject("select set_config('app.tenant_id',?,true)",String.class,UUID.randomUUID().toString());
        assertEquals(0,jdbc.queryForObject("select count(*) from stir.reference_objection",Integer.class));
    }
}
