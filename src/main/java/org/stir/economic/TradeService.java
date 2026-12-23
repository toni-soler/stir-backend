package org.stir.economic;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import java.math.BigInteger;
import java.math.RoundingMode;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.stir.identity.RequiresIdentity;
import org.stir.negotiation.Agreement;
import org.stir.negotiation.AgreementRepository;
import org.stir.negotiation.AgreementSnapshotRepository;
import org.stir.negotiation.Offer;
import org.stir.negotiation.OfferRepository;
import org.stir.notification.NotificationService;
import static org.springframework.http.HttpStatus.*;

/**
 * STIR -> osTRIS EXCHANGE lifecycle for one economic Agreement (section 14-19 of the 0.3 brief).
 * STIR never signs on a user's behalf and never evaluates policy itself: it derives entries from
 * its OWN Agreement/Offer data (never trusts a client-supplied amount at this stage), creates the
 * osTRIS proposal, relays each party's own client-produced signature, and calls commit - observing
 * whatever osTRIS actually decides. Trade.executionState only ever reflects what osTRIS itself
 * told this server directly (a commit response) or what a sync() read back (GET status) - never a
 * client's unverified claim.
 */
@Service @Transactional
public class TradeService {
    private final TradeRepository trades;
    private final AgreementRepository agreements;
    private final OfferRepository offers;
    private final AgreementSnapshotRepository snapshots;
    private final ParticipantEconomicBindingRepository participantBindings;
    private final EconomicActivationService activation;
    private final OstrisClient ostris;
    private final NotificationService notifications;
    private final ExecutionAttemptRecorder attempts;
    private final org.springframework.jdbc.core.JdbcTemplate jdbc;
    private final SecureRandom random = new SecureRandom();
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Logger log = LoggerFactory.getLogger(TradeService.class);
    static final String INTENT_MISMATCH_CODE = "EXECUTION_INTENT_MISMATCH";
    static final String INTENT_MISMATCH = INTENT_MISMATCH_CODE + ": the osTRIS transaction linked to this agreement does not match "
        + "the agreed exchange; nothing was signed, committed or reported for it. Reconcile it before retrying";

    public TradeService(TradeRepository trades, AgreementRepository agreements, OfferRepository offers,
            AgreementSnapshotRepository snapshots, ParticipantEconomicBindingRepository participantBindings,
            EconomicActivationService activation, OstrisClient ostris,
            NotificationService notifications, ExecutionAttemptRecorder attempts, org.springframework.jdbc.core.JdbcTemplate jdbc) {
        this.attempts = attempts; this.jdbc = jdbc;
        this.trades = trades; this.agreements = agreements; this.offers = offers; this.snapshots = snapshots;
        this.participantBindings = participantBindings; this.activation = activation; this.ostris = ostris;
        this.notifications = notifications;
    }

    private UUID tenant() {
        var context = TenantContext.get();
        if (context == null || context.getTenantId() == null) throw new AccessDeniedException("Tenant required");
        return context.getTenantId();
    }
    private UUID actor(CurrentUser user) {
        if (user == null || user.isService() || user.getUserId() == null) throw new AccessDeniedException("User required");
        return user.getUserId();
    }
    private Agreement partyAgreement(UUID tenant, UUID id, UUID actor) {
        var agreement = agreements.findByIdAndTenantId(id, tenant).orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "Agreement not found"));
        if (!agreement.initiatorId.equals(actor) && !agreement.ownerId.equals(actor)) throw new ResponseStatusException(NOT_FOUND, "Agreement not found");
        return agreement;
    }
    private Trade requireTrade(UUID tenant, UUID agreementId) {
        return trades.findByTenantIdAndAgreementId(tenant, agreementId)
            .orElseThrow(() -> new ResponseStatusException(NOT_FOUND, "No economic exchange has been activated for this agreement yet"));
    }
    private ParticipantEconomicBinding requireBinding(UUID tenant, UUID user, String label) {
        return participantBindings.findByTenantIdAndUserId(tenant, user)
            .orElseThrow(() -> new ResponseStatusException(CONFLICT, label + " has not activated economic exchange yet"));
    }

    public TradeView find(CurrentUser user, UUID agreementId) {
        UUID tenant = tenant();
        partyAgreement(tenant, agreementId, actor(user));
        return trades.findByTenantIdAndAgreementId(tenant, agreementId).map(TradeView::of).orElse(null);
    }

    public SigningPayload signingPayload(CurrentUser user, UUID agreementId) {
        UUID tenant = tenant();
        var agreement = partyAgreement(tenant, agreementId, actor(user));
        var trade = requireTrade(tenant, agreementId);
        var status = ostris.transaction(trade.transactionId);
        requireIntent(tenant, agreement, trade, status);
        return new SigningPayload(status.wireFormat(), status.authorizationPayload(), status.authorizationDigest(), status.authorizedAccountIds());
    }

    public TradeView activate(CurrentUser user, UUID agreementId) {
        UUID tenant = tenant(), actor = actor(user);
        var agreement = partyAgreement(tenant, agreementId, actor);
        var existing = trades.findByTenantIdAndAgreementId(tenant, agreementId);
        if (existing.isPresent()) return TradeView.of(existing.get());
        if (!"AWAITING_ECONOMIC_EXECUTION".equals(agreement.economicPhase))
            throw new ResponseStatusException(CONFLICT, "This agreement has no pending economic execution (" + agreement.economicPhase + ")");

        var offer = offers.findById(agreement.offerId).orElseThrow(() -> new ResponseStatusException(CONFLICT, "Accepted offer is missing"));
        var marketplace = activation.requireMarketplaceBinding(tenant);
        var unit = ostris.unit(marketplace.communityId, marketplace.unitId);
        var payerBinding = requireBinding(tenant, agreement.payerUserId, "The paying party");
        var payeeBinding = requireBinding(tenant, agreement.payeeUserId, "The receiving party");
        var snapshot = snapshots.findByAgreementId(agreementId).orElseThrow(() -> new ResponseStatusException(CONFLICT, "Agreement snapshot is missing"));

        BigInteger minorUnits = toMinorUnits(offer, unit.scale());
        UUID transactionId = generateUuidV7();
        ostris.propose(marketplace.communityId, marketplace.unitId, transactionId,
            List.of(new OstrisClient.Entry(payerBinding.accountId.toString(), "-" + minorUnits),
                    new OstrisClient.Entry(payeeBinding.accountId.toString(), minorUnits.toString())),
            snapshot.digestSha256);

        var trade = new Trade();
        trade.id = UUID.randomUUID(); trade.tenantId = tenant; trade.agreementId = agreementId;
        trade.communityId = marketplace.communityId; trade.unitId = marketplace.unitId; trade.transactionId = transactionId;
        trade.payerAccountId = payerBinding.accountId; trade.payeeAccountId = payeeBinding.accountId;
        trade.payerUserId = agreement.payerUserId; trade.payeeUserId = agreement.payeeUserId;
        trade.amount = minorUnits; trade.contractualMetadataDigest = snapshot.digestSha256;
        trade.executionState = "AWAITING_SIGNATURES";
        trade.createdAt = Instant.now(); trade.updatedAt = trade.createdAt;
        trade = trades.saveAndFlush(trade);

        agreement.economicPhase = "AWAITING_SIGNATURES";
        agreements.saveAndFlush(agreement);
        UUID counterparty = actor.equals(agreement.payerUserId) ? agreement.payeeUserId : agreement.payerUserId;
        notifications.create(tenant, counterparty, "SIGNATURE_NEEDED", "AGREEMENT", agreementId);
        return TradeView.of(trade);
    }

    /** credentialId names WHICH of the caller's (possibly several) devices actually produced this
     * signature - it must come from the caller's own client, never from the stored
     * ParticipantEconomicBinding.credentialId, which is fixed at first activation and would still
     * point at the FIRST device (even a since-revoked one) once a second device is added. STIR
     * never itself verifies the signature; it only relays whatever the caller claims signed to
     * osTRIS, which is the sole authority on whether that credential's signature actually checks
     * out and is currently eligible. */
    @RequiresIdentity(org.stir.reference.IdentityRequirementPolicyService.Operation.TRADE_SIGN)
    public TradeView authorize(CurrentUser user, UUID agreementId, UUID credentialId, String signatureBase64url) {
        UUID tenant = tenant(), actor = actor(user);
        var agreement = partyAgreement(tenant, agreementId, actor);
        var trade = requireTrade(tenant, agreementId);
        if (!"AWAITING_SIGNATURES".equals(trade.executionState))
            throw new ResponseStatusException(CONFLICT, "This exchange is no longer awaiting signatures (" + trade.executionState + ")");
        // A case reviewer may pause the execution while a case about this Agreement is reviewed (AGREEMENT_CASES.md).
        org.stir.cases.CaseService.requireNotContained(jdbc, tenant, agreementId);
        requireBinding(tenant, actor, "You");
        requireIntent(tenant, agreement, trade, ostris.transaction(trade.transactionId));
        UUID myAccount = actor.equals(agreement.payerUserId) ? trade.payerAccountId : trade.payeeAccountId;
        ostris.authorize(trade.transactionId, myAccount, credentialId, signatureBase64url);
        var result = sync(user, agreementId);
        UUID counterparty = actor.equals(agreement.payerUserId) ? agreement.payeeUserId : agreement.payerUserId;
        notifications.create(tenant, counterparty, "COUNTERPARTY_SIGNED", "AGREEMENT", agreementId);
        return result;
    }

    public TradeView commit(CurrentUser user, UUID agreementId) {
        UUID tenant = tenant(), actor = actor(user);
        var agreement = partyAgreement(tenant, agreementId, actor);
        var trade = requireTrade(tenant, agreementId);
        // Even an already-committed trade is re-checked before it is reported as this Agreement's execution.
        var status = ostris.transaction(trade.transactionId);
        try { requireIntent(tenant, agreement, trade, status); }
        catch (ResponseStatusException ex) {
            if (!"COMMITTED".equals(trade.executionState))
                attempts.failed(tenant, agreementId, trade.id, actor, ExecutionOutcome.IMPLEMENTATION_FAULT, INTENT_MISMATCH_CODE,
                    ex.getStatusCode().value(), "The osTRIS transaction linked to this agreement does not match the agreed exchange");
            throw ex;
        }
        if ("COMMITTED".equals(trade.executionState)) return TradeView.of(trade);
        org.stir.cases.CaseService.requireNotContained(jdbc, tenant, agreementId);
        // Older STIR versions could mark a still-PROPOSED osTRIS transaction REJECTED after a
        // failed HTTP call. Reconcile that legacy local state before deciding whether to retry.
        if ("REJECTED".equals(trade.executionState)) {
            reconcile(agreement, trade, status);
            if ("COMMITTED".equals(trade.executionState)) return TradeView.of(trade);
            if ("REJECTED".equals(trade.executionState))
                throw new ResponseStatusException(CONFLICT, "osTRIS status does not permit retry");
        }
        try {
            var receipt = ostris.commit(trade.transactionId);
            trade.executionState = "COMMITTED"; trade.committedSequence = receipt.communitySequence();
            trade.protocolDigest = receipt.protocolDigest(); trade.committedAt = receipt.committedAt();
            agreement.economicPhase = "COMMITTED";
        } catch (StirOstrisException ex) {
            // Every failed attempt is recorded and classified (AGREEMENT_FULFILMENT.md) before the
            // caller sees it; recording never changes what the caller is told.
            attempts.failed(tenant, agreementId, trade.id, actor, ExecutionOutcome.classify(ex.status, ex.code), ex.code, ex.status, ex.getMessage());
            // A timeout/rate limit/upstream failure does not say whether osTRIS committed. Its
            // commit endpoint is idempotent by transactionId, so keep the local proposal retryable
            // until a later commit() or sync() obtains osTRIS's authoritative status.
            if ("CONTROL_POLICY_NOT_SATISFIED".equals(ex.code))
                throw new ResponseStatusException(CONFLICT,
                    "osTRIS authorization is incomplete; collect the required signatures before retrying");
            if (ex.status == 408 || ex.status == 429 || ex.status >= 500)
                throw new ResponseStatusException(SERVICE_UNAVAILABLE,
                    ex.code + ": osTRIS commit status is unconfirmed; retry or synchronize this exchange");
            // osTRIS leaves a failed proposal PROPOSED. Even a deterministic 422 is a failed
            // attempt, not an authoritative terminal transaction state: policy/credit can change.
            if (ex.status == 401) throw new ResponseStatusException(UNAUTHORIZED, ex.code + ": " + ex.getMessage());
            if (ex.status == 403) throw new ResponseStatusException(FORBIDDEN, ex.code + ": " + ex.getMessage());
            if (ex.status == 409) throw new ResponseStatusException(CONFLICT, ex.code + ": " + ex.getMessage());
            if (ex.status == 422) throw new ResponseStatusException(UNPROCESSABLE_ENTITY, ex.code + ": " + ex.getMessage());
            // 400/404 on an existing local transaction are a contract/consistency anomaly, not
            // a verdict on the Agreement. Preserve the proposal for investigation/reconciliation.
            throw new ResponseStatusException(BAD_GATEWAY, ex.code + ": osTRIS commit contract/transaction could not be confirmed");
        } catch (org.springframework.web.client.ResourceAccessException ex) {
            attempts.failed(tenant, agreementId, trade.id, actor, ExecutionOutcome.UNKNOWN, "OSTRIS_UNREACHABLE", null,
                "osTRIS could not be reached; the commit outcome is unknown until synchronized");
            throw new ResponseStatusException(SERVICE_UNAVAILABLE,
                "osTRIS commit outcome is unknown; retry or synchronize this exchange", ex);
        }
        trade.updatedAt = Instant.now(); trades.saveAndFlush(trade); agreements.saveAndFlush(agreement);
        attempts.committed(tenant, agreementId, trade.id, actor, trade.committedSequence);
        notifications.create(tenant, agreement.payerUserId, "TRADE_COMMITTED", "AGREEMENT", agreementId);
        notifications.create(tenant, agreement.payeeUserId, "TRADE_COMMITTED", "AGREEMENT", agreementId);
        return TradeView.of(trade);
    }

    /** Reconciliation: never trusts a client's claim, always re-derives from osTRIS's own status. */
    public TradeView sync(CurrentUser user, UUID agreementId) {
        UUID tenant = tenant();
        var agreement = partyAgreement(tenant, agreementId, actor(user));
        var trade = requireTrade(tenant, agreementId);
        var status = ostris.transaction(trade.transactionId);
        requireIntent(tenant, agreement, trade, status);
        reconcile(agreement, trade, status);
        return TradeView.of(trade);
    }

    private void reconcile(Agreement agreement, Trade trade, OstrisClient.TransactionStatus status) {
        if (!"COMMITTED".equals(trade.executionState)) {
            if ("COMMITTED".equals(status.status())) {
                trade.executionState = "COMMITTED"; trade.committedSequence = status.committedSequence();
                trade.protocolDigest = status.protocolDigest(); trade.committedAt = status.committedAt();
                trade.updatedAt = Instant.now(); trades.saveAndFlush(trade);
                agreement.economicPhase = "COMMITTED"; agreements.saveAndFlush(agreement);
            } else if ("PROPOSED".equals(status.status()) && "REJECTED".equals(trade.executionState)) {
                // Repair only the legacy false terminal state, based on osTRIS's own status.
                trade.executionState = "AWAITING_SIGNATURES"; trade.updatedAt = Instant.now(); trades.saveAndFlush(trade);
                agreement.economicPhase = "AWAITING_SIGNATURES"; agreements.saveAndFlush(agreement);
            }
        }
    }

    /**
     * The osTRIS transaction behind stir.trade must be exactly this Agreement's exchange before STIR
     * relays a signature, commits, or reports it as executed. The expectation is re-derived from STIR's
     * own Agreement, accepted Offer, frozen snapshot, marketplace binding and participant bindings -
     * never from the stir.trade row, which is only a pointer and is what gets compared. osTRIS's own
     * signatures are not in question here; this closes the correlation between a STIR Agreement and
     * the osTRIS transaction STIR attributes to it (NEGOTIATION_EXECUTION_INTEGRITY.md).
     */
    void requireIntent(UUID tenant, Agreement agreement, Trade trade, OstrisClient.TransactionStatus status) {
        var problems = new ArrayList<String>();
        try {
            var snapshot = snapshots.findByAgreementId(agreement.id).orElse(null);
            var offer = offers.findById(agreement.offerId).orElse(null);
            var marketplace = activation.requireMarketplaceBinding(tenant);
            var payer = participantBindings.findByTenantIdAndUserId(tenant, agreement.payerUserId).orElse(null);
            var payee = participantBindings.findByTenantIdAndUserId(tenant, agreement.payeeUserId).orElse(null);
            if (snapshot == null || offer == null || payer == null || payee == null || status == null || status.authorizationPayload() == null) {
                problems.add("missing agreement, offer, binding or osTRIS transaction");
            } else {
                BigInteger amount = toMinorUnits(offer, ostris.unit(marketplace.communityId, marketplace.unitId).scale());
                JsonNode payload = JSON.readTree(status.authorizationPayload());
                expect(problems, "transactionId", trade.transactionId.toString(), status.transactionId(), payload.path("transactionId").asText(null));
                expect(problems, "communityId", marketplace.communityId.toString(), trade.communityId, status.communityId(), payload.path("communityId").asText(null));
                expect(problems, "unitId", marketplace.unitId.toString(), trade.unitId, status.unitId(), payload.path("unitId").asText(null));
                expect(problems, "purpose", "EXCHANGE", status.purpose(), payload.path("purpose").asText(null));
                expect(problems, "contractualMetadataDigest", snapshot.digestSha256, trade.contractualMetadataDigest, payload.path("contractualMetadataDigest").asText(null));
                expect(problems, "payer", agreement.payerUserId.toString(), trade.payerUserId);
                expect(problems, "payee", agreement.payeeUserId.toString(), trade.payeeUserId);
                expect(problems, "payerAccount", payer.accountId.toString(), trade.payerAccountId);
                expect(problems, "payeeAccount", payee.accountId.toString(), trade.payeeAccountId);
                expect(problems, "amount", amount.toString(), trade.amount);
                Map<String, BigInteger> entries = new HashMap<>();
                for (JsonNode entry : payload.path("entries"))
                    entries.merge(entry.path("accountId").asText(), new BigInteger(entry.path("amount").asText()), BigInteger::add);
                if (payload.path("entries").size() != 2 || !entries.equals(Map.of(payer.accountId.toString(), amount.negate(), payee.accountId.toString(), amount)))
                    problems.add("entries");
            }
        } catch (java.io.IOException | NumberFormatException ex) {
            problems.add("unreadable osTRIS authorization payload");
        }
        if (!problems.isEmpty()) {
            log.warn("Agreement {} / transaction {}: osTRIS execution does not match the agreed exchange: {}", agreement.id, trade.transactionId, problems);
            throw new ResponseStatusException(CONFLICT, INTENT_MISMATCH);
        }
    }
    private static void expect(List<String> problems, String field, String expected, Object... actual) {
        for (Object value : actual) if (!Objects.equals(expected, value == null ? null : value.toString())) { problems.add(field); return; }
    }

    private BigInteger toMinorUnits(Offer offer, int unitScale) {
        if (offer.proposedAmount == null) throw new ResponseStatusException(CONFLICT, "Accepted offer has no economic amount");
        try { return offer.proposedAmount.setScale(unitScale, RoundingMode.UNNECESSARY).unscaledValue(); }
        catch (ArithmeticException ex) {
            throw new ResponseStatusException(BAD_REQUEST, "Proposed amount has more precision than this marketplace's unit supports (scale " + unitScale + ")");
        }
    }

    /** RFC 9562 UUIDv7: osTRIS's own newly-created protocol identifiers are all UUIDv7; STIR mints the transactionId, so it mints it correctly. */
    private UUID generateUuidV7() {
        long millis = Instant.now().toEpochMilli() & 0xFFFFFFFFFFFFL;
        long randomA = random.nextInt(1 << 12);
        long msb = (millis << 16) | 0x7000L | randomA;
        long lsb = random.nextLong();
        lsb = (lsb & 0x3FFFFFFFFFFFFFFFL) | 0x8000000000000000L;
        return new UUID(msb, lsb);
    }

    public record SigningPayload(String wireFormat, String authorizationPayload, String authorizationDigest, List<UUID> authorizedAccountIds) {}
    public record TradeView(UUID id, UUID agreementId, UUID communityId, UUID unitId, UUID transactionId,
        UUID payerAccountId, UUID payeeAccountId, UUID payerUserId, UUID payeeUserId, String amount,
        String executionState, Long committedSequence, String protocolDigest, Instant committedAt, long version) {
        static TradeView of(Trade trade) {
            return new TradeView(trade.id, trade.agreementId, trade.communityId, trade.unitId, trade.transactionId,
                trade.payerAccountId, trade.payeeAccountId, trade.payerUserId, trade.payeeUserId, trade.amount.toString(),
                trade.executionState, trade.committedSequence, trade.protocolDigest, trade.committedAt, trade.version);
        }
    }
}
