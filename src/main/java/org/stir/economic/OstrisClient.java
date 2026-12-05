package org.stir.economic;

import es.idynamicsax.idax.tenant.TenantContext;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * The only place STIR crosses into osTRIS: its public HTTP API, over the same bearer token the
 * caller already authenticated with (osTRIS validates it against the same shared IDAX Core public
 * key - no separate service credential, no SQL, no JPA repository shared between processes). STIR
 * never fabricates a signature: submitAuthorization only relays bytes the client itself signed.
 */
@Component
public class OstrisClient {
    private final RestClient client;

    public OstrisClient(org.springframework.core.env.Environment env) {
        var requests = new org.springframework.http.client.SimpleClientHttpRequestFactory();
        requests.setConnectTimeout(java.time.Duration.ofSeconds(5));
        requests.setReadTimeout(java.time.Duration.ofSeconds(20));
        this.client = RestClient.builder().requestFactory(requests)
            .baseUrl(env.getProperty("ostris.base-url", "http://ostris:8095")).build();
    }

    private String currentAuthorizationHeader() {
        var attrs = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attrs == null) throw new IllegalStateException("No inbound request to relay authorization from");
        String header = attrs.getRequest().getHeader("Authorization");
        if (header == null || header.isBlank()) throw new StirOstrisException(401, "MISSING_AUTHORIZATION", "No bearer token to relay to osTRIS");
        return header;
    }
    // The caller's JWT may carry no tenant claim at all (e.g. an admin-bootstrap superuser
    // identity) - STIR's own TenantContextFilter still resolves the active tenant for the inbound
    // request, but that resolution never reached osTRIS before, since only Authorization was
    // relayed. Without this, osTRIS's OstrisJwtAuthFilter rejects such calls with 401.
    private void applyTenant(org.springframework.http.HttpHeaders headers) {
        var tenant = TenantContext.get();
        if (tenant != null && tenant.getTenantId() != null) headers.set("X-Tenant", tenant.getTenantId().toString());
    }
    // A per-operation approval the caller obtained for one specific osTRIS change (IDAX Core
    // operation approvals) is relayed untouched, exactly like the bearer token: STIR never mints,
    // inspects or stores it. osTRIS alone verifies it against the operation it is about to execute
    // and consumes it once; on any other call it is simply not looked at.
    static final String OPERATION_APPROVAL_HEADER = "X-Operation-Approval";
    private void relayOperationApproval(org.springframework.http.HttpHeaders headers) {
        var attrs = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        String approval = attrs == null ? null : attrs.getRequest().getHeader(OPERATION_APPROVAL_HEADER);
        if (approval != null && !approval.isBlank()) headers.set(OPERATION_APPROVAL_HEADER, approval);
    }
    private <T> T get(String uri, Class<T> type) {
        try {
            return client.get().uri(uri).header("Authorization", currentAuthorizationHeader()).headers(this::applyTenant).retrieve().body(type);
        } catch (org.springframework.web.client.RestClientResponseException ex) { throw StirOstrisException.from(ex); }
    }
    private <T> List<T> getList(String uri, org.springframework.core.ParameterizedTypeReference<List<T>> type) {
        try {
            return client.get().uri(uri).header("Authorization", currentAuthorizationHeader()).headers(this::applyTenant).retrieve().body(type);
        } catch (org.springframework.web.client.RestClientResponseException ex) { throw StirOstrisException.from(ex); }
    }
    private <T> T post(String uri, Object body, Class<T> type) {
        try {
            var spec = client.post().uri(uri).header("Authorization", currentAuthorizationHeader()).headers(this::applyTenant).headers(this::relayOperationApproval).contentType(org.springframework.http.MediaType.APPLICATION_JSON);
            var response = body == null ? spec.retrieve() : spec.body(body).retrieve();
            // A terminal call is required even for a bodiless response: without one, retrieve()'s
            // default error handling never runs and a 4xx/5xx from osTRIS would pass as "success".
            if (type == Void.class) { response.toBodilessEntity(); return null; }
            return response.toEntity(type).getBody();
        } catch (org.springframework.web.client.RestClientResponseException ex) { throw StirOstrisException.from(ex); }
    }

    public UUID createCommunity(String name) {
        return post("/api/ostris/communities", Map.of("name", name), CommunityCreated.class).communityId();
    }
    public UnitCreated createUnit(UUID community, String code, int scale) {
        return post("/api/ostris/communities/" + community + "/units", Map.of("code", code, "scale", scale), UnitCreated.class);
    }
    public ActivationResult activateParticipant(UUID community, String displayName, UUID unit, String publicKeyBase64url, BigInteger creditFloor) {
        var body = new java.util.HashMap<String, Object>();
        body.put("displayName", displayName); body.put("unitId", unit.toString()); body.put("publicKeyBase64url", publicKeyBase64url);
        if (creditFloor != null) body.put("creditFloor", creditFloor);
        return post("/api/ostris/communities/" + community + "/participants/activate", body, ActivationResult.class);
    }
    public CommunityView community(UUID community) { return get("/api/ostris/communities/" + community, CommunityView.class); }
    public UnitView unit(UUID community, UUID unit) { return get("/api/ostris/communities/" + community + "/units/" + unit, UnitView.class); }
    public AccountView account(UUID community, UUID account) { return get("/api/ostris/communities/" + community + "/accounts/" + account, AccountView.class); }
    public TransactionStatus transaction(UUID id) { return get("/api/ostris/transactions/" + id, TransactionStatus.class); }

    public ProposalView propose(UUID community, UUID unit, UUID transactionId, List<Entry> entries, String contractualMetadataDigest) {
        var body = Map.of("communityId", community.toString(), "unitId", unit.toString(), "transactionId", transactionId.toString(),
            "purpose", "EXCHANGE", "entries", entries, "references", Map.of(), "contractualMetadataDigest", contractualMetadataDigest);
        return post("/api/ostris/transactions/proposals", body, ProposalView.class);
    }
    public void authorize(UUID transactionId, UUID accountId, UUID credentialId, String signatureBase64url) {
        post("/api/ostris/transactions/" + transactionId + "/authorizations",
            Map.of("accountId", accountId.toString(), "credentialId", credentialId.toString(), "signatureBase64url", signatureBase64url), Void.class);
    }
    public CommitReceipt commit(UUID transactionId) {
        return post("/api/ostris/transactions/" + transactionId + "/commit", null, CommitReceipt.class);
    }

    // --- Adjudicated corrections (AGREEMENT_CASES.md). osTRIS records the authority and the basis;
    // the authority's own controllers still sign the governed payload, and osTRIS's commit gate is
    // the only judge of whether the correction may commit. STIR never signs for anyone. ---
    public ResolutionAuthority registerResolutionAuthority(UUID community, List<UUID> controllerIds, int threshold) {
        return post("/api/ostris/communities/" + community + "/resolution-authorities",
            Map.of("controllerIds", controllerIds.stream().map(UUID::toString).toList(), "threshold", threshold), ResolutionAuthority.class);
    }
    public ResolutionBasis recordResolutionBasis(UUID community, UUID basisId, String basisType) {
        return post("/api/ostris/communities/" + community + "/resolution-bases",
            Map.of("basisId", basisId.toString(), "basisType", basisType), ResolutionBasis.class);
    }
    public ResolutionBasis resolutionBasisFinality(UUID community, UUID basisId, String status) {
        return post("/api/ostris/communities/" + community + "/resolution-bases/" + basisId + "/finality",
            Map.of("status", status), ResolutionBasis.class);
    }
    public ProposalView proposeGoverned(UUID community, UUID unit, UUID transactionId, String purpose, List<Entry> entries,
                                        Map<String, String> references, String basisType, UUID basisId) {
        var body = new java.util.LinkedHashMap<String, Object>();
        body.put("communityId", community.toString()); body.put("unitId", unit.toString()); body.put("transactionId", transactionId.toString());
        body.put("purpose", purpose); body.put("entries", entries); body.put("references", references);
        body.put("resolutionBasisType", basisType); body.put("resolutionBasisId", basisId.toString());
        return post("/api/ostris/transactions/proposals", body, ProposalView.class);
    }
    public GovernanceSigningPayload governancePayload(UUID transactionId, UUID authorityId, int authorityVersion, String basisType,
                                                      UUID basisId, List<UUID> coveredAccounts) {
        String covered = String.join(",", coveredAccounts.stream().map(UUID::toString).toList());
        return get("/api/ostris/transactions/" + transactionId + "/governance-payload?authorityId=" + authorityId
            + "&authorityPolicyVersion=" + authorityVersion + "&resolutionBasisType=" + basisType + "&resolutionBasisId=" + basisId
            + "&coveredAccounts=" + covered, GovernanceSigningPayload.class);
    }
    public void governanceAuthorize(UUID transactionId, UUID authorityId, int authorityVersion, String basisType, UUID basisId,
                                    List<UUID> coveredAccounts, UUID credentialId, String signatureBase64url) {
        var body = new java.util.LinkedHashMap<String, Object>();
        body.put("authorityId", authorityId.toString()); body.put("authorityPolicyVersion", authorityVersion);
        body.put("resolutionBasisType", basisType); body.put("resolutionBasisId", basisId.toString());
        body.put("coveredAccounts", coveredAccounts.stream().map(UUID::toString).toList());
        body.put("credentialId", credentialId.toString()); body.put("signatureBase64url", signatureBase64url);
        post("/api/ostris/transactions/" + transactionId + "/governance-authorizations", body, Void.class);
    }
    public record ResolutionAuthority(UUID authorityId, int authorityVersion, int threshold, List<UUID> controllerIds,
                                      long activationSequence, Long revocationSequence) {}
    public record ResolutionBasis(UUID basisId, UUID communityId, String basisType, String status, Long finalitySequence) {}
    public record GovernanceSigningPayload(String signingDomain, String governancePayload, String governanceDigest) {}

    // --- Device lifecycle: add/revoke a credential for the caller's ALREADY-ACTIVE controller,
    // never a new controller - see osTRIS's ProvisioningService.addCredential/revokeCredential. ---
    public CredentialAdded addCredential(UUID community, UUID controllerId, String publicKeyBase64url) {
        return post("/api/ostris/communities/" + community + "/credentials",
            Map.of("controllerId", controllerId.toString(), "publicKeyBase64url", publicKeyBase64url), CredentialAdded.class);
    }
    public void revokeCredential(UUID community, UUID credentialId) {
        post("/api/ostris/communities/" + community + "/credentials/" + credentialId + "/revoke", null, Void.class);
    }
    public List<CredentialView> credentialsForController(UUID community, UUID controllerId) {
        return getList("/api/ostris/communities/" + community + "/controllers/" + controllerId + "/credentials",
            new org.springframework.core.ParameterizedTypeReference<>() {});
    }
    // Private identity continuity: osTRIS itself never certifies independence, only ever
    // CONFIRMED/CONTESTED/REJECTED relatedness to a specific candidate RiskSubject, or
    // StirOstrisException("CONTINUITY_NOT_FOUND", 422) when no decision was ever recorded for this
    // participant - the caller must treat that as "unknown," never as "independent."
    public IdentityContinuityView privateContinuity(UUID community, UUID participant) {
        return get("/api/ostris/identity/communities/" + community + "/participants/" + participant + "/continuity", IdentityContinuityView.class);
    }
    public record IdentityContinuityView(UUID decisionId, UUID participantId, String status, long communitySequence, UUID riskSubjectId, String outcome) {}

    public record Entry(String accountId, String amount) {}
    public record CommunityCreated(UUID communityId) {}
    public record UnitCreated(UUID unitId, String code, int scale) {}
    /** The community's governed credit floor for one unit (osTRIS V9). The decision is named by its
     * reference and digest; presenting the same decision again is idempotent in osTRIS. */
    public CreditFloorPolicy setCreditFloor(UUID community, UUID unit, java.math.BigInteger creditFloor, String policyReference, String policyDigest) {
        var body = new java.util.LinkedHashMap<String, Object>();
        body.put("creditFloor", creditFloor); body.put("policyReference", policyReference); body.put("policyDigest", policyDigest);
        try {
            return client.put().uri("/api/ostris/communities/" + community + "/units/" + unit + "/credit-floor")
                .header("Authorization", currentAuthorizationHeader()).headers(this::applyTenant)
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON).body(body).retrieve().body(CreditFloorPolicy.class);
        } catch (org.springframework.web.client.RestClientResponseException ex) { throw StirOstrisException.from(ex); }
    }
    public CreditFloorCurrent creditFloor(UUID community, UUID unit) {
        return get("/api/ostris/communities/" + community + "/units/" + unit + "/credit-floor", CreditFloorCurrent.class);
    }
    public record CreditFloorPolicy(UUID policyId, UUID communityId, UUID unitId, int version, String creditFloor, String policyReference,
        String policyDigest, int accountsUpdated, UUID setBy, java.time.Instant setAt) {}
    public record CreditFloorCurrent(String creditFloor, boolean governed, CreditFloorPolicy policy) {}
    public record ActivationResult(UUID participantId, UUID accountId, UUID controllerId, UUID credentialId, UUID unitId, String creditFloor, String balanceProjection) {}
    public record CommunityView(UUID communityId, String name, long nextSequence) {}
    public record UnitView(UUID unitId, String code, int scale) {}
    public record AccountView(UUID accountId, UUID unitId, UUID participantId, String accountType, String name, String creditFloor, String balanceProjection, String riskState) {}
    public record ProposalView(UUID transactionId, String authorizationDigest, String status) {}
    public record CommitReceipt(UUID transactionId, long communitySequence, String protocolDigest, java.time.Instant committedAt) {}
    public record TransactionStatus(UUID transactionId, UUID communityId, UUID unitId, String purpose, String wireFormat,
        String ostrisCoreVersion, String authorizationPayload, String authorizationDigest, String status,
        Long committedSequence, String protocolDigest, java.time.Instant committedAt, List<UUID> authorizedAccountIds) {}
    public record CredentialAdded(UUID credentialId, UUID controllerId, long activationSequence) {}
    public record CredentialView(UUID credentialId, String publicKeyBase64url, String algorithm, long activationSequence, Long revocationSequence, UUID controllerId) {}
}
