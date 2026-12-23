package org.stir.identity;

import io.micrometer.core.instrument.MeterRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.stir.identity.credential.*;
import org.stir.identity.evidence.*;
import org.stir.identity.keys.*;
import org.stir.identity.provider.*;
import org.stir.notification.NotificationService;
import org.stir.reference.IdentityRequirementPolicyService;

/**
 * Identity verification, wired in one place. Absent from the governed verifier, which has no business with it. With the
 * instance switch off nothing can be started, but retention keeps running over whatever is left.
 */
@Configuration
@Profile("!governed-verifier")
@EnableScheduling
@EnableConfigurationProperties(IdentityProperties.class)
public class IdentityConfiguration {
    private static final Logger log = LoggerFactory.getLogger(IdentityConfiguration.class);

    @Bean KeyManagementService identityKeys(IdentityProperties p, MeterRegistry meters) {
        // Chosen by configuration and never by what happens to answer. OpenBao down is identity verification paused, not another key.
        if (p.keys().mode() == IdentityProperties.KeyMode.OPENBAO) return new OpenBaoKeyManagementService(p.keys().openbao(), p.keyring(), meters);
        if (!p.keyring().isBlank()) return new LocalKeyManagementService(p.keyring());
        // Never an improvised key: evidence or credentials made with one would be lost at the next restart.
        if (p.enabled()) throw new IllegalStateException("stir.identity.enabled=true needs the identity_keyring secret (stir-main scripts/initialize.py)");
        return new NoKeys();
    }
    @Bean EvidenceStore identityEvidenceStore(IdentityProperties p) {
        return p.enabled() || Files.isDirectory(Path.of(p.evidenceDir())) ? new FileEvidenceStore(p.evidenceDir()) : new NoEvidence();
    }
    @Bean EvidenceVault identityVault(KeyManagementService keys, EvidenceStore store) { return new EvidenceVault(keys, store); }
    @Bean IdentityEngine identityEngine(IdentityProperties p) {
        if (p.enabled() && p.engine().token().isBlank()) throw new IllegalStateException("stir.identity.enabled=true needs the identity_engine_token secret");
        return new HttpIdentityEngine(p.engine());
    }
    @Bean IdentityAccess identityAccess(JdbcTemplate db) { return new IdentityAccess(db, Clock.systemUTC()); }
    @Bean IdentityProviders identityProviders(IdentityAccess access, IdentityProperties p, IdentityEngine engine, KeyManagementService keys, ObjectProvider<IdentityVerificationProvider> external,
            @Value("${stir.production-checks.enabled:false}") boolean production) {
        var providers = new ArrayList<IdentityVerificationProvider>(List.of(new InternalIdentityProvider(engine, p.decision(), access.clock)));
        providers.addAll(external.orderedStream().toList());
        if (p.simulator().enabled()) {
            if (production) throw new IllegalStateException("The identity simulator cannot run with production checks on");
            log.warn("The simulated external identity provider is ON: its verifications prove nothing");
            providers.add(new SimulatedExternalProvider(p.simulator().outcome(), access.clock));
        }
        return new IdentityProviders(access, p.enabled(), keys::available, providers);
    }
    @Bean IdentityService identityService(IdentityAccess access, KeyManagementService keys) { return new IdentityService(access, new CredentialVerifier(keys)); }
    @Bean IdentityCredentialService identityCredentials(IdentityAccess access, KeyManagementService keys, IdentityProperties p, ObjectProvider<IdentityProofPublisher> proofs, NotificationService notifications) {
        return new IdentityCredentialService(access, new CredentialIssuer(keys, p.issuer()), proofs.getIfAvailable(() -> IdentityProofPublisher.DISABLED), notifications);
    }
    @Bean IdentityPurgeService identityPurge(IdentityAccess access, EvidenceVault vault, IdentityProperties p) { return new IdentityPurgeService(access, vault, p.retention()); }
    @Bean IdentityVerificationService identityVerifications(IdentityAccess access, IdentityProviders providers, IdentityService identities, IdentityCredentialService credentials,
            IdentityPurgeService purge, KeyManagementService keys, EvidenceVault vault, IdentityProperties p) {
        return new IdentityVerificationService(access, providers, identities, credentials, purge, keys, vault, p);
    }
    @Bean IdentityResultService identityResults(IdentityAccess access, IdentityProviders providers, IdentityCredentialService credentials, KeyManagementService keys, EvidenceVault vault, IdentityProperties p) {
        return new IdentityResultService(access, providers, credentials, new IdentityVerificationDecisionEngine(), keys, vault, p);
    }
    @Bean IdentityReviewService identityReviews(IdentityAccess access, IdentityProviders providers, IdentityResultService results, IdentityCredentialService credentials, IdentityPurgeService purge, EvidenceVault vault, IdentityProperties p) {
        return new IdentityReviewService(access, providers, results, credentials, purge, vault, p);
    }
    @Bean IdentityAdminService identityAdmin(IdentityAccess access, IdentityProviders providers, IdentityCredentialService credentials, IdentityPurgeService purge, KeyManagementService keys, IdentityEngine engine) {
        return new IdentityAdminService(access, providers, credentials, purge, keys, engine);
    }
    @Bean IdentityProcessor identityProcessor(IdentityVerificationService verifications, IdentityResultService results, IdentityPurgeService purge, IdentityProviders providers, IdentityEngine engine,
            IdentityProperties p, MeterRegistry meters) {
        var workers = new ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(50), Thread.ofPlatform().name("identity-", 0).daemon().factory());
        return new IdentityProcessor(verifications, results, purge, providers, engine, new UploadInspector(p.upload()), meters, workers);
    }
    @Bean KycEvidencePurgeJob.Tenants identityTenants(JdbcTemplate db) { return new KycEvidencePurgeJob.Tenants(db); }
    @Bean KycEvidencePurgeJob kycEvidencePurgeJob(KycEvidencePurgeJob.Tenants tenants, IdentityPurgeService purge, IdentityProcessor processor, MeterRegistry meters) {
        return new KycEvidencePurgeJob(tenants, purge, processor, meters);
    }
    @Bean IdentityRequirementPolicyService.Reachability identityReachability(IdentityProviders providers) { return providers::reachable; }
    @Bean IdentityPolicyService identityPolicy(IdentityAccess access, IdentityService identities, IdentityRequirementPolicyService policy) { return new IdentityPolicyService(access, identities, policy); }
    @Bean static IdentityRequirementAspect identityRequirementAspect(ObjectProvider<IdentityPolicyService> policy) { return new IdentityRequirementAspect(policy); }

    /** No keyring on an instance that does not verify identities: nothing can be encrypted, signed or believed. */
    private static final class NoKeys implements KeyManagementService {
        private static IllegalStateException none() { return new IllegalStateException("No identity keyring"); }
        @Override public boolean available() { return false; }
        @Override public DataKey newDataKey(byte[] context) { throw none(); }
        @Override public byte[] unwrap(byte[] wrapped, int version, byte[] context) { throw none(); }
        @Override public int wrappingVersion() { throw none(); }
        @Override public DataKey rewrap(byte[] wrapped, int version, byte[] context) { throw none(); }
        @Override public Tag mac(String purpose, byte[] message) { throw none(); }
        @Override public String mac(int version, String purpose, byte[] message) { throw none(); }
        @Override public Set<Integer> macVersions() { return Set.of(); }
        @Override public Tag sign(byte[] message) { throw none(); }
        @Override public boolean verify(int version, byte[] message, String signature) { return false; }
        @Override public Map<String, Object> describe() { return Map.of(); }
    }
    private static final class NoEvidence implements EvidenceStore {
        @Override public void put(UUID id, byte[] sealed) { throw new IllegalStateException("No identity evidence directory"); }
        @Override public byte[] get(UUID id) { return null; }
        @Override public boolean exists(UUID id) { return false; }
        @Override public boolean delete(UUID id) { return true; }
        @Override public int deleteWrittenBefore(Instant limit) { return 0; }
        @Override public long countWrittenBefore(Instant limit) { return 0; }
        @Override public boolean writable() { return false; }
    }
}
