package org.stir.identity;

import es.idynamicsax.idax.security.CurrentUser;
import es.idynamicsax.idax.tenant.TenantContext;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.stir.identity.IdentityAccess.Actor;
import org.stir.identity.evidence.EvidenceKind;
import org.stir.identity.evidence.UploadInspector;
import org.stir.identity.keys.KeyServiceUnavailable;
import org.stir.identity.provider.IdentityEngine;
import org.stir.identity.provider.IdentityVerificationProvider;
import org.stir.identity.provider.ProviderOutcome;

/**
 * Runs the work that must not hold a transaction: sanitising an upload and asking a provider. The database is the queue
 * (status SUBMITTED), so a restart loses nothing: the sweep hands back whatever was left waiting.
 */
public class IdentityProcessor implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(IdentityProcessor.class);
    /** Longer than any provider call may take: after it, a verification in PROCESSING was abandoned by a dead worker. */
    static final Duration STUCK = Duration.ofMinutes(5);
    private final IdentityVerificationService verifications;
    private final IdentityResultService results;
    private final IdentityPurgeService purge;
    private final IdentityProviders providers;
    private final IdentityEngine engine;
    private final UploadInspector inspector;
    private final MeterRegistry meters;
    private final ExecutorService workers;

    public IdentityProcessor(IdentityVerificationService verifications, IdentityResultService results, IdentityPurgeService purge, IdentityProviders providers, IdentityEngine engine,
            UploadInspector inspector, MeterRegistry meters, ExecutorService workers) {
        this.verifications = verifications; this.results = results; this.purge = purge; this.providers = providers; this.engine = engine;
        this.inspector = inspector; this.meters = meters; this.workers = workers;
    }

    /** Upload: spend the slot, look at the bytes without decoding them, have the isolated engine redraw the picture, keep that. */
    public EvidenceKind upload(CurrentUser user, UUID verification, UUID slot, String token, byte[] received) {
        EvidenceKind kind = verifications.spendSlot(user, verification, slot, token);
        byte[] clean;
        try {
            inspector.check(received);
            clean = engine.sanitize(received);
            inspector.check(clean);
        } catch (IdentityEngine.PictureRefused refused) {
            throw IdentityErrors.of(HttpStatus.BAD_REQUEST, refused.getMessage().equals("IMAGE_TOO_SMALL") ? "IDENTITY_IMAGE_TOO_SMALL" : "IDENTITY_IMAGE_UNREADABLE", "the picture cannot be read");
        } catch (IdentityVerificationProvider.Unavailable down) {
            meters.counter("stir.identity.engine.unavailable").increment();
            throw IdentityErrors.of(HttpStatus.SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "identity verification is not available now");
        }
        try {
            if (!verifications.keep(user, verification, kind, clean)) {
                meters.counter("stir.identity.replay.suspected").increment();
                throw IdentityErrors.of(HttpStatus.CONFLICT, "IDENTITY_PICTURE_USED", "this picture was used before; take a new one");
            }
            return kind;
        } finally { Arrays.fill(clean, (byte) 0); Arrays.fill(received, (byte) 0); }
    }

    /** Hands a submitted verification to a worker. If the queue is full the sweep picks it up within a minute. */
    public void enqueue(UUID tenant, UUID verification) {
        try { workers.execute(() -> as(tenant, () -> process(verification))); }
        catch (RejectedExecutionException full) { log.info("Identity verification left to the sweep: queue full"); }
    }

    /** Background work carries a tenant and no person, as the ordinary runtime role. */
    static void as(UUID tenant, Runnable work) {
        TenantContext.set(new TenantContext(tenant, null, null, "identity-worker", TenantContext.DbRole.IDAX_APP));
        try { work.run(); }
        catch (RuntimeException e) { log.error("Identity work failed: {}", e.getClass().getSimpleName()); }  // a message could quote content
        finally { TenantContext.clear(); }
    }

    public void process(UUID verification) {
        IdentityResultService.Claimed claimed;
        try { claimed = results.claim(verification, STUCK).orElse(null); }
        catch (KeyServiceUnavailable down) { waiting(down); return; }  // rolled back: it stays submitted and the sweep asks again
        if (claimed == null) return;
        long started = System.nanoTime();
        try {
            if (!claimed.providerEnabled()) throw new IdentityVerificationProvider.Unavailable("PROVIDER_DISABLED");
            if (claimed.evidenceExpected() && claimed.evidence().pictures().isEmpty()) throw new IdentityVerificationProvider.Unavailable("EVIDENCE_GONE");
            var provider = providers.require(claimed.provider());
            ProviderOutcome outcome = provider.processEvidence(claimed.evidence());
            if (outcome == null) outcome = provider.getResult(claimed.evidence().reference());
            if (outcome == null) throw new IdentityVerificationProvider.Unavailable("PROVIDER_PENDING");
            if (results.complete(claimed, outcome)) purge.purgeVerification(verification, Actor.SYSTEM, "FINISHED");
            meters.counter("stir.identity.processed", "provider", claimed.provider()).increment();
        } catch (IdentityVerificationProvider.Unavailable down) {
            meters.counter("stir.identity.provider.unavailable", "provider", claimed.provider()).increment();
            if (results.providerFailed(claimed, down.getMessage())) purge.purgeVerification(verification, Actor.SYSTEM, "FAILED");
        } catch (KeyServiceUnavailable down) {
            // Checked but not signed or compared: nothing of the result was kept, and it is not an attempt of the person's.
            waiting(down);
            results.postpone(claimed);
        } finally {
            claimed.evidence().pictures().values().forEach(picture -> Arrays.fill(picture, (byte) 0));
            meters.timer("stir.identity.processing").record(System.nanoTime() - started, TimeUnit.NANOSECONDS);
        }
    }

    private void waiting(KeyServiceUnavailable down) {
        meters.counter("stir.identity.keyservice.waiting", "reason", down.code()).increment();
        log.warn("Identity verification waits for the key service: {}", down.code());
    }

    @Override public void close() { workers.shutdown(); }
}
