package org.stir.identity;

import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.stir.identity.keys.KeyServiceUnavailable;

/**
 * Every minute, for every community: retention, and whatever waits to be processed. It keeps running when identity
 * verification is switched off, by the instance or by the community: switching off must not keep a picture alive.
 */
public class KycEvidencePurgeJob {
    private static final Logger log = LoggerFactory.getLogger(KycEvidencePurgeJob.class);
    private final Tenants tenants;
    private final IdentityPurgeService purge;
    private final IdentityProcessor processor;
    private final MeterRegistry meters;

    public KycEvidencePurgeJob(Tenants tenants, IdentityPurgeService purge, IdentityProcessor processor, MeterRegistry meters) {
        this.tenants = tenants; this.purge = purge; this.processor = processor; this.meters = meters;
    }

    /** The communities that use identity verification; the database function gives ids and nothing else (V31). */
    public static class Tenants {
        private final JdbcTemplate db;
        public Tenants(JdbcTemplate db) { this.db = db; }
        @org.springframework.transaction.annotation.Transactional(readOnly = true)
        public List<UUID> all() {
            db.execute("set local role idax_app");
            return db.queryForList("select * from stir.identity_tenants()", UUID.class);
        }
    }

    @Scheduled(initialDelayString = "PT20S", fixedDelayString = "PT1M")
    public void run() {
        try {
            int files = purge.sweepFiles();
            if (files > 0) { meters.counter("stir.identity.files.orphaned").increment(files); log.warn("Identity evidence files removed by age alone: {}", files); }
            // Destroying comes first and needs no key: a key service that is down delays results, never a deletion.
            for (UUID tenant : tenants.all()) IdentityProcessor.as(tenant, () -> {
                var sweep = purge.sweep(IdentityProcessor.STUCK);
                if (sweep.evidencePurged() > 0) meters.counter("stir.identity.evidence.purged.late").increment(sweep.evidencePurged());
                sweep.toProcess().forEach(verification -> processor.enqueue(tenant, verification));
                try { purge.rewrap(); }
                catch (KeyServiceUnavailable down) { log.warn("Identity picture keys not moved to the new version: {}", down.code()); }
            });
        } catch (RuntimeException e) { log.error("Identity retention job failed: {}", e.getClass().getSimpleName()); }
    }
}
