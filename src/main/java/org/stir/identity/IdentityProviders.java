package org.stir.identity;

import static org.springframework.http.HttpStatus.*;

import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;
import org.stir.identity.provider.IdentityVerificationProvider;

/** The providers this instance has, and each community's switches over them. Callers must be inside a transaction. */
public class IdentityProviders {
    private final IdentityAccess access;
    private final boolean enabled;
    private final BooleanSupplier keys;
    private final Map<String, IdentityVerificationProvider> byKey;

    public IdentityProviders(IdentityAccess access, boolean enabled, BooleanSupplier keys, List<IdentityVerificationProvider> providers) {
        this.access = access; this.enabled = enabled; this.keys = keys;
        byKey = providers.stream().collect(Collectors.toMap(p -> p.descriptor().key(), p -> p, (a, b) -> a, LinkedHashMap::new));
    }

    public record Settings(boolean enabled, boolean automaticApproval, String provider) {}

    public boolean instanceEnabled() { return enabled; }
    public Settings settings() {
        return access.db.query("select enabled,automatic_approval,provider from stir.identity_settings where tenant_id=?",
            (rs, i) -> new Settings(rs.getBoolean(1), rs.getBoolean(2), rs.getString(3)), IdentityAccess.tenant()).stream().findFirst()
            .orElse(new Settings(false, false, "INTERNAL"));
    }
    public String state(String key) {
        return access.db.queryForList("select status from stir.identity_provider_state where tenant_id=? and provider=?", String.class, IdentityAccess.tenant(), key)
            .stream().findFirst().orElse("ENABLED");
    }
    /** Switched on here, whether or not the keys can be used this minute. */
    private boolean offered() {
        var settings = settings();
        return enabled && settings.enabled() && byKey.containsKey(settings.provider()) && "ENABLED".equals(state(settings.provider()));
    }
    /** Nothing begins while the keys cannot be used: a picture could not be kept safely nor a result signed. */
    public boolean available() { return offered() && keys.getAsBoolean(); }
    /** The provider that takes new verifications now, or a refusal that says only that there is none. */
    public IdentityVerificationProvider current() {
        if (!available()) throw IdentityErrors.of(SERVICE_UNAVAILABLE, "IDENTITY_UNAVAILABLE", "identity verification is not available now");
        return byKey.get(settings().provider());
    }
    public IdentityVerificationProvider require(String key) {
        var provider = key == null ? null : byKey.get(key);
        if (provider == null) throw IdentityErrors.of(BAD_REQUEST, "IDENTITY_PROVIDER_UNKNOWN", "this instance has no such provider");
        return provider;
    }
    public Collection<IdentityVerificationProvider> all() { return byKey.values(); }
    /** The highest level a person could reach here today; a requirement above it would lock everyone out. */
    public AssuranceLevel reachable() {
        return offered() ? byKey.get(settings().provider()).descriptor().assurance().stream().max(Comparator.naturalOrder()).orElse(AssuranceLevel.IA0) : AssuranceLevel.IA0;
    }
}
