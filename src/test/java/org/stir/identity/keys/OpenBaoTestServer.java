package org.stir.identity.keys;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import org.stir.identity.IdentityProperties;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

/**
 * A disposable OpenBao over TLS, set up like the real one: the key types, the role and STIR's own policy files (stir-backend/openbao).
 * stir-main/scripts/openbao_kyc_e2e.py proves the operator's side and the isolation from another application.
 */
public final class OpenBaoTestServer extends GenericContainer<OpenBaoTestServer> {
    public static final String ALL = "stir-kyc-evidence,stir-kyc-fingerprint,stir-kyc-signing";
    private final Path secrets;
    public OpenBaoTestServer(Path secrets) {
        super("openbao/openbao:2.7.4");
        this.secrets = secrets;
        withCommand("server", "-dev", "-dev-tls", "-dev-tls-cert-dir=/tmp", "-dev-root-token-id=root", "-dev-listen-address=0.0.0.0:8200");
        withExposedPorts(8200);
        waitingFor(Wait.forLogMessage(".*Development mode should NOT.*", 1));
    }
    @Override public void start() {
        super.start();
        try {
            Files.writeString(secrets.resolve("ca"), copyFileFromContainer("/tmp/vault-ca.pem", in -> new String(in.readAllBytes())));
            bao("secrets", "enable", "-path=transit-stir-kyc", "transit");
            bao("write", "-f", "transit-stir-kyc/keys/stir-kyc-evidence", "type=aes256-gcm96");
            bao("write", "transit-stir-kyc/keys/stir-kyc-document-fingerprint", "type=hmac", "key_size=32");
            bao("write", "transit-stir-kyc/keys/stir-kyc-credential-signing", "type=ed25519");
            for (String policy : ALL.split(",")) {
                copyFileToContainer(org.testcontainers.utility.MountableFile.forHostPath(Path.of("openbao", policy + ".hcl").toAbsolutePath()), "/tmp/" + policy + ".hcl");
                bao("policy", "write", policy, "/tmp/" + policy + ".hcl");
            }
            bao("auth", "enable", "-path=approle-stir-kyc", "approle");
            policies(ALL);
            Files.writeString(secrets.resolve("role"), json("read", "auth/approle-stir-kyc/role/stir-kyc-backend/role-id").path("role_id").asText());
            Files.writeString(secrets.resolve("secret"), json("write", "-f", "auth/approle-stir-kyc/role/stir-kyc-backend/secret-id").path("secret_id").asText() + "\n");
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    public String bao(String... args) {
        try {
            var command = new ArrayList<>(List.of("env", "BAO_ADDR=https://127.0.0.1:8200", "BAO_CACERT=/tmp/vault-ca.pem", "BAO_TOKEN=root", "bao"));
            command.addAll(List.of(args));
            var done = execInContainer(command.toArray(String[]::new));
            if (done.getExitCode() != 0) throw new IllegalStateException(String.join(" ", args) + ": " + done.getStderr());
            return done.getStdout();
        } catch (IOException | InterruptedException e) { throw new IllegalStateException(e); }
    }
    public JsonNode json(String verb, String... args) {
        var all = new ArrayList<>(List.of(verb, "-format=json")); all.addAll(List.of(args));
        try { return new ObjectMapper().readTree(bao(all.toArray(String[]::new))).path("data"); } catch (IOException e) { throw new IllegalStateException(e); }
    }
    /** What STIR may do from its next login on; its tokens end now, as the operator's switch does. */
    public void policies(String names) {
        bao("write", "auth/approle-stir-kyc/role/stir-kyc-backend", "token_policies=" + names, "token_ttl=15m", "token_max_ttl=15m", "token_no_default_policy=true");
        revokeTokens();
    }
    public void revokeTokens() { bao("lease", "revoke", "-prefix", "auth/approle-stir-kyc/login"); }
    public void pause() { getDockerClient().pauseContainerCmd(getContainerId()).exec(); }
    public void unpause() { getDockerClient().unpauseContainerCmd(getContainerId()).exec(); }

    public String address() { return "https://localhost:" + getMappedPort(8200); }
    public IdentityProperties.OpenBao config(String address, Path ca) {
        return new IdentityProperties.OpenBao(address, "", "approle-stir-kyc", "transit-stir-kyc", "stir-kyc-evidence", "stir-kyc-document-fingerprint", "stir-kyc-credential-signing",
            secrets.resolve("role").toString(), secrets.resolve("secret").toString(), ca.toString(), Duration.ofSeconds(2));
    }
    public OpenBaoKeyManagementService keys(String keyringBefore) {
        return new OpenBaoKeyManagementService(config(address(), secrets.resolve("ca")), keyringBefore, new io.micrometer.core.instrument.simple.SimpleMeterRegistry());
    }
}
