package org.stir.audit.verifier.domain;

import java.sql.SQLException;
import java.util.Map;
import org.stir.audit.verifier.AuditSql;
import org.stir.audit.verifier.MutationEvent;

/** IDENTITY domain (V31): results of identity verification, never personal data. A credential must rest on a finished
 * verification of the same subject and level. Its signature is not checked here: this verifier holds no key, and
 * stir-backend refuses an unsigned credential by itself. */
public final class IdentityRule implements DomainRule {
    @Override public Reasoned evaluate(MutationEvent event, AuditSql sql) throws SQLException {
        if (!"identity_credential".equals(event.tableName()) || !"INSERT".equals(event.operation()))
            return Reasoned.structureOnly("IDENTITY domain: " + event.tableName() + " " + event.operation() + " - only the audit chain is verified.");
        Map<String, String> pk = AuditSql.parseEntityKeyCanonical(event.entityKeyCanonical());
        String rests = sql.queryStringOrNull("select (v.status = 'VERIFIED' and v.assurance_level = c.assurance_level and v.subject_id = c.subject_id)::text "
            + "from stir.identity_credential c join stir.identity_verification v on v.id = c.verification_id where c.id = ?::uuid", pk.get("id"));
        if (rests == null) return Reasoned.indeterminate("CREDENTIAL_GONE", "The credential no longer exists: its person erased it, or its retention ended.");
        return "true".equals(rests) ? Reasoned.structureOnly("The credential rests on a finished verification of the same subject and level.")
            : Reasoned.violation("CREDENTIAL_WITHOUT_VERIFICATION", "identity_credential " + pk.get("id") + " does not rest on a finished verification of its subject and level.");
    }
}
