-- V29: Seven Keys controller replacement (REPLACE_CONTROLLER) with a public notice period and the
-- replaced holder's right to object - CREDENTIAL_RECOVERY.md, SEVEN_KEYS_GOVERNANCE.md.
--
-- Until this migration REPLACE_CONTROLLER always failed closed (FINAL_RESOLUTION_VERIFICATION_UNAVAILABLE),
-- so a seat holder who left for good locked the seven keys forever. The community rule that replaces
-- that gap: a suspended seat, all six other active seats signing the exact proposal, the Guardian's
-- execution signature and the new key's proof of possession START a public notice period; only after
-- it ends can the replacement be activated, and during it the old (suspended) credential may sign one
-- thing - an objection that cancels the proposal for good.
--
-- Two append-only tables, both written only by the governed-state verifier (V20 boundary):
--   constitutional_replacement_notice    - the moment a fully signed replacement entered its notice
--                                          period, with the Guardian and new-key envelopes that put it
--                                          there (re-verified again at activation);
--   constitutional_replacement_objection - the old credential's signed objection (domain
--                                          STIR:MARKET:OBJECTION:V1). One per proposal at most.

CREATE TABLE stir.constitutional_replacement_notice (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL, authority_id uuid NOT NULL, proposal_id uuid NOT NULL,
 seat_ordinal int NOT NULL CHECK(seat_ordinal BETWEEN 1 AND 7),
 guardian_credential_id uuid NOT NULL,
 guardian_signature text NOT NULL, guardian_client_data_json text, guardian_authenticator_data text,
 possession_signature text NOT NULL, possession_client_data_json text, possession_authenticator_data text,
 notice_started_at timestamptz NOT NULL, notice_ends_at timestamptz NOT NULL,
 CHECK(notice_ends_at > notice_started_at),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,proposal_id),
 FOREIGN KEY(tenant_id,proposal_id) REFERENCES stir.constitutional_proposal(tenant_id,id),
 FOREIGN KEY(tenant_id,authority_id) REFERENCES stir.constitutional_authority(tenant_id,id)
);
CREATE TABLE stir.constitutional_replacement_objection (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL, authority_id uuid NOT NULL, proposal_id uuid NOT NULL,
 seat_ordinal int NOT NULL CHECK(seat_ordinal BETWEEN 1 AND 7), credential_id uuid NOT NULL,
 signature text NOT NULL, client_data_json text, authenticator_data text,
 objected_at timestamptz NOT NULL,
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,proposal_id),
 FOREIGN KEY(tenant_id,proposal_id) REFERENCES stir.constitutional_proposal(tenant_id,id),
 FOREIGN KEY(tenant_id,authority_id) REFERENCES stir.constitutional_authority(tenant_id,id)
);

DO $do_replacement$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['constitutional_replacement_notice','constitutional_replacement_objection'] LOOP
    EXECUTE format('ALTER TABLE stir.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE stir.%I FORCE ROW LEVEL SECURITY', t);
    -- Same tenant-scoped read shape every other constitutional table has (V6); ordinary roles only read.
    EXECUTE format('CREATE POLICY %I ON stir.%I FOR ALL TO idax_app, idax_admin '
      || 'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid) '
      || 'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid)', t || '_tenant', t);
    EXECUTE format('GRANT SELECT ON stir.%I TO idax_app, idax_admin', t);
    -- The governed-state verifier is the only writer (V20): insert only, never update or delete.
    EXECUTE format('GRANT SELECT, INSERT ON stir.%I TO idax_governed_verifier', t);
    EXECUTE format('CREATE POLICY %I ON stir.%I FOR ALL TO idax_governed_verifier '
      || 'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) '
      || 'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t || '_governed_verifier', t);
    EXECUTE format('CREATE TRIGGER immutable_market_history BEFORE UPDATE OR DELETE ON stir.%I '
      || 'FOR EACH ROW EXECUTE FUNCTION stir.reject_market_history_mutation()', t);
    -- Tamper-evident governed-state audit (V18), CONSTITUTION domain like every other Seven Keys table.
    INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
      VALUES (format('stir.%I', t)::regclass::oid, 'stir', t, 'CONSTITUTION', ARRAY['id'], 'COVERED',
        'Seven Keys controller replacement notice/objection per CREDENTIAL_RECOVERY.md (V29).', 'PG17_JSONB_TEXT_SHA256_V1');
    EXECUTE format('CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.%I FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event()', t);
    EXECUTE format('GRANT SELECT ON TABLE stir.%I TO stir_auditor', t);
    EXECUTE format('CREATE POLICY stir_auditor_cross_tenant_read ON stir.%I FOR SELECT TO stir_auditor USING (true)', t);
  END LOOP;
END $do_replacement$;
