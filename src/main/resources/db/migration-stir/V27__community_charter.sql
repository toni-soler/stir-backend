-- Community charter statement (COMMUNITY_CHARTER.md, FFM MVP 0.5, R14/R15).
--
-- What a community states about itself before and while it trades: what it accounts for (scope), what
-- it deliberately does not (exclusions), the initial convention it starts from when it has no history
-- (fiat orientation, time, a basket, or no number at all), and when it will review the statement. It is
-- decided like the credit floor: by the community authority while ordinary governance is off, by an
-- approved COMMUNITY_CHARTER_CHANGE proposal once it is on. Append-only: a new statement is a version.

CREATE TABLE stir.community_charter (
  id                     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL,
  community_id           uuid NOT NULL,
  version                integer NOT NULL CHECK (version >= 1),
  scope                  varchar(2000) NOT NULL CHECK (length(btrim(scope)) >= 10),
  exclusions             varchar(2000) NOT NULL CHECK (length(btrim(exclusions)) >= 10),
  initial_convention     varchar(20) NOT NULL CHECK (initial_convention IN ('FIAT_ORIENTATION','TIME','BASKET','NO_NUMBER')),
  convention_note        varchar(2000) NOT NULL,
  review_by              date NOT NULL,
  proposed_by            uuid NOT NULL,
  decided_via            varchar(24) NOT NULL CHECK (decided_via IN ('COMMUNITY_AUTHORITY','ORDINARY_GOVERNANCE')),
  ordinary_proposal_id   uuid,
  canonical_json         text NOT NULL,
  digest_sha256          char(64) NOT NULL,
  created_by             uuid NOT NULL,
  created_at             timestamptz NOT NULL,
  UNIQUE (tenant_id, community_id, version),
  CHECK ((decided_via = 'ORDINARY_GOVERNANCE') = (ordinary_proposal_id IS NOT NULL))
);

CREATE TRIGGER immutable_history BEFORE UPDATE OR DELETE ON stir.community_charter
  FOR EACH ROW EXECUTE FUNCTION stir.reject_reference_mutation();

ALTER TABLE stir.community_charter ENABLE ROW LEVEL SECURITY;
ALTER TABLE stir.community_charter FORCE ROW LEVEL SECURITY;
CREATE POLICY community_charter_tenant ON stir.community_charter FOR ALL TO idax_app, idax_admin
  USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid);
GRANT SELECT, INSERT ON stir.community_charter TO idax_app;
GRANT SELECT ON stir.community_charter TO idax_admin;

INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
  VALUES ('stir.community_charter'::regclass::oid, 'stir', 'community_charter', 'ORDINARY', ARRAY['id'], 'COVERED',
    'Community charter statement per COMMUNITY_CHARTER.md (V27).', 'PG17_JSONB_TEXT_SHA256_V1');
CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.community_charter
  FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event();
GRANT SELECT ON TABLE stir.community_charter TO stir_auditor;
CREATE POLICY stir_auditor_cross_tenant_read ON stir.community_charter FOR SELECT TO stir_auditor USING (true);

DO $$ DECLARE conname text; BEGIN
 SELECT c.conname INTO conname FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
  WHERE n.nspname='stir' AND t.relname='ordinary_proposal' AND c.contype='c' AND pg_get_constraintdef(c.oid) LIKE '%proposal_type%';
 EXECUTE format('ALTER TABLE stir.ordinary_proposal DROP CONSTRAINT %I',conname);
END $$;
ALTER TABLE stir.ordinary_proposal ADD CONSTRAINT ordinary_proposal_proposal_type_check
 CHECK(proposal_type IN ('PUBLISH_REFERENCE','REFERENCE_POLICY_CHANGE','RETENTION_POLICY_CHANGE','COMMUNITY_SEED_PUBLICATION','CREDIT_FLOOR_POLICY_CHANGE','COMMUNITY_CHARTER_CHANGE'));
