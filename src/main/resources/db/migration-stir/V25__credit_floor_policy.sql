-- Governed credit floor (CREDIT_FLOOR_POLICY.md, FFM MVP 0.5).
--
-- The credit floor of a marketplace's participant accounts becomes community policy with an
-- author, an explanation and a review date, decided either by the community authority (while
-- ordinary governance is off) or by an approved ordinary proposal (CREDIT_FLOOR_POLICY_CHANGE),
-- always within the bounds the market constitution sets (seven keys). STIR keeps the decision;
-- osTRIS applies the floor and keeps the decision's digest next to it (osTRIS V9).
--
-- Append-only: a new policy is a new version, never an edit.

CREATE TABLE stir.credit_floor_policy (
  id                     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL,
  community_id           uuid NOT NULL,
  version                integer NOT NULL CHECK (version >= 1),
  credit_floor_minor     numeric(78,0) NOT NULL CHECK (credit_floor_minor <= 0),
  review_by              date NOT NULL,
  explanation            varchar(2000) NOT NULL,
  proposed_by            uuid NOT NULL,
  decided_via            varchar(24) NOT NULL CHECK (decided_via IN ('COMMUNITY_AUTHORITY','ORDINARY_GOVERNANCE')),
  ordinary_proposal_id   uuid,
  constitution_version   integer NOT NULL CHECK (constitution_version >= 0),
  canonical_json         text NOT NULL,
  digest_sha256          char(64) NOT NULL,
  ostris_policy_id       uuid NOT NULL,
  ostris_policy_version  integer NOT NULL,
  accounts_updated       integer NOT NULL CHECK (accounts_updated >= 0),
  created_by             uuid NOT NULL,
  created_at             timestamptz NOT NULL,
  UNIQUE (tenant_id, community_id, version),
  UNIQUE (tenant_id, id),
  CHECK ((decided_via = 'ORDINARY_GOVERNANCE') = (ordinary_proposal_id IS NOT NULL))
);
CREATE INDEX credit_floor_policy_community ON stir.credit_floor_policy (tenant_id, community_id, version DESC);

CREATE TRIGGER immutable_history BEFORE UPDATE OR DELETE ON stir.credit_floor_policy
  FOR EACH ROW EXECUTE FUNCTION stir.reject_reference_mutation();

ALTER TABLE stir.credit_floor_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE stir.credit_floor_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY credit_floor_policy_tenant ON stir.credit_floor_policy FOR ALL TO idax_app, idax_admin
  USING (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id',true),'')::uuid);
-- The runtime credential may only append; platform admin reads (V17: no DML for idax_admin).
GRANT SELECT, INSERT ON stir.credit_floor_policy TO idax_app;
GRANT SELECT ON stir.credit_floor_policy TO idax_admin;

INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
  VALUES ('stir.credit_floor_policy'::regclass::oid, 'stir', 'credit_floor_policy', 'ORDINARY', ARRAY['id'], 'COVERED',
    'Governed credit floor policy per CREDIT_FLOOR_POLICY.md (V25).', 'PG17_JSONB_TEXT_SHA256_V1');
CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.credit_floor_policy
  FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event();
GRANT SELECT ON TABLE stir.credit_floor_policy TO stir_auditor;
CREATE POLICY stir_auditor_cross_tenant_read ON stir.credit_floor_policy FOR SELECT TO stir_auditor USING (true);

-- The new ordinary proposal type.
DO $$ DECLARE conname text; BEGIN
 SELECT c.conname INTO conname FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
  WHERE n.nspname='stir' AND t.relname='ordinary_proposal' AND c.contype='c' AND pg_get_constraintdef(c.oid) LIKE '%proposal_type%';
 EXECUTE format('ALTER TABLE stir.ordinary_proposal DROP CONSTRAINT %I',conname);
END $$;
ALTER TABLE stir.ordinary_proposal ADD CONSTRAINT ordinary_proposal_proposal_type_check
 CHECK(proposal_type IN ('PUBLISH_REFERENCE','REFERENCE_POLICY_CHANGE','RETENTION_POLICY_CHANGE','COMMUNITY_SEED_PUBLICATION','CREDIT_FLOOR_POLICY_CHANGE'));
