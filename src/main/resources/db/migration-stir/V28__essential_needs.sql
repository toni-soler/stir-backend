-- Essential needs (ESSENTIAL_NEEDS.md, FFM MVP 0.5, R13).
--
-- The community names which needs are essential, with reasons, scope and review, and how access to
-- them works (priority, turns, reserves, provisional responses), each with the cost it puts on others
-- and an author. The policy is decided like the credit floor and the charter (community authority while
-- ordinary governance is off, an ESSENTIAL_NEEDS_POLICY_CHANGE vote once on) and is append-only.
--
-- A person who publishes a need may claim it is essential under a category. The claim's statement is
-- private: only the claimant and the community authority (who verifies it) read it. Everyone else sees
-- only "verified essential need: <category>". Proving a need never means exposing it.

CREATE TABLE stir.essential_needs_policy (
  id                     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL,
  community_id           uuid NOT NULL,
  version                integer NOT NULL CHECK (version >= 1),
  categories_json        text NOT NULL,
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
CREATE TRIGGER immutable_history BEFORE UPDATE OR DELETE ON stir.essential_needs_policy
  FOR EACH ROW EXECUTE FUNCTION stir.reject_reference_mutation();

CREATE TABLE stir.essential_need_claim (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL,
  listing_id        uuid NOT NULL REFERENCES stir.listing(id),
  claimant_user_id  uuid NOT NULL,
  category_code     varchar(30) NOT NULL,
  policy_version    integer NOT NULL,
  private_statement varchar(2000) NOT NULL CHECK (length(btrim(private_statement)) >= 10),
  status            varchar(16) NOT NULL CHECK (status IN ('PENDING','VERIFIED','DECLINED','WITHDRAWN')),
  decided_by        uuid,
  decided_at        timestamptz,
  decision_note     varchar(1000),
  created_at        timestamptz NOT NULL,
  version           bigint NOT NULL DEFAULT 0,
  CHECK ((status IN ('VERIFIED','DECLINED')) = (decided_by IS NOT NULL AND decided_at IS NOT NULL)),
  CHECK (decided_by IS NULL OR decided_by <> claimant_user_id)
);
CREATE UNIQUE INDEX essential_need_claim_one_live ON stir.essential_need_claim (listing_id) WHERE status IN ('PENDING','VERIFIED');
CREATE INDEX essential_need_claim_status ON stir.essential_need_claim (tenant_id, status, created_at);

DO $do_rls$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['essential_needs_policy','essential_need_claim'] LOOP
    EXECUTE format('ALTER TABLE stir.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE stir.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON stir.%I FOR ALL TO idax_app, idax_admin '
      || 'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid) '
      || 'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid)', t || '_tenant', t);
    EXECUTE format('GRANT SELECT ON stir.%I TO idax_admin', t);
    INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
      VALUES (format('stir.%I', t)::regclass::oid, 'stir', t, CASE WHEN t = 'essential_needs_policy' THEN 'ORDINARY' ELSE 'ESSENTIAL_NEEDS' END,
        ARRAY['id'], 'COVERED', 'Essential needs policy and claims per ESSENTIAL_NEEDS.md (V28).', 'PG17_JSONB_TEXT_SHA256_V1');
    EXECUTE format('CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.%I FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event()', t);
    EXECUTE format('GRANT SELECT ON TABLE stir.%I TO stir_auditor', t);
    EXECUTE format('CREATE POLICY stir_auditor_cross_tenant_read ON stir.%I FOR SELECT TO stir_auditor USING (true)', t);
  END LOOP;
END $do_rls$;
GRANT SELECT, INSERT ON stir.essential_needs_policy TO idax_app;
GRANT SELECT, INSERT ON stir.essential_need_claim TO idax_app;
GRANT UPDATE (status, decided_by, decided_at, decision_note, version) ON stir.essential_need_claim TO idax_app;

-- The new ordinary proposal type, and the claimant's notification.
DO $$ DECLARE conname text; BEGIN
 SELECT c.conname INTO conname FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
  WHERE n.nspname='stir' AND t.relname='ordinary_proposal' AND c.contype='c' AND pg_get_constraintdef(c.oid) LIKE '%proposal_type%';
 EXECUTE format('ALTER TABLE stir.ordinary_proposal DROP CONSTRAINT %I',conname);
END $$;
ALTER TABLE stir.ordinary_proposal ADD CONSTRAINT ordinary_proposal_proposal_type_check
 CHECK(proposal_type IN ('PUBLISH_REFERENCE','REFERENCE_POLICY_CHANGE','RETENTION_POLICY_CHANGE','COMMUNITY_SEED_PUBLICATION','CREDIT_FLOOR_POLICY_CHANGE',
   'COMMUNITY_CHARTER_CHANGE','ESSENTIAL_NEEDS_POLICY_CHANGE'));
ALTER TABLE stir.notification DROP CONSTRAINT notification_type_check;
ALTER TABLE stir.notification ADD CONSTRAINT notification_type_check CHECK (type IN
  ('OFFER_RECEIVED','COUNTEROFFER_RECEIVED','OFFER_ACCEPTED','OFFER_DECLINED',
   'SIGNATURE_NEEDED','COUNTERPARTY_SIGNED','TRADE_COMMITTED','TRADE_REJECTED',
   'OBLIGATION_UPDATED','AMENDMENT_PROPOSED','AMENDMENT_ACCEPTED','AMENDMENT_REJECTED',
   'CASE_OPENED','CASE_UPDATED','OBJECTION_ANSWERED','ESSENTIAL_CLAIM_DECIDED'));
ALTER TABLE stir.notification DROP CONSTRAINT notification_reference_type_check;
ALTER TABLE stir.notification ADD CONSTRAINT notification_reference_type_check CHECK (reference_type IN ('NEGOTIATION','AGREEMENT','REFERENCE','LISTING'));
