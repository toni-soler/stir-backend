-- Reference objections (REFERENCE_OBJECTIONS.md, FFM MVP 0.5, R3 "why this band?").
--
-- Any participant may object to a community value reference: to its value or band, to its category
-- (what the definition covers) or to the eligibility of the evidence behind it. The community
-- authority answers with a reasoned outcome. An objection is neither a market-integrity signal (that
-- is about manipulation) nor a vote: it asks for reasons, and the answer is public to everyone who
-- can read the reference. Nothing is rewritten: an upheld objection names a follow-up (a policy,
-- reference or category review) that happens through the existing governed paths.
--
-- The objection keeps only its own lifecycle (status, closed_at) mutable; the answer is append-only.

CREATE TABLE stir.reference_objection (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL,
  definition_id     uuid NOT NULL REFERENCES stir.reference_definition(id),
  reference_id      uuid,
  ground            varchar(16) NOT NULL CHECK (ground IN ('VALUE','BAND','CATEGORY','ELIGIBILITY','OTHER')),
  statement         varchar(4000) NOT NULL CHECK (length(btrim(statement)) >= 10),
  objector_user_id  uuid NOT NULL,
  status            varchar(16) NOT NULL CHECK (status IN ('OPEN','ANSWERED','WITHDRAWN')),
  created_at        timestamptz NOT NULL,
  closed_at         timestamptz,
  CHECK ((status = 'OPEN') = (closed_at IS NULL))
);
CREATE INDEX reference_objection_definition ON stir.reference_objection (tenant_id, definition_id, created_at DESC);
CREATE INDEX reference_objection_open ON stir.reference_objection (tenant_id, status) WHERE status = 'OPEN';

CREATE TABLE stir.reference_objection_answer (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  objection_id     uuid NOT NULL UNIQUE REFERENCES stir.reference_objection(id),
  outcome          varchar(16) NOT NULL CHECK (outcome IN ('UPHELD','PARTLY_UPHELD','NOT_UPHELD')),
  reasoning        varchar(4000) NOT NULL CHECK (length(btrim(reasoning)) >= 10),
  follow_up        varchar(20) NOT NULL CHECK (follow_up IN ('NONE','POLICY_REVIEW','REFERENCE_REVIEW','CATEGORY_REVIEW')),
  answered_by      uuid NOT NULL,
  answered_at      timestamptz NOT NULL,
  CHECK (outcome = 'NOT_UPHELD' OR follow_up <> 'NONE')
);

CREATE TRIGGER immutable_history BEFORE UPDATE OR DELETE ON stir.reference_objection_answer
  FOR EACH ROW EXECUTE FUNCTION stir.reject_reference_mutation();

DO $do_rls$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['reference_objection','reference_objection_answer'] LOOP
    EXECUTE format('ALTER TABLE stir.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE stir.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON stir.%I FOR ALL TO idax_app, idax_admin '
      || 'USING (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid) '
      || 'WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'',true),'''')::uuid)', t || '_tenant', t);
    EXECUTE format('GRANT SELECT ON stir.%I TO idax_admin', t);
    INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
      VALUES (format('stir.%I', t)::regclass::oid, 'stir', t, 'REFERENCE', ARRAY['id'], 'COVERED',
        'Reference objections and their answers per REFERENCE_OBJECTIONS.md (V26).', 'PG17_JSONB_TEXT_SHA256_V1');
    EXECUTE format('CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.%I FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event()', t);
    EXECUTE format('GRANT SELECT ON TABLE stir.%I TO stir_auditor', t);
    EXECUTE format('CREATE POLICY stir_auditor_cross_tenant_read ON stir.%I FOR SELECT TO stir_auditor USING (true)', t);
  END LOOP;
END $do_rls$;

-- The runtime credential: an objection's own lifecycle only; the answer is append-only.
GRANT SELECT, INSERT ON stir.reference_objection, stir.reference_objection_answer TO idax_app;
GRANT UPDATE (status, closed_at) ON stir.reference_objection TO idax_app;

-- The objector is told when their objection is answered.
ALTER TABLE stir.notification DROP CONSTRAINT notification_type_check;
ALTER TABLE stir.notification ADD CONSTRAINT notification_type_check CHECK (type IN
  ('OFFER_RECEIVED','COUNTEROFFER_RECEIVED','OFFER_ACCEPTED','OFFER_DECLINED',
   'SIGNATURE_NEEDED','COUNTERPARTY_SIGNED','TRADE_COMMITTED','TRADE_REJECTED',
   'OBLIGATION_UPDATED','AMENDMENT_PROPOSED','AMENDMENT_ACCEPTED','AMENDMENT_REJECTED',
   'CASE_OPENED','CASE_UPDATED','OBJECTION_ANSWERED'));
DO $$ DECLARE conname text; BEGIN
 SELECT c.conname INTO conname FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
  WHERE n.nspname='stir' AND t.relname='notification' AND c.contype='c' AND pg_get_constraintdef(c.oid) LIKE '%reference_type%';
 EXECUTE format('ALTER TABLE stir.notification DROP CONSTRAINT %I', conname);
END $$;
ALTER TABLE stir.notification ADD CONSTRAINT notification_reference_type_check CHECK (reference_type IN ('NEGOTIATION','AGREEMENT','REFERENCE'));
