-- Identity verification (IDENTITY_VERIFICATION.md, docs/adr/ADR-001-kyc-privacy-preserving-architecture.md).
--
-- A document and a selfie are processing material, never a record. These tables hold what remains:
-- opaque ids, an assurance level, minimal claims, a signed credential, risk signals and an audit trail
-- without personal data. No table has a column for an image, a name, a document number, a birth date or
-- text read from a document. While a verification is being processed its pictures exist only as
-- encrypted files outside the database and outside every backup; identity_evidence holds their wrapped
-- key, and erasing that key (PURGED) makes any leftover copy of the file unreadable.
--
-- Three scopes, set per transaction in app.identity_scope and enforced by RLS on top of the tenant:
--   (none)    a person sees only their own subject and what hangs from it;
--   operator  a person on STIR's own identity roster (identity_operator) sees the tenant's rows, and
--             evidence only while they are the reviewer who took that verification;
--   system    the verification pipeline and the retention job.
-- Platform administration (idax_admin) has no access at all here, unlike the rest of stir.*.

CREATE TABLE stir.identity_settings (
  tenant_id           uuid PRIMARY KEY,
  enabled             boolean NOT NULL DEFAULT false,
  -- false: every positive result waits for a human reviewer.
  automatic_approval  boolean NOT NULL DEFAULT false,
  provider            varchar(40) NOT NULL DEFAULT 'INTERNAL',
  updated_by_user_id  uuid NOT NULL,
  updated_at          timestamptz NOT NULL
);

CREATE TABLE stir.identity_provider_state (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL,
  provider            varchar(40) NOT NULL,
  status              varchar(16) NOT NULL CHECK (status IN ('ENABLED','DISABLED','COMPROMISED')),
  updated_by_user_id  uuid NOT NULL,
  updated_at          timestamptz NOT NULL,
  UNIQUE (tenant_id, provider)
);

-- Who operates identity verification. STIR's own roster, named by the community authority, never derived
-- from a platform role (same rule as case_reviewer).
CREATE TABLE stir.identity_operator (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL,
  user_id             uuid NOT NULL,
  role                varchar(20) NOT NULL CHECK (role IN ('KYC_REVIEWER','KYC_ADMIN','SECURITY_ADMIN')),
  added_by_user_id    uuid NOT NULL,
  added_at            timestamptz NOT NULL,
  removed_by_user_id  uuid,
  removed_at          timestamptz,
  CHECK ((removed_at IS NULL) = (removed_by_user_id IS NULL))
);
CREATE UNIQUE INDEX identity_operator_active ON stir.identity_operator (tenant_id, user_id, role) WHERE removed_at IS NULL;

-- The canonical internal identity: a random id. user_id is the only link to an account; erasure cuts it.
CREATE TABLE stir.identity_subject (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  user_id     uuid,
  status      varchar(12) NOT NULL CHECK (status IN ('ACTIVE','ERASED')),
  created_at  timestamptz NOT NULL,
  erased_at   timestamptz,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, user_id),
  CHECK ((status = 'ERASED') = (user_id IS NULL)),
  CHECK ((status = 'ERASED') = (erased_at IS NOT NULL))
);

CREATE TABLE stir.identity_verification (
  id                    uuid PRIMARY KEY,
  tenant_id             uuid NOT NULL,
  subject_id            uuid NOT NULL,
  provider              varchar(40) NOT NULL,
  provider_reference    varchar(100),
  method                varchar(24) NOT NULL CHECK (method IN ('DOCUMENT','DOCUMENT_SELFIE','EXTERNAL')),
  requested_assurance   varchar(3) NOT NULL CHECK (requested_assurance IN ('IA2','IA3','IA4')),
  declared_type         varchar(20) CHECK (declared_type IN ('PASSPORT','ID_CARD','RESIDENCE_PERMIT')),
  declared_country      char(2) CHECK (declared_country ~ '^[A-Z]{2}$'),
  status                varchar(16) NOT NULL CHECK (status IN ('COLLECTING','SUBMITTED','PROCESSING','PENDING_REVIEW','VERIFIED','REJECTED','FAILED','CANCELLED','EXPIRED')),
  -- The session: bound to this verification, short, single use. Only a digest of the nonce is kept.
  session_digest        char(64),
  session_expires_at    timestamptz NOT NULL,
  challenge             varchar(16) CHECK (challenge IN ('TURN_LEFT','TURN_RIGHT')),
  consent_version       varchar(20) NOT NULL,
  created_at            timestamptz NOT NULL,
  submitted_at          timestamptz,
  processing_at         timestamptz,
  attempts              integer NOT NULL DEFAULT 0,
  completed_at          timestamptz,
  -- What the person is told: a stable public code, never the internal signals.
  outcome_code          varchar(40),
  assurance_level       varchar(3) CHECK (assurance_level IN ('IA2','IA3','IA4')),
  document_type         varchar(20) CHECK (document_type IN ('PASSPORT','ID_CARD','RESIDENCE_PERMIT')),
  document_country      char(2) CHECK (document_country ~ '^[A-Z]{2}$'),
  claims_json           text,
  face_algorithm        varchar(60),
  face_model_version    varchar(60),
  face_threshold_version varchar(40),
  face_score            numeric(5,4),
  result_expires_at     timestamptz,
  result_digest         char(64),
  reviewer_user_id      uuid,
  review_taken_at       timestamptz,
  reviewed_at           timestamptz,
  review_reason         varchar(40),
  evidence_purged_at    timestamptz,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, subject_id) REFERENCES stir.identity_subject (tenant_id, id),
  CHECK ((status = 'VERIFIED') = (assurance_level IS NOT NULL)),
  CHECK (status IN ('COLLECTING','SUBMITTED','PROCESSING','PENDING_REVIEW') OR completed_at IS NOT NULL)
);
CREATE UNIQUE INDEX identity_verification_one_live ON stir.identity_verification (subject_id)
  WHERE status IN ('COLLECTING','SUBMITTED','PROCESSING','PENDING_REVIEW');
CREATE INDEX identity_verification_status ON stir.identity_verification (tenant_id, status, created_at);
CREATE INDEX identity_verification_subject ON stir.identity_verification (subject_id, created_at);

CREATE TABLE stir.identity_verification_step (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  verification_id  uuid NOT NULL,
  subject_id       uuid NOT NULL,
  step             varchar(24) NOT NULL CHECK (step IN ('SECURITY_VALIDATION','SANITIZATION','EXTRACTION','DOCUMENT_CHECKS','SELFIE_VALIDATION','FACE_MATCH','LIVENESS','FRAUD_SIGNALS','DECISION','MANUAL_REVIEW','CREDENTIAL','EVIDENCE_PURGE')),
  status           varchar(12) NOT NULL CHECK (status IN ('PASSED','FAILED','INCONCLUSIVE','SKIPPED','ERROR')),
  result_code      varchar(40),
  error_code       varchar(40),
  started_at       timestamptz NOT NULL,
  completed_at     timestamptz NOT NULL,
  FOREIGN KEY (tenant_id, verification_id) REFERENCES stir.identity_verification (tenant_id, id)
);
CREATE INDEX identity_verification_step_of ON stir.identity_verification_step (verification_id, started_at);

-- One upload, one picture, a few minutes, once.
CREATE TABLE stir.identity_upload_slot (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  verification_id  uuid NOT NULL,
  subject_id       uuid NOT NULL,
  kind             varchar(20) NOT NULL CHECK (kind IN ('DOCUMENT_FRONT','DOCUMENT_BACK','SELFIE','SELFIE_CHALLENGE')),
  token_digest     char(64) NOT NULL,
  expires_at       timestamptz NOT NULL,
  used_at          timestamptz,
  FOREIGN KEY (tenant_id, verification_id) REFERENCES stir.identity_verification (tenant_id, id)
);
CREATE INDEX identity_upload_slot_of ON stir.identity_upload_slot (verification_id);

-- The lifecycle of a picture, not the picture. content_mac (keyed) recognises the same file sent again.
CREATE TABLE stir.identity_evidence (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  verification_id  uuid NOT NULL,
  subject_id       uuid NOT NULL,
  kind             varchar(20) NOT NULL CHECK (kind IN ('DOCUMENT_FRONT','DOCUMENT_BACK','SELFIE','SELFIE_CHALLENGE')),
  status           varchar(16) NOT NULL CHECK (status IN ('UPLOADED','PROCESSING','VERIFIED','REJECTED','PURGE_PENDING','PURGED')),
  size_bytes       integer NOT NULL CHECK (size_bytes > 0),
  content_mac      char(64),
  mac_key_version  integer NOT NULL,
  wrapped_key      bytea,
  key_version      integer,
  created_at       timestamptz NOT NULL,
  retain_until     timestamptz NOT NULL,
  purged_at        timestamptz,
  FOREIGN KEY (tenant_id, verification_id) REFERENCES stir.identity_verification (tenant_id, id),
  -- Purged means the key is gone, not that a flag says so.
  CHECK ((status = 'PURGED') = (purged_at IS NOT NULL)),
  CHECK ((status = 'PURGED') = (wrapped_key IS NULL))
);
CREATE UNIQUE INDEX identity_evidence_one_per_kind ON stir.identity_evidence (verification_id, kind) WHERE status <> 'PURGED';
CREATE INDEX identity_evidence_due ON stir.identity_evidence (tenant_id, retain_until) WHERE status <> 'PURGED';
CREATE INDEX identity_evidence_mac ON stir.identity_evidence (tenant_id, content_mac);

-- Keyed, tenant-scoped fingerprints (HMAC-SHA256), only to notice the same document on two subjects.
CREATE TABLE stir.identity_document_fingerprint (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  subject_id           uuid NOT NULL,
  verification_id      uuid NOT NULL,
  kind                 varchar(20) NOT NULL CHECK (kind IN ('DOCUMENT','NATIONAL_ID')),
  mac                  char(64) NOT NULL,
  fingerprint_version  integer NOT NULL,
  created_at           timestamptz NOT NULL,
  retain_until         timestamptz,
  FOREIGN KEY (tenant_id, subject_id) REFERENCES stir.identity_subject (tenant_id, id),
  UNIQUE (tenant_id, subject_id, kind, fingerprint_version, mac)
);
CREATE INDEX identity_document_fingerprint_mac ON stir.identity_document_fingerprint (tenant_id, mac);

-- A signal is an observation for the decision engine or a reviewer; it decides nothing by itself.
CREATE TABLE stir.identity_risk_signal (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  subject_id       uuid NOT NULL,
  verification_id  uuid NOT NULL,
  code             varchar(32) NOT NULL,
  severity         varchar(12) NOT NULL CHECK (severity IN ('INFO','REVIEW','BLOCKING')),
  source           varchar(40) NOT NULL,
  created_at       timestamptz NOT NULL,
  FOREIGN KEY (tenant_id, verification_id) REFERENCES stir.identity_verification (tenant_id, id)
);
CREATE INDEX identity_risk_signal_of ON stir.identity_risk_signal (tenant_id, verification_id);
CREATE INDEX identity_risk_signal_code ON stir.identity_risk_signal (tenant_id, code, created_at);

CREATE TABLE stir.identity_credential (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  subject_id           uuid NOT NULL,
  verification_id      uuid NOT NULL,
  provider             varchar(40) NOT NULL,
  assurance_level      varchar(3) NOT NULL CHECK (assurance_level IN ('IA2','IA3','IA4')),
  canonical_json       text NOT NULL,
  digest_sha256        char(64) NOT NULL,
  signature            varchar(120) NOT NULL,
  signing_key_version  integer NOT NULL,
  credential_version   integer NOT NULL,
  issued_at            timestamptz NOT NULL,
  expires_at           timestamptz NOT NULL,
  status               varchar(12) NOT NULL CHECK (status IN ('ACTIVE','REVOKED','SUPERSEDED','EXPIRED')),
  ended_at             timestamptz,
  ended_by_user_id     uuid,
  end_reason           varchar(40),
  FOREIGN KEY (tenant_id, subject_id) REFERENCES stir.identity_subject (tenant_id, id),
  FOREIGN KEY (tenant_id, verification_id) REFERENCES stir.identity_verification (tenant_id, id),
  UNIQUE (verification_id),
  CHECK (expires_at > issued_at),
  CHECK ((status = 'ACTIVE') = (ended_at IS NULL))
);
CREATE UNIQUE INDEX identity_credential_one_active ON stir.identity_credential (subject_id) WHERE status = 'ACTIVE';
CREATE INDEX identity_credential_provider ON stir.identity_credential (tenant_id, provider, status);

-- Who did what to which opaque id. A person acting on their own verification is recorded as SUBJECT
-- without their user id, so erasing the subject's link leaves no other link behind.
CREATE TABLE stir.identity_audit_event (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  subject_id       uuid,
  verification_id  uuid,
  actor_role       varchar(20) NOT NULL CHECK (actor_role IN ('SUBJECT','COMMUNITY_AUTHORITY','KYC_REVIEWER','KYC_ADMIN','SECURITY_ADMIN','SYSTEM')),
  actor_user_id    uuid,
  action           varchar(40) NOT NULL,
  result           varchar(60) NOT NULL,
  correlation_id   varchar(80),
  created_at       timestamptz NOT NULL,
  CHECK ((actor_role IN ('SUBJECT','SYSTEM')) = (actor_user_id IS NULL))
);
CREATE INDEX identity_audit_event_when ON stir.identity_audit_event (tenant_id, created_at);
CREATE INDEX identity_audit_event_subject ON stir.identity_audit_event (tenant_id, subject_id, created_at);

-- Which operations ask for which assurance: community policy, append-only like the credit floor.
CREATE TABLE stir.identity_requirement_policy (
  id                     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL,
  community_id           uuid NOT NULL,
  version                integer NOT NULL CHECK (version >= 1),
  rules_json             text NOT NULL,
  explanation            varchar(2000) NOT NULL CHECK (btrim(explanation) <> ''),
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
CREATE TRIGGER immutable_history BEFORE UPDATE OR DELETE ON stir.identity_requirement_policy
  FOR EACH ROW EXECUTE FUNCTION stir.reject_reference_mutation();

-- ===== Rules the database keeps by itself =====

-- No assurance without a completed verification of the same subject, provider and level.
CREATE FUNCTION stir.identity_credential_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, stir AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM stir.identity_verification v WHERE v.id = NEW.verification_id AND v.tenant_id = NEW.tenant_id
      AND v.subject_id = NEW.subject_id AND v.provider = NEW.provider AND v.status = 'VERIFIED' AND v.assurance_level = NEW.assurance_level) THEN
    RAISE EXCEPTION 'STIR_IDENTITY_CREDENTIAL_WITHOUT_VERIFICATION';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER identity_credential_guard BEFORE INSERT ON stir.identity_credential FOR EACH ROW EXECUTE FUNCTION stir.identity_credential_guard();

-- An ended credential never comes back; a finished verification never changes its result.
CREATE FUNCTION stir.identity_no_revival() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_TABLE_NAME = 'identity_credential' AND OLD.status <> 'ACTIVE' THEN RAISE EXCEPTION 'STIR_IDENTITY_CREDENTIAL_ENDED'; END IF;
  IF TG_TABLE_NAME = 'identity_verification' AND to_jsonb(OLD)->>'completed_at' IS NOT NULL
      AND (to_jsonb(NEW)->>'status' <> to_jsonb(OLD)->>'status' OR to_jsonb(NEW)->>'assurance_level' IS DISTINCT FROM to_jsonb(OLD)->>'assurance_level') THEN
    RAISE EXCEPTION 'STIR_IDENTITY_VERIFICATION_FINISHED';
  END IF;
  IF TG_TABLE_NAME = 'identity_evidence' AND OLD.status = 'PURGED' THEN RAISE EXCEPTION 'STIR_IDENTITY_EVIDENCE_PURGED'; END IF;
  IF TG_TABLE_NAME = 'identity_subject' AND OLD.status = 'ERASED' THEN RAISE EXCEPTION 'STIR_IDENTITY_SUBJECT_ERASED'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER identity_no_revival BEFORE UPDATE ON stir.identity_credential FOR EACH ROW EXECUTE FUNCTION stir.identity_no_revival();
CREATE TRIGGER identity_no_revival BEFORE UPDATE ON stir.identity_verification FOR EACH ROW EXECUTE FUNCTION stir.identity_no_revival();
CREATE TRIGGER identity_no_revival BEFORE UPDATE ON stir.identity_evidence FOR EACH ROW EXECUTE FUNCTION stir.identity_no_revival();
CREATE TRIGGER identity_no_revival BEFORE UPDATE ON stir.identity_subject FOR EACH ROW EXECUTE FUNCTION stir.identity_no_revival();

-- The audit trail is append-only; the retention job may drop entries older than a year, nothing newer.
CREATE FUNCTION stir.identity_audit_retention_floor() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' OR OLD.created_at > now() - interval '365 days' THEN RAISE EXCEPTION 'STIR_IDENTITY_AUDIT_APPEND_ONLY'; END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER identity_audit_retention_floor BEFORE UPDATE OR DELETE ON stir.identity_audit_event FOR EACH ROW EXECUTE FUNCTION stir.identity_audit_retention_floor();

-- ===== Row level security =====
CREATE FUNCTION stir.identity_scope(p text) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog AS
  $$ SELECT current_setting('app.identity_scope', true) IS NOT DISTINCT FROM p $$;
CREATE FUNCTION stir.identity_tenant() RETURNS uuid LANGUAGE sql STABLE SET search_path = pg_catalog AS
  $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

DO $do_rls$
DECLARE
  t text;
  own text;
  operators text := 'stir.identity_scope(''operator'') AND EXISTS (SELECT 1 FROM stir.identity_operator o WHERE o.tenant_id = stir.identity_tenant() '
    || 'AND o.user_id::text = current_setting(''app.user_id'', true) AND o.removed_at IS NULL)';
BEGIN
  FOREACH t IN ARRAY ARRAY['identity_settings','identity_provider_state','identity_operator','identity_requirement_policy','identity_subject','identity_verification',
      'identity_verification_step','identity_upload_slot','identity_evidence','identity_document_fingerprint','identity_risk_signal','identity_credential','identity_audit_event'] LOOP
    EXECUTE format('ALTER TABLE stir.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE stir.%I FORCE ROW LEVEL SECURITY', t);
    own := CASE
      WHEN t IN ('identity_settings','identity_provider_state','identity_operator','identity_requirement_policy') THEN 'true'
      WHEN t = 'identity_subject' THEN 'user_id::text = current_setting(''app.user_id'', true) OR stir.identity_scope(''system'') OR (' || operators || ')'
      -- A person's own rows: whatever hangs from a subject they can see.
      WHEN t IN ('identity_verification','identity_credential') THEN
        'EXISTS (SELECT 1 FROM stir.identity_subject s WHERE s.id = subject_id) OR stir.identity_scope(''system'') OR (' || operators || ')'
      WHEN t IN ('identity_verification_step','identity_risk_signal','identity_audit_event') THEN
        'stir.identity_scope(''system'') OR (' || operators || ')'
      -- Evidence: the pipeline, or the one reviewer who holds this verification while it is under review.
      WHEN t = 'identity_evidence' THEN 'stir.identity_scope(''system'') OR (' || operators || ' AND EXISTS (SELECT 1 FROM stir.identity_verification v '
        || 'WHERE v.id = verification_id AND v.status = ''PENDING_REVIEW'' AND v.reviewer_user_id::text = current_setting(''app.user_id'', true)))'
      ELSE 'stir.identity_scope(''system'')'
    END;
    EXECUTE format('CREATE POLICY %I ON stir.%I FOR ALL TO idax_app USING (tenant_id = stir.identity_tenant() AND (%s)) WITH CHECK (tenant_id = stir.identity_tenant() AND (%s))',
      t || '_tenant', t, own, own);
    EXECUTE format('GRANT SELECT, INSERT ON stir.%I TO idax_app', t);
  END LOOP;

  -- Tamper-evident audit (V18). Left out: evidence and upload slots (minutes or days of life, wrapped keys) and
  -- fingerprints (no credential but the pipeline's may read them, not even the auditor's).
  FOREACH t IN ARRAY ARRAY['identity_settings','identity_provider_state','identity_operator','identity_requirement_policy','identity_subject','identity_verification',
      'identity_verification_step','identity_risk_signal','identity_credential','identity_audit_event'] LOOP
    INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, domain, pk_columns, coverage_status, justification, digest_profile_version)
      VALUES (format('stir.%I', t)::regclass::oid, 'stir', t, 'IDENTITY', ARRAY[CASE WHEN t = 'identity_settings' THEN 'tenant_id' ELSE 'id' END], 'COVERED',
        'Identity verification results and decisions, without personal data, per IDENTITY_VERIFICATION.md (V31).', 'PG17_JSONB_TEXT_SHA256_V1');
    EXECUTE format('CREATE TRIGGER audit_emit_mutation_event AFTER INSERT OR UPDATE OR DELETE ON stir.%I FOR EACH ROW EXECUTE FUNCTION stir_audit.emit_mutation_event()', t);
    EXECUTE format('GRANT SELECT ON TABLE stir.%I TO stir_auditor', t);
    EXECUTE format('CREATE POLICY stir_auditor_cross_tenant_read ON stir.%I FOR SELECT TO stir_auditor USING (true)', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['identity_upload_slot','identity_evidence','identity_document_fingerprint'] LOOP
    INSERT INTO stir_audit.coverage_registry (table_oid, schema_name, table_name, coverage_status, justification)
      VALUES (format('stir.%I', t)::regclass::oid, 'stir', t, 'EXCLUDED_JUSTIFIED',
        'Transient key material or keyed fingerprints that no other credential may read; every change is recorded in stir.identity_audit_event, which is covered (V31).');
  END LOOP;
END $do_rls$;

-- What the community asks for is public, also to a platform administrator reading how it is governed.
CREATE POLICY identity_requirement_policy_admin_read ON stir.identity_requirement_policy FOR SELECT TO idax_admin USING (tenant_id = stir.identity_tenant());
GRANT SELECT ON stir.identity_requirement_policy TO idax_admin;

GRANT UPDATE (enabled, automatic_approval, provider, updated_by_user_id, updated_at) ON stir.identity_settings TO idax_app;
GRANT UPDATE (status, updated_by_user_id, updated_at) ON stir.identity_provider_state TO idax_app;
GRANT UPDATE (removed_by_user_id, removed_at) ON stir.identity_operator TO idax_app;
GRANT UPDATE (user_id, status, erased_at) ON stir.identity_subject TO idax_app;
GRANT UPDATE (provider_reference, status, session_digest, submitted_at, processing_at, attempts, completed_at, outcome_code, assurance_level, document_type, document_country,
  declared_type, declared_country, claims_json, face_algorithm, face_model_version, face_threshold_version, face_score, result_expires_at, result_digest, reviewer_user_id,
  review_taken_at, reviewed_at, review_reason, evidence_purged_at) ON stir.identity_verification TO idax_app;
GRANT UPDATE (used_at) ON stir.identity_upload_slot TO idax_app;
GRANT UPDATE (status, content_mac, wrapped_key, retain_until, purged_at) ON stir.identity_evidence TO idax_app;
GRANT UPDATE (retain_until) ON stir.identity_document_fingerprint TO idax_app;
GRANT UPDATE (status, ended_at, ended_by_user_id, end_reason) ON stir.identity_credential TO idax_app;
GRANT DELETE ON stir.identity_upload_slot, stir.identity_evidence, stir.identity_document_fingerprint, stir.identity_credential, stir.identity_audit_event TO idax_app;

-- The retention job has to know which tenants exist here; it learns their ids and nothing else.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stir_identity_scheduler') THEN
    CREATE ROLE stir_identity_scheduler NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
  END IF;
END $$;
GRANT USAGE ON SCHEMA stir TO stir_identity_scheduler;
GRANT SELECT (tenant_id) ON stir.identity_settings TO stir_identity_scheduler;
CREATE POLICY identity_settings_scheduler ON stir.identity_settings FOR SELECT TO stir_identity_scheduler USING (true);
CREATE FUNCTION stir.identity_tenants() RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS
  $$ SELECT tenant_id FROM stir.identity_settings $$;
ALTER FUNCTION stir.identity_tenants() OWNER TO stir_identity_scheduler;
REVOKE EXECUTE ON FUNCTION stir.identity_tenants() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION stir.identity_tenants() TO idax_app;

-- The new ordinary proposal type, and the notification a person gets when their verification moves.
DO $$ DECLARE conname text; BEGIN
 SELECT c.conname INTO conname FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace
  WHERE n.nspname='stir' AND t.relname='ordinary_proposal' AND c.contype='c' AND pg_get_constraintdef(c.oid) LIKE '%proposal_type%';
 EXECUTE format('ALTER TABLE stir.ordinary_proposal DROP CONSTRAINT %I',conname);
END $$;
ALTER TABLE stir.ordinary_proposal ADD CONSTRAINT ordinary_proposal_proposal_type_check
 CHECK(proposal_type IN ('PUBLISH_REFERENCE','REFERENCE_POLICY_CHANGE','RETENTION_POLICY_CHANGE','COMMUNITY_SEED_PUBLICATION','CREDIT_FLOOR_POLICY_CHANGE',
   'COMMUNITY_CHARTER_CHANGE','ESSENTIAL_NEEDS_POLICY_CHANGE','IDENTITY_REQUIREMENT_CHANGE'));
ALTER TABLE stir.notification DROP CONSTRAINT notification_type_check;
ALTER TABLE stir.notification ADD CONSTRAINT notification_type_check CHECK (type IN
  ('OFFER_RECEIVED','COUNTEROFFER_RECEIVED','OFFER_ACCEPTED','OFFER_DECLINED',
   'SIGNATURE_NEEDED','COUNTERPARTY_SIGNED','TRADE_COMMITTED','TRADE_REJECTED',
   'OBLIGATION_UPDATED','AMENDMENT_PROPOSED','AMENDMENT_ACCEPTED','AMENDMENT_REJECTED',
   'CASE_OPENED','CASE_UPDATED','OBJECTION_ANSWERED','ESSENTIAL_CLAIM_DECIDED','IDENTITY_UPDATED'));
ALTER TABLE stir.notification DROP CONSTRAINT notification_reference_type_check;
ALTER TABLE stir.notification ADD CONSTRAINT notification_reference_type_check CHECK (reference_type IN ('NEGOTIATION','AGREEMENT','REFERENCE','LISTING','IDENTITY'));
