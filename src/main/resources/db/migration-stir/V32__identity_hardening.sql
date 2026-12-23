-- Identity verification after its red team (stir-doc docs/security/kyc-red-team.md). Nothing is dropped or recalculated.

-- An erased person must stay erased. The tamper-evident chain (V18) keeps the digest of every version of a row; with the
-- rest of the row known, trying the few accounts of a community, or the few kinds of document, found the erased value.
-- A random salt in the row makes those digests unguessable, and it is erased with the person.
ALTER TABLE stir.identity_subject ADD COLUMN erasure_salt uuid DEFAULT gen_random_uuid();
ALTER TABLE stir.identity_verification ADD COLUMN erasure_salt uuid DEFAULT gen_random_uuid();
GRANT UPDATE (erasure_salt) ON stir.identity_subject, stir.identity_verification TO idax_app;

-- A subject never passes to another account: the link can only be cut.
CREATE FUNCTION stir.identity_subject_link() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.user_id IS NOT NULL AND NEW.user_id IS DISTINCT FROM OLD.user_id THEN RAISE EXCEPTION 'STIR_IDENTITY_SUBJECT_LINK'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER identity_subject_link BEFORE UPDATE ON stir.identity_subject FOR EACH ROW EXECUTE FUNCTION stir.identity_subject_link();

-- A revoked credential is still a genuine signature. It cannot be deleted while its subject has an account (retention, a year
-- after it ended at the earliest, aside), and a credential enters only at the moment it is issued: what was signed, just now.
CREATE FUNCTION stir.identity_credential_kept() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, stir AS $$
BEGIN
  IF OLD.expires_at > now() AND EXISTS (SELECT 1 FROM stir.identity_subject s WHERE s.id = OLD.subject_id AND s.user_id IS NOT NULL) THEN
    RAISE EXCEPTION 'STIR_IDENTITY_CREDENTIAL_KEPT';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER identity_credential_kept BEFORE DELETE ON stir.identity_credential FOR EACH ROW EXECUTE FUNCTION stir.identity_credential_kept();
CREATE FUNCTION stir.identity_credential_fresh() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, stir AS $$
DECLARE signed jsonb := NEW.canonical_json::jsonb;
BEGIN
  IF signed->>'credentialId' IS DISTINCT FROM NEW.id::text OR signed->>'subject' IS DISTINCT FROM NEW.subject_id::text
      OR (signed->>'issuedAt')::timestamptz IS DISTINCT FROM NEW.issued_at OR (signed->>'expiresAt')::timestamptz IS DISTINCT FROM NEW.expires_at
      OR EXISTS (SELECT 1 FROM stir.identity_verification v WHERE v.id = NEW.verification_id AND v.completed_at NOT BETWEEN NEW.issued_at - interval '5 minutes' AND NEW.issued_at + interval '5 minutes')
      OR EXISTS (SELECT 1 FROM stir.identity_audit_event a WHERE a.verification_id = NEW.verification_id AND a.action IN ('CREDENTIAL_ISSUED', 'CREDENTIAL_REVOKED')) THEN
    RAISE EXCEPTION 'STIR_IDENTITY_CREDENTIAL_NOT_FRESH';
  END IF;
  RETURN NEW;
END $$;
-- Named to run after identity_credential_guard: triggers fire in alphabetical order.
CREATE TRIGGER identity_credential_guard_fresh BEFORE INSERT ON stir.identity_credential FOR EACH ROW EXECUTE FUNCTION stir.identity_credential_fresh();

-- Nobody makes themselves a reviewer.
ALTER TABLE stir.identity_operator ADD CONSTRAINT identity_operator_not_self_named CHECK (role <> 'KYC_REVIEWER' OR added_by_user_id <> user_id) NOT VALID;

-- Evidence: only for a reviewer, not for any operator whose name is on the verification.
ALTER POLICY identity_evidence_tenant ON stir.identity_evidence
  USING (tenant_id = stir.identity_tenant() AND (stir.identity_scope('system') OR (stir.identity_scope('operator')
    AND EXISTS (SELECT 1 FROM stir.identity_operator o WHERE o.tenant_id = stir.identity_tenant() AND o.user_id::text = current_setting('app.user_id', true) AND o.role = 'KYC_REVIEWER' AND o.removed_at IS NULL)
    AND EXISTS (SELECT 1 FROM stir.identity_verification v WHERE v.id = verification_id AND v.status = 'PENDING_REVIEW' AND v.reviewer_user_id::text = current_setting('app.user_id', true)))))
  WITH CHECK (tenant_id = stir.identity_tenant() AND stir.identity_scope('system'));

-- Credentials are written by the pipeline alone.
ALTER POLICY identity_credential_tenant ON stir.identity_credential WITH CHECK (tenant_id = stir.identity_tenant() AND stir.identity_scope('system'));

-- The key of a picture can move to a new version of the wrapping key.
GRANT UPDATE (key_version) ON stir.identity_evidence TO idax_app;

-- An erased person's identity notices go too: their hours matched them to the records left behind. No other notice can be deleted.
GRANT DELETE ON stir.notification TO idax_app;
CREATE POLICY notification_delete_identity_only ON stir.notification AS RESTRICTIVE FOR DELETE TO idax_app USING (type = 'IDENTITY_UPDATED');
