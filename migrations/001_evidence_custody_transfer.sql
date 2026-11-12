-- Migration: 001_evidence_custody_transfer.sql
-- Evidence custody transfer procedure, immutability triggers, and application role permissions.

-- 1. Application Role Provisioning
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'forensitrack_app') THEN
        CREATE ROLE forensitrack_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO forensitrack_app;

-- 2. Evidence Immutability Trigger
CREATE OR REPLACE FUNCTION public.guard_evidence_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Evidence records are strictly immutable and cannot be deleted';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF OLD.id IS DISTINCT FROM NEW.id OR
           OLD.evidence_number IS DISTINCT FROM NEW.evidence_number OR
           OLD.case_id IS DISTINCT FROM NEW.case_id OR
           OLD.original_filename IS DISTINCT FROM NEW.original_filename OR
           OLD.file_type IS DISTINCT FROM NEW.file_type OR
           OLD.file_size IS DISTINCT FROM NEW.file_size OR
           OLD.storage_path IS DISTINCT FROM NEW.storage_path OR
           OLD.sha256_hash IS DISTINCT FROM NEW.sha256_hash OR
           OLD.source_description IS DISTINCT FROM NEW.source_description OR
           OLD.collected_by IS DISTINCT FROM NEW.collected_by OR
           OLD.collected_at IS DISTINCT FROM NEW.collected_at OR
           OLD.registered_by IS DISTINCT FROM NEW.registered_by OR
           OLD.created_at IS DISTINCT FROM NEW.created_at THEN
            RAISE EXCEPTION 'Evidence metadata, original file references, and cryptographic hashes are strictly immutable. Only current_custodian may be updated via authorized custody transfer.';
        END IF;

        IF OLD.current_custodian IS NOT DISTINCT FROM NEW.current_custodian THEN
            RAISE EXCEPTION 'New custodian must be different from current custodian';
        END IF;

        RETURN NEW;
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_evidence_mutation() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_evidence_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_evidence_mutation() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS evidence_update_guard ON public.evidence;
CREATE TRIGGER evidence_update_guard
BEFORE UPDATE OR DELETE ON public.evidence
FOR EACH ROW EXECUTE FUNCTION public.guard_evidence_mutation();

-- 3. Audit Log Append-Only Guard Trigger
CREATE OR REPLACE FUNCTION public.guard_audit_log_entry()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' AND NEW.action = 'CUSTODY_TRANSFER' THEN
        IF CURRENT_USER = 'forensitrack_app' THEN
            RAISE EXCEPTION 'Direct insertion of CUSTODY_TRANSFER audit events is prohibited. Custody transfer audit logs must be generated exclusively via public.transfer_evidence_custody(...)';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_audit_log_entry() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_audit_log_entry() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_audit_log_entry() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS audit_log_guard ON public.audit_logs;
CREATE TRIGGER audit_log_guard
BEFORE INSERT OR UPDATE OR DELETE ON public.audit_logs
FOR EACH ROW EXECUTE FUNCTION public.guard_audit_log_entry();

-- 4. Atomic Custody Transfer Procedure
CREATE OR REPLACE FUNCTION public.transfer_evidence_custody(
    p_evidence_id UUID,
    p_to_custodian UUID,
    p_transfer_reason TEXT,
    p_transferred_by UUID,
    p_expected_from_custodian UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_from_custodian UUID;
    v_case_id UUID;
    v_transfer_id UUID;
    v_to_role TEXT;
    v_to_active BOOLEAN;
    v_actor_role TEXT;
    v_actor_active BOOLEAN;
BEGIN
    IF p_transfer_reason IS NULL OR trim(p_transfer_reason) = '' THEN
        RAISE EXCEPTION 'Transfer reason is required';
    END IF;

    -- Row-lock evidence record
    SELECT current_custodian, case_id
    INTO v_from_custodian, v_case_id
    FROM public.evidence
    WHERE id = p_evidence_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence item not found';
    END IF;

    IF p_expected_from_custodian IS NOT NULL AND v_from_custodian IS DISTINCT FROM p_expected_from_custodian THEN
        RAISE EXCEPTION 'Custodian mismatch: specified previous custodian does not match current evidence custodian';
    END IF;

    IF v_from_custodian IS NOT DISTINCT FROM p_to_custodian THEN
        RAISE EXCEPTION 'New custodian must be different from current custodian';
    END IF;

    -- Validate actor status and role
    SELECT role, is_active
    INTO v_actor_role, v_actor_active
    FROM public.profiles
    WHERE id = p_transferred_by;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Transferring actor profile not found';
    END IF;

    IF v_actor_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Transferring actor account is inactive or deactivated';
    END IF;

    IF v_actor_role = 'administrator' THEN
        NULL;
    ELSIF v_actor_role = 'investigator' THEN
        IF p_transferred_by IS DISTINCT FROM v_from_custodian THEN
            RAISE EXCEPTION 'Investigator actor is not the current custodian of this evidence';
        END IF;

        IF NOT EXISTS (
            SELECT 1 FROM public.case_assignments
            WHERE case_id = v_case_id AND investigator_id = p_transferred_by
        ) THEN
            RAISE EXCEPTION 'Investigator actor is not assigned to this investigation case';
        END IF;
    ELSE
        RAISE EXCEPTION 'Actor has an invalid or unrecognized role: %', v_actor_role;
    END IF;

    -- Validate target custodian
    SELECT role, is_active
    INTO v_to_role, v_to_active
    FROM public.profiles
    WHERE id = p_to_custodian;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Target custodian profile not found';
    END IF;

    IF v_to_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Target custodian account is inactive or deactivated';
    END IF;

    IF v_to_role = 'investigator' THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.case_assignments
            WHERE case_id = v_case_id AND investigator_id = p_to_custodian
        ) THEN
            RAISE EXCEPTION 'Target investigator is not assigned to this investigation case';
        END IF;
    ELSIF v_to_role <> 'administrator' THEN
        RAISE EXCEPTION 'Target custodian must have role administrator or investigator';
    END IF;

    -- Create custody transfer record
    INSERT INTO public.custody_transfers (
        evidence_id,
        from_custodian,
        to_custodian,
        transfer_reason,
        transferred_by,
        transferred_at
    )
    VALUES (
        p_evidence_id,
        v_from_custodian,
        p_to_custodian,
        trim(p_transfer_reason),
        p_transferred_by,
        clock_timestamp()
    )
    RETURNING id INTO v_transfer_id;

    -- Update current evidence custodian
    UPDATE public.evidence
    SET current_custodian = p_to_custodian
    WHERE id = p_evidence_id;

    -- Insert custody transfer audit event
    INSERT INTO public.audit_logs (
        actor_id,
        action,
        entity_type,
        entity_id,
        details,
        created_at
    )
    VALUES (
        p_transferred_by,
        'CUSTODY_TRANSFER',
        'EVIDENCE',
        p_evidence_id,
        jsonb_build_object(
            'transfer_id', v_transfer_id,
            'from_custodian', v_from_custodian,
            'to_custodian', p_to_custodian,
            'reason', trim(p_transfer_reason)
        ),
        clock_timestamp()
    );

    RETURN v_transfer_id;
END;
$$;

ALTER FUNCTION public.transfer_evidence_custody(UUID, UUID, TEXT, UUID, UUID) OWNER TO postgres;
REVOKE ALL ON FUNCTION public.transfer_evidence_custody(UUID, UUID, TEXT, UUID, UUID) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.transfer_evidence_custody(UUID, UUID, TEXT, UUID, UUID) TO postgres, service_role, forensitrack_app;

-- 5. Granular Table Privileges
REVOKE ALL ON TABLE public.evidence FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.custody_transfers FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.verification_history FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.cases FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.case_assignments FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.case_notes FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.profiles FROM PUBLIC, anon, authenticated;

-- evidence: SELECT and INSERT only
REVOKE UPDATE, DELETE ON TABLE public.evidence FROM forensitrack_app;
GRANT SELECT, INSERT ON TABLE public.evidence TO forensitrack_app;

-- custody_transfers: SELECT only (mutations restricted to transfer_evidence_custody)
REVOKE INSERT, UPDATE, DELETE ON TABLE public.custody_transfers FROM forensitrack_app;
GRANT SELECT ON TABLE public.custody_transfers TO forensitrack_app;

-- audit_logs: SELECT and INSERT only
REVOKE UPDATE, DELETE ON TABLE public.audit_logs FROM forensitrack_app;
GRANT SELECT, INSERT ON TABLE public.audit_logs TO forensitrack_app;

-- verification_history: SELECT and INSERT only
REVOKE UPDATE, DELETE ON TABLE public.verification_history FROM forensitrack_app;
GRANT SELECT, INSERT ON TABLE public.verification_history TO forensitrack_app;

-- cases: SELECT, INSERT, UPDATE
REVOKE DELETE ON TABLE public.cases FROM forensitrack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.cases TO forensitrack_app;

-- case_assignments: SELECT, INSERT, DELETE
REVOKE UPDATE ON TABLE public.case_assignments FROM forensitrack_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.case_assignments TO forensitrack_app;

-- case_notes: SELECT and INSERT only
REVOKE UPDATE, DELETE ON TABLE public.case_notes FROM forensitrack_app;
GRANT SELECT, INSERT ON TABLE public.case_notes TO forensitrack_app;

-- profiles: SELECT, INSERT, UPDATE
REVOKE DELETE ON TABLE public.profiles FROM forensitrack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.profiles TO forensitrack_app;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO forensitrack_app;

-- 6. Row Level Security (RLS) Policies
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.case_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.case_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.custody_transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.verification_history ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensitrack_app_profiles_policy ON public.profiles;
DROP POLICY IF EXISTS forensitrack_app_cases_policy ON public.cases;
DROP POLICY IF EXISTS forensitrack_app_case_assignments_policy ON public.case_assignments;
DROP POLICY IF EXISTS forensitrack_app_case_notes_policy ON public.case_notes;
DROP POLICY IF EXISTS forensitrack_app_evidence_select_policy ON public.evidence;
DROP POLICY IF EXISTS forensitrack_app_evidence_insert_policy ON public.evidence;
DROP POLICY IF EXISTS forensitrack_app_custody_transfers_select_policy ON public.custody_transfers;
DROP POLICY IF EXISTS forensitrack_app_audit_logs_select_policy ON public.audit_logs;
DROP POLICY IF EXISTS forensitrack_app_audit_logs_insert_policy ON public.audit_logs;
DROP POLICY IF EXISTS forensitrack_app_verification_history_select_policy ON public.verification_history;
DROP POLICY IF EXISTS forensitrack_app_verification_history_insert_policy ON public.verification_history;

CREATE POLICY forensitrack_app_profiles_policy
ON public.profiles FOR ALL TO forensitrack_app USING (true) WITH CHECK (true);

CREATE POLICY forensitrack_app_cases_policy
ON public.cases FOR ALL TO forensitrack_app USING (true) WITH CHECK (true);

CREATE POLICY forensitrack_app_case_assignments_policy
ON public.case_assignments FOR ALL TO forensitrack_app USING (true) WITH CHECK (true);

CREATE POLICY forensitrack_app_case_notes_policy
ON public.case_notes FOR ALL TO forensitrack_app USING (true) WITH CHECK (true);

CREATE POLICY forensitrack_app_evidence_select_policy
ON public.evidence FOR SELECT TO forensitrack_app USING (true);

CREATE POLICY forensitrack_app_evidence_insert_policy
ON public.evidence FOR INSERT TO forensitrack_app WITH CHECK (true);

CREATE POLICY forensitrack_app_custody_transfers_select_policy
ON public.custody_transfers FOR SELECT TO forensitrack_app USING (true);

CREATE POLICY forensitrack_app_audit_logs_select_policy
ON public.audit_logs FOR SELECT TO forensitrack_app USING (true);

CREATE POLICY forensitrack_app_audit_logs_insert_policy
ON public.audit_logs FOR INSERT TO forensitrack_app WITH CHECK (true);

CREATE POLICY forensitrack_app_verification_history_select_policy
ON public.verification_history FOR SELECT TO forensitrack_app USING (true);

CREATE POLICY forensitrack_app_verification_history_insert_policy
ON public.verification_history FOR INSERT TO forensitrack_app WITH CHECK (true);
