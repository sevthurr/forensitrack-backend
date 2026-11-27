-- Migration: 005_evidence_backup_recovery.sql
-- Adds protected backup reference (archive_storage_path), active recovered object reference
-- (active_storage_path), append-only evidence_recoveries history, and SECURITY DEFINER
-- procedures for controlled archive initialization and verified evidence recovery.
-- Do NOT execute automatically; review before applying to live Supabase.

BEGIN;

-- 1. Extend public.evidence without weakening original metadata immutability
ALTER TABLE public.evidence
    ADD COLUMN IF NOT EXISTS archive_storage_path TEXT UNIQUE NULL,
    ADD COLUMN IF NOT EXISTS active_storage_path TEXT NULL;

-- 2. Append-only Evidence Recoveries table
CREATE TABLE IF NOT EXISTS public.evidence_recoveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_id UUID NOT NULL REFERENCES public.evidence(id),
    recovery_method TEXT NOT NULL CHECK (recovery_method IN ('protected_backup', 'local_original')),
    recovery_reason TEXT NOT NULL,
    registered_sha256 TEXT NOT NULL,
    recovered_sha256 TEXT NOT NULL,
    previous_storage_path TEXT NOT NULL,
    new_storage_path TEXT NOT NULL,
    preserved_altered_path TEXT NULL,
    altered_sha256 TEXT NULL,
    previous_object_status TEXT NOT NULL CHECK (previous_object_status IN ('mismatched_preserved', 'missing', 'matched')),
    recovered_by UUID NOT NULL REFERENCES public.profiles(id),
    recovered_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_evidence_recoveries_evidence_id
    ON public.evidence_recoveries (evidence_id, recovered_at DESC);

-- 3. Update Evidence Immutability Trigger to protect archive_storage_path and active_storage_path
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
            RAISE EXCEPTION 'Evidence metadata, original file references, and cryptographic hashes are strictly immutable.';
        END IF;

        IF OLD.archive_storage_path IS NOT NULL AND OLD.archive_storage_path IS DISTINCT FROM NEW.archive_storage_path THEN
            RAISE EXCEPTION 'Archive storage path is immutable once initialized.';
        END IF;

        IF OLD.current_custodian IS NOT DISTINCT FROM NEW.current_custodian
           AND OLD.archive_storage_path IS NOT DISTINCT FROM NEW.archive_storage_path
           AND OLD.active_storage_path IS NOT DISTINCT FROM NEW.active_storage_path THEN
            RAISE EXCEPTION 'No authorized mutable custody or recovery field changed.';
        END IF;

        RETURN NEW;
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_evidence_mutation() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_evidence_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_evidence_mutation() TO postgres, service_role, forensitrack_app;

-- 4. Append-only guard for evidence_recoveries
CREATE OR REPLACE FUNCTION public.guard_evidence_recovery_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Evidence recovery records are strictly append-only and cannot be updated or deleted';
    END IF;
    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_evidence_recovery_mutation() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_evidence_recovery_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_evidence_recovery_mutation() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS evidence_recovery_guard ON public.evidence_recoveries;
CREATE TRIGGER evidence_recovery_guard
BEFORE UPDATE OR DELETE ON public.evidence_recoveries
FOR EACH ROW EXECUTE FUNCTION public.guard_evidence_recovery_mutation();

-- 4b. Extend Audit Log Append-Only Guard Trigger to protect recovery & archive audit events
-- while preserving CUSTODY_TRANSFER protection.
CREATE OR REPLACE FUNCTION public.guard_audit_log_entry()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' AND NEW.action IN ('CUSTODY_TRANSFER', 'EVIDENCE_RECOVERED', 'EVIDENCE_ARCHIVE_INITIALIZED') THEN
        IF CURRENT_USER = 'forensitrack_app' THEN
            RAISE EXCEPTION 'Direct insertion of % audit events is prohibited. Audit events must be generated through the authorized SECURITY DEFINER procedure.', NEW.action;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_audit_log_entry() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_audit_log_entry() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_audit_log_entry() TO postgres, service_role, forensitrack_app;

-- 5. SECURITY DEFINER procedure: Controlled Archive Initialization
CREATE OR REPLACE FUNCTION public.initialize_evidence_archive(
    p_evidence_id UUID,
    p_archive_storage_path TEXT,
    p_actor_id UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_existing_archive TEXT;
    v_actor_role TEXT;
    v_actor_active BOOLEAN;
    v_sha256 TEXT;
    v_ev_number TEXT;
    v_case_id UUID;
    v_archive_prefix TEXT;
BEGIN
    IF p_archive_storage_path IS NULL OR trim(p_archive_storage_path) = '' THEN
        RAISE EXCEPTION 'Archive storage path is required';
    END IF;

    SELECT role, is_active INTO v_actor_role, v_actor_active
    FROM public.profiles WHERE id = p_actor_id;

    IF NOT FOUND OR v_actor_active IS NOT TRUE OR v_actor_role <> 'administrator' THEN
        RAISE EXCEPTION 'Active administrator authorization required';
    END IF;

    SELECT archive_storage_path, sha256_hash, evidence_number, case_id
    INTO v_existing_archive, v_sha256, v_ev_number, v_case_id
    FROM public.evidence
    WHERE id = p_evidence_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence item not found';
    END IF;

    IF v_existing_archive IS NOT NULL THEN
        RAISE EXCEPTION 'Protected archive is already initialized for this evidence item';
    END IF;

    v_archive_prefix := 'cases/' || v_case_id::text || '/' || p_evidence_id::text || '_';
    IF position('..' in p_archive_storage_path) > 0
       OR left(p_archive_storage_path, length(v_archive_prefix)) <> v_archive_prefix
       OR length(p_archive_storage_path) <= length(v_archive_prefix) THEN
        RAISE EXCEPTION 'Malformed archive storage path: must follow cases/{case_id}/{evidence_id}_<filename>';
    END IF;

    UPDATE public.evidence
    SET archive_storage_path = p_archive_storage_path
    WHERE id = p_evidence_id;

    INSERT INTO public.audit_logs (actor_id, action, entity_type, entity_id, details, created_at)
    VALUES (
        p_actor_id,
        'EVIDENCE_ARCHIVE_INITIALIZED',
        'EVIDENCE',
        p_evidence_id,
        jsonb_build_object(
            'evidence_number', v_ev_number,
            'archive_storage_path', p_archive_storage_path,
            'registered_sha256', v_sha256
        ),
        clock_timestamp()
    );
END;
$$;

ALTER FUNCTION public.initialize_evidence_archive(UUID, TEXT, UUID) OWNER TO postgres;
REVOKE ALL ON FUNCTION public.initialize_evidence_archive(UUID, TEXT, UUID) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.initialize_evidence_archive(UUID, TEXT, UUID) TO postgres, service_role, forensitrack_app;

-- 6. SECURITY DEFINER procedure: Atomic Verified Evidence Recovery
CREATE OR REPLACE FUNCTION public.recover_evidence_object(
    p_recovery_id UUID,
    p_evidence_id UUID,
    p_recovery_method TEXT,
    p_recovery_reason TEXT,
    p_recovered_sha256 TEXT,
    p_previous_storage_path TEXT,
    p_new_storage_path TEXT,
    p_preserved_altered_path TEXT,
    p_altered_sha256 TEXT,
    p_previous_object_status TEXT,
    p_recovered_by UUID,
    p_new_archive_path TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor_role TEXT;
    v_actor_active BOOLEAN;
    v_registered_sha256 TEXT;
    v_existing_archive TEXT;
    v_active_storage_path TEXT;
    v_storage_path TEXT;
    v_current_active_path TEXT;
    v_case_id UUID;
    v_recovered_prefix TEXT;
    v_altered_prefix TEXT;
    v_archive_prefix TEXT;
BEGIN
    IF p_recovery_reason IS NULL OR trim(p_recovery_reason) = '' THEN
        RAISE EXCEPTION 'Recovery reason is required';
    END IF;

    IF p_recovery_method NOT IN ('protected_backup', 'local_original') THEN
        RAISE EXCEPTION 'Invalid recovery method: %', p_recovery_method;
    END IF;

    SELECT role, is_active INTO v_actor_role, v_actor_active
    FROM public.profiles WHERE id = p_recovered_by;

    IF NOT FOUND OR v_actor_active IS NOT TRUE OR v_actor_role <> 'administrator' THEN
        RAISE EXCEPTION 'Active administrator authorization required for recovery';
    END IF;

    SELECT sha256_hash, archive_storage_path, active_storage_path, storage_path, case_id
    INTO v_registered_sha256, v_existing_archive, v_active_storage_path, v_storage_path, v_case_id
    FROM public.evidence
    WHERE id = p_evidence_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Evidence item not found';
    END IF;

    v_current_active_path := COALESCE(v_active_storage_path, v_storage_path);

    IF p_previous_storage_path IS NULL OR trim(p_previous_storage_path) = ''
       OR p_previous_storage_path IS DISTINCT FROM v_current_active_path THEN
        RAISE EXCEPTION 'Previous storage path mismatch: specified path does not match current active evidence path';
    END IF;

    v_recovered_prefix := 'cases/' || v_case_id::text || '/recovered/' || p_evidence_id::text || '_' || p_recovery_id::text || '_';
    IF p_new_storage_path IS NULL OR trim(p_new_storage_path) = ''
       OR position('..' in p_new_storage_path) > 0
       OR left(p_new_storage_path, length(v_recovered_prefix)) <> v_recovered_prefix
       OR length(p_new_storage_path) <= length(v_recovered_prefix) THEN
        RAISE EXCEPTION 'Malformed recovered storage path: must follow cases/{case_id}/recovered/{evidence_id}_{recovery_id}_<filename>';
    END IF;

    IF p_new_storage_path IS NOT DISTINCT FROM v_current_active_path THEN
        RAISE EXCEPTION 'New active storage path must differ from previous active storage path';
    END IF;

    IF p_previous_object_status = 'mismatched_preserved' THEN
        v_altered_prefix := 'cases/' || v_case_id::text || '/altered/' || p_evidence_id::text || '_' || p_recovery_id::text || '_';
        IF p_preserved_altered_path IS NULL OR trim(p_preserved_altered_path) = ''
           OR p_altered_sha256 IS NULL OR trim(p_altered_sha256) = '' THEN
            RAISE EXCEPTION 'mismatched_preserved status requires both preserved_altered_path and altered_sha256';
        END IF;
        IF position('..' in p_preserved_altered_path) > 0
           OR left(p_preserved_altered_path, length(v_altered_prefix)) <> v_altered_prefix
           OR length(p_preserved_altered_path) <= length(v_altered_prefix) THEN
            RAISE EXCEPTION 'Malformed preserved altered path: must follow cases/{case_id}/altered/{evidence_id}_{recovery_id}_<filename>';
        END IF;
    ELSIF p_previous_object_status IN ('missing', 'matched') THEN
        IF p_preserved_altered_path IS NOT NULL OR p_altered_sha256 IS NOT NULL THEN
            RAISE EXCEPTION 'missing or matched status must not include preserved altered-copy metadata';
        END IF;
    ELSE
        RAISE EXCEPTION 'Invalid previous_object_status: %', p_previous_object_status;
    END IF;

    IF p_new_archive_path IS NOT NULL THEN
        v_archive_prefix := 'cases/' || v_case_id::text || '/' || p_evidence_id::text || '_';
        IF trim(p_new_archive_path) = ''
           OR position('..' in p_new_archive_path) > 0
           OR left(p_new_archive_path, length(v_archive_prefix)) <> v_archive_prefix
           OR length(p_new_archive_path) <= length(v_archive_prefix) THEN
            RAISE EXCEPTION 'Malformed archive storage path: must follow cases/{case_id}/{evidence_id}_<filename>';
        END IF;
    END IF;

    IF lower(p_recovered_sha256) <> lower(v_registered_sha256) THEN
        RAISE EXCEPTION 'Recovery candidate SHA-256 does not match immutable registered hash';
    END IF;

    INSERT INTO public.evidence_recoveries (
        id,
        evidence_id,
        recovery_method,
        recovery_reason,
        registered_sha256,
        recovered_sha256,
        previous_storage_path,
        new_storage_path,
        preserved_altered_path,
        altered_sha256,
        previous_object_status,
        recovered_by,
        recovered_at
    )
    VALUES (
        p_recovery_id,
        p_evidence_id,
        p_recovery_method,
        trim(p_recovery_reason),
        v_registered_sha256,
        lower(p_recovered_sha256),
        p_previous_storage_path,
        p_new_storage_path,
        p_preserved_altered_path,
        p_altered_sha256,
        p_previous_object_status,
        p_recovered_by,
        clock_timestamp()
    );

    UPDATE public.evidence
    SET active_storage_path = p_new_storage_path,
        archive_storage_path = COALESCE(archive_storage_path, p_new_archive_path)
    WHERE id = p_evidence_id;

    INSERT INTO public.audit_logs (actor_id, action, entity_type, entity_id, details, created_at)
    VALUES (
        p_recovered_by,
        'EVIDENCE_RECOVERED',
        'EVIDENCE',
        p_evidence_id,
        jsonb_build_object(
            'recovery_id', p_recovery_id,
            'case_id', v_case_id,
            'recovery_method', p_recovery_method,
            'reason', trim(p_recovery_reason),
            'registered_sha256', v_registered_sha256,
            'recovered_sha256', lower(p_recovered_sha256),
            'previous_storage_path', p_previous_storage_path,
            'new_storage_path', p_new_storage_path,
            'preserved_altered_path', p_preserved_altered_path,
            'altered_sha256', p_altered_sha256,
            'previous_object_status', p_previous_object_status,
            'outcome', 'RECOVERED'
        ),
        clock_timestamp()
    );

    RETURN p_recovery_id;
END;
$$;

ALTER FUNCTION public.recover_evidence_object(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, TEXT) OWNER TO postgres;
REVOKE ALL ON FUNCTION public.recover_evidence_object(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.recover_evidence_object(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, TEXT) TO postgres, service_role, forensitrack_app;

-- 7. Privileges & RLS for evidence_recoveries
REVOKE ALL ON TABLE public.evidence_recoveries FROM PUBLIC, anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.evidence_recoveries FROM forensitrack_app;
GRANT SELECT ON TABLE public.evidence_recoveries TO forensitrack_app;

ALTER TABLE public.evidence_recoveries ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensitrack_app_evidence_recoveries_select_policy ON public.evidence_recoveries;
CREATE POLICY forensitrack_app_evidence_recoveries_select_policy
ON public.evidence_recoveries FOR SELECT TO forensitrack_app USING (true);

COMMIT;
