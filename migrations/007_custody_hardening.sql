-- Migration: 007_custody_hardening.sql
-- Adds persisted INITIAL_CUSTODY support to public.custody_transfers,
-- append-only mutation guard trigger, and AFTER INSERT ON public.evidence
-- SECURITY DEFINER trigger public.record_initial_custody_on_insert().
-- Do NOT execute automatically; review before applying to live Supabase.

BEGIN;

-- 1. Extend public.custody_transfers for INITIAL_CUSTODY vs TRANSFER
ALTER TABLE public.custody_transfers
    ALTER COLUMN from_custodian DROP NOT NULL;

ALTER TABLE public.custody_transfers
    ADD COLUMN IF NOT EXISTS event_type TEXT NOT NULL DEFAULT 'TRANSFER';

ALTER TABLE public.custody_transfers
    DROP CONSTRAINT IF EXISTS custody_transfers_event_type_check;

ALTER TABLE public.custody_transfers
    ADD CONSTRAINT custody_transfers_event_type_check
    CHECK (event_type IN ('INITIAL_CUSTODY', 'TRANSFER'));

ALTER TABLE public.custody_transfers
    DROP CONSTRAINT IF EXISTS custody_transfers_custodian_consistency_check;

ALTER TABLE public.custody_transfers
    ADD CONSTRAINT custody_transfers_custodian_consistency_check
    CHECK (
        (event_type = 'INITIAL_CUSTODY' AND from_custodian IS NULL)
        OR
        (event_type = 'TRANSFER' AND from_custodian IS NOT NULL AND from_custodian <> to_custodian)
    );

CREATE UNIQUE INDEX IF NOT EXISTS idx_custody_transfers_one_initial_per_evidence
    ON public.custody_transfers (evidence_id)
    WHERE event_type = 'INITIAL_CUSTODY';

-- 2. Append-Only & Procedure-Only Guard Trigger on public.custody_transfers
CREATE OR REPLACE FUNCTION public.guard_custody_transfer_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Custody transfer records are strictly append-only and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' AND CURRENT_USER = 'forensitrack_app' THEN
        RAISE EXCEPTION 'Direct insertion into custody_transfers is prohibited. Custody records must be created via authorized SECURITY DEFINER procedures.';
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_custody_transfer_mutation() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_custody_transfer_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_custody_transfer_mutation() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS custody_transfer_guard ON public.custody_transfers;
CREATE TRIGGER custody_transfer_guard
BEFORE INSERT OR UPDATE OR DELETE ON public.custody_transfers
FOR EACH ROW EXECUTE FUNCTION public.guard_custody_transfer_mutation();

-- 3. Extend Audit Log Guard Trigger to protect INITIAL_CUSTODY_RECORDED
CREATE OR REPLACE FUNCTION public.guard_audit_log_entry()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' AND NEW.action IN (
        'CUSTODY_TRANSFER',
        'INITIAL_CUSTODY_RECORDED',
        'EVIDENCE_RECOVERED',
        'EVIDENCE_ARCHIVE_INITIALIZED'
    ) THEN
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

-- 4. SECURITY DEFINER AFTER INSERT Trigger: Record Initial Custody on Evidence Registration
DROP FUNCTION IF EXISTS public.record_initial_custody(UUID, UUID, TEXT);

CREATE OR REPLACE FUNCTION public.record_initial_custody_on_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_reg_role TEXT;
    v_reg_active BOOLEAN;
    v_coll_role TEXT;
    v_coll_active BOOLEAN;
    v_custody_id UUID;
    v_intake_at TIMESTAMP WITHOUT TIME ZONE;
    v_reason TEXT;
BEGIN
    -- Validate registering actor
    SELECT role, is_active INTO v_reg_role, v_reg_active
    FROM public.profiles WHERE id = NEW.registered_by;

    IF NOT FOUND OR v_reg_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Registering actor profile not found or inactive';
    END IF;

    IF v_reg_role = 'investigator' THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.case_assignments
            WHERE case_id = NEW.case_id AND investigator_id = NEW.registered_by
        ) THEN
            RAISE EXCEPTION 'Registering investigator is not assigned to this investigation case';
        END IF;
    ELSIF v_reg_role <> 'administrator' THEN
        RAISE EXCEPTION 'Registering actor has an invalid role: %', v_reg_role;
    END IF;

    IF NEW.current_custodian IS DISTINCT FROM NEW.collected_by THEN
        RAISE EXCEPTION 'Initial custody state mismatch: current_custodian must match collected_by';
    END IF;

    -- Validate collector eligibility
    SELECT role, is_active INTO v_coll_role, v_coll_active
    FROM public.profiles WHERE id = NEW.collected_by;

    IF NOT FOUND OR v_coll_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Collector profile not found or inactive';
    END IF;

    IF v_coll_role = 'investigator' THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.case_assignments
            WHERE case_id = NEW.case_id AND investigator_id = NEW.collected_by
        ) THEN
            RAISE EXCEPTION 'Collector investigator is not assigned to this investigation case';
        END IF;
    ELSIF v_coll_role <> 'administrator' THEN
        RAISE EXCEPTION 'Collector must have role administrator or investigator';
    END IF;

    -- Reject if custody history somehow already exists for this evidence_id
    IF EXISTS (
        SELECT 1 FROM public.custody_transfers
        WHERE evidence_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Initial custody record already exists or custody history already exists for this evidence item';
    END IF;

    v_intake_at := clock_timestamp();
    v_reason := CASE
        WHEN NEW.source_description IS NOT NULL AND trim(NEW.source_description) <> ''
        THEN 'Initial collection from ' || trim(NEW.source_description)
        ELSE 'Initial evidence collection and registration'
    END;

    INSERT INTO public.custody_transfers (
        evidence_id,
        event_type,
        from_custodian,
        to_custodian,
        transfer_reason,
        transferred_by,
        transferred_at
    )
    VALUES (
        NEW.id,
        'INITIAL_CUSTODY',
        NULL,
        NEW.collected_by,
        v_reason,
        NEW.registered_by,
        v_intake_at
    )
    RETURNING id INTO v_custody_id;

    INSERT INTO public.audit_logs (
        actor_id,
        action,
        entity_type,
        entity_id,
        details,
        created_at
    )
    VALUES (
        NEW.registered_by,
        'INITIAL_CUSTODY_RECORDED',
        'EVIDENCE',
        NEW.id,
        jsonb_build_object(
            'custody_record_id', v_custody_id,
            'evidence_number', NEW.evidence_number,
            'case_id', NEW.case_id,
            'initial_custodian_id', NEW.collected_by,
            'collector_id', NEW.collected_by,
            'registered_by', NEW.registered_by,
            'collected_at', to_char(NEW.collected_at, 'YYYY-MM-DD"T"HH24:MI:SS.US'),
            'intake_at', to_char(v_intake_at, 'YYYY-MM-DD"T"HH24:MI:SS.US')
        ),
        v_intake_at
    );

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.record_initial_custody_on_insert() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.record_initial_custody_on_insert() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.record_initial_custody_on_insert() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS evidence_initial_custody_trigger ON public.evidence;
CREATE TRIGGER evidence_initial_custody_trigger
AFTER INSERT ON public.evidence
FOR EACH ROW EXECUTE FUNCTION public.record_initial_custody_on_insert();

-- 5. Update transfer_evidence_custody to explicitly set event_type = 'TRANSFER'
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

    INSERT INTO public.custody_transfers (
        evidence_id,
        event_type,
        from_custodian,
        to_custodian,
        transfer_reason,
        transferred_by,
        transferred_at
    )
    VALUES (
        p_evidence_id,
        'TRANSFER',
        v_from_custodian,
        p_to_custodian,
        trim(p_transfer_reason),
        p_transferred_by,
        clock_timestamp()
    )
    RETURNING id INTO v_transfer_id;

    UPDATE public.evidence
    SET current_custodian = p_to_custodian
    WHERE id = p_evidence_id;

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

COMMIT;
