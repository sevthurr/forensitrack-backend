
-- Migration: 009_separate_collector_and_initial_custodian.sql
-- Simplified evidence registration with a single Collector field.
--
-- Rules:
-- 1. Collector may be any active Administrator or Investigator,
--    regardless of case assignment.
-- 2. Registering user must be an active Administrator or
--    an Investigator assigned to the case.
-- 3. Registering user ALWAYS becomes the Initial Custodian.
-- 4. Initial custody is recorded in the immutable custody history.
-- 5. Existing evidence and custody records remain unchanged.

BEGIN;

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
    -- 1. Validate registering user
    SELECT role, is_active
    INTO v_reg_role, v_reg_active
    FROM public.profiles
    WHERE id = NEW.registered_by;

    IF NOT FOUND OR v_reg_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Registering actor profile not found or inactive';
    END IF;

    IF v_reg_role = 'investigator' THEN
        IF NOT EXISTS (
            SELECT 1
            FROM public.case_assignments
            WHERE case_id = NEW.case_id
              AND investigator_id = NEW.registered_by
        ) THEN
            RAISE EXCEPTION 'Registering investigator is not assigned to this investigation case';
        END IF;

    ELSIF v_reg_role <> 'administrator' THEN
        RAISE EXCEPTION 'Registering actor has an invalid role: %', v_reg_role;
    END IF;

    -- 2. Validate Collector
    -- Collector does not need to be assigned to the case.
    SELECT role, is_active
    INTO v_coll_role, v_coll_active
    FROM public.profiles
    WHERE id = NEW.collected_by;

    IF NOT FOUND OR v_coll_active IS NOT TRUE THEN
        RAISE EXCEPTION 'Collector profile not found or inactive';
    END IF;

    IF v_coll_role NOT IN ('administrator', 'investigator') THEN
        RAISE EXCEPTION 'Collector must have role administrator or investigator';
    END IF;

    -- 3. Registering user must be the Initial Custodian
    IF NEW.current_custodian IS DISTINCT FROM NEW.registered_by THEN
        RAISE EXCEPTION 'Initial custody state mismatch: current_custodian must match registered_by';
    END IF;

    -- 4. Prevent duplicate initial custody records
    IF EXISTS (
        SELECT 1
        FROM public.custody_transfers
        WHERE evidence_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'Initial custody record already exists or custody history already exists for this evidence item';
    END IF;

    -- 5. Record initial evidence intake
    v_intake_at := clock_timestamp();
    v_reason := 'Initial evidence intake and registration';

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
        NEW.registered_by,
        v_reason,
        NEW.registered_by,
        v_intake_at
    )
    RETURNING id INTO v_custody_id;

    -- 6. Record initial custody in append-only audit logs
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
            'initial_custodian_id', NEW.registered_by,
            'collector_id', NEW.collected_by,
            'registered_by', NEW.registered_by,
            'collected_at', to_char(
                NEW.collected_at,
                'YYYY-MM-DD"T"HH24:MI:SS.US'
            ),
            'intake_at', to_char(
                v_intake_at,
                'YYYY-MM-DD"T"HH24:MI:SS.US'
            )
        ),
        v_intake_at
    );

    RETURN NEW;
END;
$$;

-- 7. Preserve existing function ownership and privileges
ALTER FUNCTION public.record_initial_custody_on_insert()
OWNER TO postgres;

REVOKE ALL ON FUNCTION public.record_initial_custody_on_insert()
FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.record_initial_custody_on_insert()
TO postgres, service_role, forensitrack_app;

COMMIT;
