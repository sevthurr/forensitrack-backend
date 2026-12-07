-- Migration 011: Closed Case Archiving & Concurrency-Safe Case Numbering
-- 1. Adds nullable archived_at and archived_by metadata columns to public.cases
--    without introducing a 4th case status or modifying existing records.
-- 2. Enforces at the database level that only 'closed' cases can be archived.
-- 3. Adds a PostgreSQL sequence (public.case_number_seq) seeded above all
--    existing FT-YYYY-NNN case numbers so new case numbers never collide with
--    archived cases or concurrent requests.

BEGIN;

ALTER TABLE public.cases
    ADD COLUMN IF NOT EXISTS archived_at TIMESTAMP WITHOUT TIME ZONE NULL,
    ADD COLUMN IF NOT EXISTS archived_by UUID NULL REFERENCES public.profiles(id);

ALTER TABLE public.cases
    DROP CONSTRAINT IF EXISTS cases_archived_requires_closed_check;

ALTER TABLE public.cases
    ADD CONSTRAINT cases_archived_requires_closed_check
    CHECK (archived_at IS NULL OR status = 'closed');

CREATE INDEX IF NOT EXISTS idx_cases_archived_at
    ON public.cases (archived_at, created_at DESC);

-- Concurrency-safe sequence for auto-generated FT-YYYY-NNN case numbers
CREATE SEQUENCE IF NOT EXISTS public.case_number_seq
    AS BIGINT
    INCREMENT BY 1
    MINVALUE 1
    START WITH 1;

DO $$
DECLARE
    v_max_suffix BIGINT;
    v_case_count BIGINT;
    v_target BIGINT;
    v_seq_last BIGINT;
    v_seq_called BOOLEAN;
BEGIN
    SELECT
        COALESCE(MAX((regexp_match(case_number, '^FT-\d{4}-(\d+)$'))[1]::BIGINT), 0),
        COUNT(*)
    INTO v_max_suffix, v_case_count
    FROM public.cases;

    v_target := GREATEST(v_max_suffix, v_case_count);

    SELECT last_value, is_called
    INTO v_seq_last, v_seq_called
    FROM public.case_number_seq;

    -- Strictly monotonic initialization: never move an already-advanced sequence backward
    IF v_target >= 1 THEN
        IF NOT v_seq_called OR v_seq_last < v_target THEN
            PERFORM setval('public.case_number_seq', v_target, true);
        END IF;
    END IF;
END $$;

REVOKE ALL ON SEQUENCE public.case_number_seq FROM PUBLIC, anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.case_number_seq TO forensitrack_app;

COMMIT;
