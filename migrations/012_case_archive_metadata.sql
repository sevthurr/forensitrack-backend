-- Migration 012: Meaningful Case Archiving Metadata
-- Adds archive_reason and archive_integrity_summary to public.cases while
-- preserving Migrations 001-011, closed-case protections, and append-only audit logs.

BEGIN;

ALTER TABLE public.cases
    ADD COLUMN IF NOT EXISTS archive_reason TEXT NULL,
    ADD COLUMN IF NOT EXISTS archive_integrity_summary JSONB NULL;

ALTER TABLE public.cases
    DROP CONSTRAINT IF EXISTS cases_archive_reason_consistency_check;

ALTER TABLE public.cases
    ADD CONSTRAINT cases_archive_reason_consistency_check
    CHECK (archived_at IS NOT NULL OR (archive_reason IS NULL AND archive_integrity_summary IS NULL));

COMMIT;
