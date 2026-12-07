-- Migration 010: Audit Log Archiving Metadata
-- Creates an append-only archive metadata table (public.audit_log_archives) so
-- administrators can mark historical audit records as archived without mutating,
-- deleting, or altering public.audit_logs or its SHA-256 hash chain.

CREATE TABLE IF NOT EXISTS public.audit_log_archives (
    audit_log_id UUID PRIMARY KEY REFERENCES public.audit_logs(id),
    archived_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    archived_by UUID NOT NULL REFERENCES public.profiles(id),
    cutoff_at TIMESTAMP WITHOUT TIME ZONE NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_archives_archived_at
    ON public.audit_log_archives (archived_at DESC);

-- Prevent any mutation of archive metadata records
CREATE OR REPLACE FUNCTION public.guard_audit_log_archive_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'audit_log_archives is append-only; % is prohibited.', TG_OP;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS audit_log_archive_guard ON public.audit_log_archives;
CREATE TRIGGER audit_log_archive_guard
BEFORE UPDATE OR DELETE ON public.audit_log_archives
FOR EACH ROW
EXECUTE FUNCTION public.guard_audit_log_archive_mutation();

-- Strict least-privilege grants & RLS matching Migrations 001-008
REVOKE ALL ON TABLE public.audit_log_archives FROM PUBLIC, anon, authenticated;
REVOKE UPDATE, DELETE ON TABLE public.audit_log_archives FROM forensitrack_app;
GRANT SELECT, INSERT ON TABLE public.audit_log_archives TO forensitrack_app;

ALTER TABLE public.audit_log_archives ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensitrack_app_audit_log_archives_select_policy ON public.audit_log_archives;
CREATE POLICY forensitrack_app_audit_log_archives_select_policy
ON public.audit_log_archives FOR SELECT
TO forensitrack_app
USING (true);

DROP POLICY IF EXISTS forensitrack_app_audit_log_archives_insert_policy ON public.audit_log_archives;
CREATE POLICY forensitrack_app_audit_log_archives_insert_policy
ON public.audit_log_archives FOR INSERT
TO forensitrack_app
WITH CHECK (true);
