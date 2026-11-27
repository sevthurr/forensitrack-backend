-- Migration: 008_audit_log_integrity.sql
-- Adds tamper-evident SHA-256 hash chaining (sequence_number, prev_hash, entry_hash)
-- and server-enforced UTC timestamps to public.audit_logs without modifying legacy rows.
-- Do NOT execute automatically; review before applying to live Supabase.

BEGIN;

-- 1. Ensure pgcrypto is available (Supabase installs it in extensions; standard PG in public)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'extensions') THEN
        GRANT USAGE ON SCHEMA extensions TO forensitrack_app;
    END IF;
END
$$;

-- 2. Extend public.audit_logs with nullable hash-chain columns (legacy rows stay NULL)
ALTER TABLE public.audit_logs
    ADD COLUMN IF NOT EXISTS sequence_number BIGINT NULL,
    ADD COLUMN IF NOT EXISTS prev_hash TEXT NULL,
    ADD COLUMN IF NOT EXISTS entry_hash TEXT NULL;

ALTER TABLE public.audit_logs
    DROP CONSTRAINT IF EXISTS audit_logs_hash_chain_consistency_check;

ALTER TABLE public.audit_logs
    ADD CONSTRAINT audit_logs_hash_chain_consistency_check
    CHECK (
        (sequence_number IS NULL AND prev_hash IS NULL AND entry_hash IS NULL)
        OR
        (
            sequence_number IS NOT NULL
            AND sequence_number >= 1
            AND prev_hash IS NOT NULL
            AND prev_hash ~ '^[0-9a-f]{64}$'
            AND entry_hash IS NOT NULL
            AND entry_hash ~ '^[0-9a-f]{64}$'
        )
    );

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_logs_sequence_number
    ON public.audit_logs (sequence_number)
    WHERE sequence_number IS NOT NULL;

-- 2b. Protected Audit Chain Metadata (records exact pre-Migration 008 legacy baseline)
CREATE TABLE IF NOT EXISTS public.audit_chain_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    hash_version TEXT NOT NULL DEFAULT 'sha256-v1',
    legacy_unchained_baseline BIGINT NOT NULL CHECK (legacy_unchained_baseline >= 0),
    initialized_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC')
);

INSERT INTO public.audit_chain_metadata (id, hash_version, legacy_unchained_baseline, initialized_at)
SELECT
    1,
    'sha256-v1',
    COUNT(*),
    (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.audit_logs
WHERE sequence_number IS NULL AND prev_hash IS NULL AND entry_hash IS NULL
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION public.guard_audit_chain_metadata_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Audit chain metadata is immutable and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' AND CURRENT_USER = 'forensitrack_app' THEN
        RAISE EXCEPTION 'Direct insertion into audit_chain_metadata is prohibited';
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.guard_audit_chain_metadata_mutation() OWNER TO postgres;
REVOKE ALL ON FUNCTION public.guard_audit_chain_metadata_mutation() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.guard_audit_chain_metadata_mutation() TO postgres, service_role, forensitrack_app;

DROP TRIGGER IF EXISTS audit_chain_metadata_guard ON public.audit_chain_metadata;
CREATE TRIGGER audit_chain_metadata_guard
BEFORE INSERT OR UPDATE OR DELETE ON public.audit_chain_metadata
FOR EACH ROW EXECUTE FUNCTION public.guard_audit_chain_metadata_mutation();

REVOKE ALL ON TABLE public.audit_chain_metadata FROM PUBLIC, anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.audit_chain_metadata FROM forensitrack_app;
GRANT SELECT ON TABLE public.audit_chain_metadata TO forensitrack_app;

ALTER TABLE public.audit_chain_metadata ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS forensitrack_app_audit_chain_metadata_select_policy ON public.audit_chain_metadata;
CREATE POLICY forensitrack_app_audit_chain_metadata_select_policy
ON public.audit_chain_metadata FOR SELECT TO forensitrack_app USING (true);

-- 3. Deterministic JSONB Canonicalizer (matches Python json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False))
CREATE OR REPLACE FUNCTION public.canonical_jsonb(val JSONB)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = public, pg_temp
AS $$
DECLARE
    v_type TEXT;
    v_result TEXT;
BEGIN
    IF val IS NULL THEN
        RETURN 'null';
    END IF;

    v_type := jsonb_typeof(val);

    IF v_type = 'object' THEN
        SELECT '{' || COALESCE(
            string_agg(to_json(k)::text || ':' || public.canonical_jsonb(v), ',' ORDER BY k COLLATE "C"),
            ''
        ) || '}'
        INTO v_result
        FROM jsonb_each(val) AS t(k, v);
        RETURN v_result;
    ELSIF v_type = 'array' THEN
        SELECT '[' || COALESCE(
            string_agg(public.canonical_jsonb(elem), ',' ORDER BY ord),
            ''
        ) || ']'
        INTO v_result
        FROM jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord);
        RETURN v_result;
    ELSE
        RETURN val::text;
    END IF;
END;
$$;

ALTER FUNCTION public.canonical_jsonb(JSONB) OWNER TO postgres;
REVOKE ALL ON FUNCTION public.canonical_jsonb(JSONB) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.canonical_jsonb(JSONB) TO postgres, service_role, forensitrack_app;

-- 4. Update Audit Log Guard Trigger: Append-Only + Privileged Action Protection + SHA-256 Hash Chaining
CREATE OR REPLACE FUNCTION public.guard_audit_log_entry()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
    v_last_seq BIGINT;
    v_last_hash TEXT;
    v_next_seq BIGINT;
    v_prev_hash TEXT;
    v_payload TEXT;
BEGIN
    IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be updated or deleted';
    END IF;

    IF TG_OP = 'INSERT' THEN
        -- Preserve restrictions on privileged custody and recovery audit events
        IF NEW.action IN (
            'CUSTODY_TRANSFER',
            'INITIAL_CUSTODY_RECORDED',
            'EVIDENCE_RECOVERED',
            'EVIDENCE_ARCHIVE_INITIALIZED'
        ) THEN
            IF CURRENT_USER = 'forensitrack_app' THEN
                RAISE EXCEPTION 'Direct insertion of % audit events is prohibited. Audit events must be generated through the authorized SECURITY DEFINER procedure.', NEW.action;
            END IF;
        END IF;

        -- Prevent application-role callers from injecting sequence numbers or hashes
        IF CURRENT_USER = 'forensitrack_app' AND (
            NEW.sequence_number IS NOT NULL
            OR NEW.prev_hash IS NOT NULL
            OR NEW.entry_hash IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'Direct specification of audit hash-chain fields (sequence_number, prev_hash, entry_hash) is prohibited.';
        END IF;

        -- Serialize concurrent audit inserts at transaction scope FIRST so timestamps and sequences share one order
        PERFORM pg_advisory_xact_lock(hashtext('public.audit_logs.hash_chain'));

        -- Enforce server-generated ID, normalized JSONB details, and monotonic UTC timestamp AFTER lock acquisition
        NEW.id := COALESCE(NEW.id, gen_random_uuid());
        NEW.details := COALESCE(NEW.details, '{}'::jsonb);
        NEW.created_at := (clock_timestamp() AT TIME ZONE 'UTC');

        SELECT sequence_number, entry_hash
        INTO v_last_seq, v_last_hash
        FROM public.audit_logs
        WHERE sequence_number IS NOT NULL
        ORDER BY sequence_number DESC
        LIMIT 1;

        IF NOT FOUND THEN
            v_next_seq := 1;
            v_prev_hash := repeat('0', 64);
        ELSE
            v_next_seq := v_last_seq + 1;
            v_prev_hash := v_last_hash;
        END IF;

        -- Deterministic versioned payload (sha256-v1)
        v_payload := 'v1|'
            || v_next_seq::text || '|'
            || v_prev_hash || '|'
            || lower(NEW.id::text) || '|'
            || COALESCE(lower(NEW.actor_id::text), '') || '|'
            || NEW.action || '|'
            || NEW.entity_type || '|'
            || COALESCE(lower(NEW.entity_id::text), '') || '|'
            || to_char(NEW.created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US') || '|'
            || public.canonical_jsonb(NEW.details);

        NEW.sequence_number := v_next_seq;
        NEW.prev_hash := v_prev_hash;
        NEW.entry_hash := encode(digest(convert_to(v_payload, 'UTF8'), 'sha256'), 'hex');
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

COMMIT;
