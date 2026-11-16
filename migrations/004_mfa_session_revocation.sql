-- Migration: 004_mfa_session_revocation.sql
-- Adds tokens_revoked_before to public.profiles so that an administrator-assisted
-- MFA reset immediately invalidates any previously issued AAL2 JWTs for that user.
-- Existing accounts default to NULL (no revocation).

BEGIN;

ALTER TABLE public.profiles
    ADD COLUMN IF NOT EXISTS tokens_revoked_before TIMESTAMP WITHOUT TIME ZONE NULL;

COMMIT;

