-- Migration: 003_user_invitation_onboarding.sql
-- Adds onboarding_status and lifecycle timestamps to public.profiles
-- to support single-use SMTP email invitations, password setup, and first-login activation.
-- Existing accounts are assigned 'completed' so their access is preserved,
-- and the permanent column default is then set to 'invited' for all new accounts.

BEGIN;

ALTER TABLE public.profiles
    ADD COLUMN IF NOT EXISTS onboarding_status TEXT NOT NULL DEFAULT 'completed',
    ADD COLUMN IF NOT EXISTS invited_at TIMESTAMP WITHOUT TIME ZONE NULL,
    ADD COLUMN IF NOT EXISTS password_set_at TIMESTAMP WITHOUT TIME ZONE NULL,
    ADD COLUMN IF NOT EXISTS onboarding_completed_at TIMESTAMP WITHOUT TIME ZONE NULL;

ALTER TABLE public.profiles
    ALTER COLUMN onboarding_status SET DEFAULT 'invited';

ALTER TABLE public.profiles
    DROP CONSTRAINT IF EXISTS profiles_onboarding_status_check;

ALTER TABLE public.profiles
    ADD CONSTRAINT profiles_onboarding_status_check
    CHECK (onboarding_status IN ('invited', 'password_set', 'completed'));

COMMIT;
