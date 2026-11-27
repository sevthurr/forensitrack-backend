-- Migration: 006_archive_storage_bucket_setup.sql
-- Provision private evidence-archive bucket and enforce RESTRICTIVE RLS
-- blocking anon and authenticated client roles.
-- Do NOT execute automatically; review before applying to live Supabase.

-- 1. Provision private evidence-archive bucket (50 MB limit)
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'evidence-archive',
    'evidence-archive',
    FALSE,
    52428800,
    NULL
)
ON CONFLICT (id) DO UPDATE SET
    public = FALSE,
    file_size_limit = 52428800;

-- 2. Restrict direct client access for anon and authenticated
DROP POLICY IF EXISTS "Enforce private evidence-archive bucket isolation" ON storage.objects;

CREATE POLICY "Enforce private evidence-archive bucket isolation"
ON storage.objects
AS RESTRICTIVE
FOR ALL
TO anon, authenticated
USING (bucket_id IS DISTINCT FROM 'evidence-archive')
WITH CHECK (bucket_id IS DISTINCT FROM 'evidence-archive');
