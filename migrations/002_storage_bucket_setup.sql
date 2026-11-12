-- Migration: 002_storage_bucket_setup.sql
-- Provision private evidence storage bucket and enforce RESTRICTIVE RLS.

-- 1. Provision private evidence bucket (50 MB limit)
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'evidence',
    'evidence',
    FALSE,
    52428800,
    NULL
)
ON CONFLICT (id) DO UPDATE SET
    public = FALSE,
    file_size_limit = 52428800;

-- 2. Restrict direct client access for anon and authenticated
DROP POLICY IF EXISTS "Enforce private evidence bucket isolation" ON storage.objects;

CREATE POLICY "Enforce private evidence bucket isolation"
ON storage.objects
AS RESTRICTIVE
FOR ALL
TO anon, authenticated
USING (bucket_id IS DISTINCT FROM 'evidence')
WITH CHECK (bucket_id IS DISTINCT FROM 'evidence');
