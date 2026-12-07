-- Migration 014: Per-Entity & Per-Tab Notification Cursors
-- Tracks read timestamps per (user_id, entity_type, entity_id, sub_key) so
-- Case/Evidence table rows and CaseDetail tabs display accurate unread dots.

BEGIN;

CREATE TABLE IF NOT EXISTS public.user_entity_notification_cursors (
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('case', 'evidence')),
    entity_id UUID NOT NULL,
    sub_key TEXT NOT NULL CHECK (sub_key IN ('overview', 'evidence', 'custody', 'notes')),
    last_read_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    PRIMARY KEY (user_id, entity_type, entity_id, sub_key)
);

-- Seed initial cursors ONLY for authorized users:
-- 1) Administrators: all existing cases and evidence
INSERT INTO public.user_entity_notification_cursors (user_id, entity_type, entity_id, sub_key, last_read_at)
SELECT p.id, 'case', c.id, t.sub_key, (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.profiles AS p
CROSS JOIN public.cases AS c
CROSS JOIN (VALUES ('overview'), ('evidence'), ('custody'), ('notes')) AS t(sub_key)
WHERE p.role = 'administrator'
ON CONFLICT (user_id, entity_type, entity_id, sub_key) DO NOTHING;

INSERT INTO public.user_entity_notification_cursors (user_id, entity_type, entity_id, sub_key, last_read_at)
SELECT p.id, 'evidence', e.id, 'overview', (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.profiles AS p
CROSS JOIN public.evidence AS e
WHERE p.role = 'administrator'
ON CONFLICT (user_id, entity_type, entity_id, sub_key) DO NOTHING;

-- 2) Investigators: only cases currently assigned to them and evidence in those cases
INSERT INTO public.user_entity_notification_cursors (user_id, entity_type, entity_id, sub_key, last_read_at)
SELECT p.id, 'case', ca.case_id, t.sub_key, (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.profiles AS p
JOIN public.case_assignments AS ca
    ON ca.investigator_id = p.id
CROSS JOIN (VALUES ('overview'), ('evidence'), ('custody'), ('notes')) AS t(sub_key)
WHERE p.role = 'investigator'
ON CONFLICT (user_id, entity_type, entity_id, sub_key) DO NOTHING;

INSERT INTO public.user_entity_notification_cursors (user_id, entity_type, entity_id, sub_key, last_read_at)
SELECT p.id, 'evidence', e.id, 'overview', (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.profiles AS p
JOIN public.case_assignments AS ca
    ON ca.investigator_id = p.id
JOIN public.evidence AS e
    ON e.case_id = ca.case_id
WHERE p.role = 'investigator'
ON CONFLICT (user_id, entity_type, entity_id, sub_key) DO NOTHING;

REVOKE ALL ON TABLE public.user_entity_notification_cursors FROM PUBLIC, anon, authenticated;
REVOKE DELETE ON TABLE public.user_entity_notification_cursors FROM forensitrack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.user_entity_notification_cursors TO forensitrack_app;

ALTER TABLE public.user_entity_notification_cursors ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensitrack_app_entity_notification_cursors_policy ON public.user_entity_notification_cursors;
CREATE POLICY forensitrack_app_entity_notification_cursors_policy
ON public.user_entity_notification_cursors FOR ALL
TO forensitrack_app
USING (true)
WITH CHECK (true);

COMMIT;
