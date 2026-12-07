-- Migration 013: Persistent Sidebar Notification Cursors
-- Stores per-user, per-section read timestamps so sidebar unread dots
-- persist across refreshes, logouts, and devices without mutating audit_logs.

BEGIN;

CREATE TABLE IF NOT EXISTS public.user_notification_cursors (
    user_id UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    nav_section TEXT NOT NULL CHECK (nav_section IN ('cases', 'evidence')),
    last_read_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
    PRIMARY KEY (user_id, nav_section)
);

-- Seed initial cursors for existing users at deployment time so historical
-- pre-deployment activity does not trigger false unread indicators on first login.
INSERT INTO public.user_notification_cursors (user_id, nav_section, last_read_at)
SELECT p.id, s.nav_section, (clock_timestamp() AT TIME ZONE 'UTC')
FROM public.profiles AS p
CROSS JOIN (VALUES ('cases'), ('evidence')) AS s(nav_section)
ON CONFLICT (user_id, nav_section) DO NOTHING;

REVOKE ALL ON TABLE public.user_notification_cursors FROM PUBLIC, anon, authenticated;
REVOKE DELETE ON TABLE public.user_notification_cursors FROM forensitrack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.user_notification_cursors TO forensitrack_app;

ALTER TABLE public.user_notification_cursors ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS forensitrack_app_notification_cursors_policy ON public.user_notification_cursors;
CREATE POLICY forensitrack_app_notification_cursors_policy
ON public.user_notification_cursors FOR ALL
TO forensitrack_app
USING (true)
WITH CHECK (true);

COMMIT;
