UPDATE `site_settings`
SET `waitlist_capacity` = 100, `updated_at` = unixepoch() * 1000
WHERE `waitlist_capacity` > 100;
--> statement-breakpoint
CREATE TRIGGER `trg_site_settings_capacity_max_insert`
BEFORE INSERT ON `site_settings`
WHEN NEW.`waitlist_capacity` > 100
BEGIN
  SELECT RAISE(ABORT, 'waitlist_capacity_exceeds_club_cap');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_site_settings_capacity_max_update`
BEFORE UPDATE OF `waitlist_capacity` ON `site_settings`
WHEN NEW.`waitlist_capacity` > 100
BEGIN
  SELECT RAISE(ABORT, 'waitlist_capacity_exceeds_club_cap');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_waitlist_active_club_cap_insert`
BEFORE INSERT ON `waitlist_members`
WHEN NEW.`status` = 'active'
  AND (SELECT COUNT(*) FROM `waitlist_members` WHERE `status` = 'active') >= (
    SELECT MIN(`waitlist_capacity`, 100) FROM `site_settings` WHERE `id` = 1
  )
BEGIN
  SELECT RAISE(ABORT, 'waitlist_active_capacity_exceeded');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_waitlist_active_club_cap_update`
BEFORE UPDATE OF `status` ON `waitlist_members`
WHEN NEW.`status` = 'active' AND OLD.`status` <> 'active'
  AND (SELECT COUNT(*) FROM `waitlist_members` WHERE `status` = 'active') >= (
    SELECT MIN(`waitlist_capacity`, 100) FROM `site_settings` WHERE `id` = 1
  )
BEGIN
  SELECT RAISE(ABORT, 'waitlist_active_capacity_exceeded');
END;
