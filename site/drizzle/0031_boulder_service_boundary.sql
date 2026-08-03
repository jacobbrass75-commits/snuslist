CREATE TABLE `_0031_boulder_zone_guard` (`ok` integer NOT NULL CHECK (`ok` = 1));
--> statement-breakpoint
INSERT INTO `_0031_boulder_zone_guard` (`ok`)
SELECT CASE WHEN EXISTS (
  SELECT 1 FROM `delivery_zones`
  WHERE `postal_code` NOT GLOB '803[0-9][0-9]'
) OR EXISTS (
  SELECT 1 FROM `waitlist_members`
  WHERE `status` IN ('pending', 'active')
    AND `postal_code` NOT GLOB '803[0-9][0-9]'
) THEN 0 ELSE 1 END;
--> statement-breakpoint
DROP TABLE `_0031_boulder_zone_guard`;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_zone_boulder_insert`
BEFORE INSERT ON `delivery_zones`
WHEN NEW.`postal_code` NOT GLOB '803[0-9][0-9]'
BEGIN
  SELECT RAISE(ABORT, 'delivery_zone_not_boulder');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_zone_boulder_update`
BEFORE UPDATE OF `postal_code` ON `delivery_zones`
WHEN NEW.`postal_code` NOT GLOB '803[0-9][0-9]'
BEGIN
  SELECT RAISE(ABORT, 'delivery_zone_not_boulder');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_waitlist_boulder_insert`
BEFORE INSERT ON `waitlist_members`
WHEN NEW.`postal_code` NOT GLOB '803[0-9][0-9]'
BEGIN
  SELECT RAISE(ABORT, 'waitlist_member_not_boulder');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_waitlist_boulder_update`
BEFORE UPDATE OF `postal_code` ON `waitlist_members`
WHEN NEW.`postal_code` NOT GLOB '803[0-9][0-9]'
BEGIN
  SELECT RAISE(ABORT, 'waitlist_member_not_boulder');
END;
--> statement-breakpoint
PRAGMA optimize;
