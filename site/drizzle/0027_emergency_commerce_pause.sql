ALTER TABLE `site_settings` ADD COLUMN `commerce_paused` integer NOT NULL DEFAULT 1
  CHECK (`commerce_paused` IN (0, 1));
--> statement-breakpoint
PRAGMA optimize;
