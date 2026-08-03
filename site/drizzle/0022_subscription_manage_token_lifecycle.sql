ALTER TABLE `subscriptions` ADD COLUMN `manage_token_issued_at` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `manage_token_expires_at` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `manage_token_revoked_at` integer;
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `manage_token_last_used_at` integer;
--> statement-breakpoint
UPDATE `subscriptions`
SET `manage_token_issued_at` = `created_at`,
    `manage_token_expires_at` = `created_at` + 34560000000;
--> statement-breakpoint
CREATE INDEX `idx_subscriptions_manage_token_expiry`
  ON `subscriptions` (`manage_token_expires_at`, `manage_token_revoked_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_token_insert`
BEFORE INSERT ON `subscriptions`
WHEN NOT (
  NEW.`manage_token_issued_at` > 0
  AND NEW.`manage_token_expires_at` > NEW.`manage_token_issued_at`
  AND (NEW.`manage_token_revoked_at` IS NULL OR NEW.`manage_token_revoked_at` >= NEW.`manage_token_issued_at`)
  AND (NEW.`manage_token_last_used_at` IS NULL OR NEW.`manage_token_last_used_at` >= NEW.`manage_token_issued_at`)
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_token_lifecycle_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_token_update`
BEFORE UPDATE OF `manage_token_issued_at`, `manage_token_expires_at`, `manage_token_revoked_at`, `manage_token_last_used_at` ON `subscriptions`
WHEN NOT (
  NEW.`manage_token_issued_at` > 0
  AND NEW.`manage_token_expires_at` > NEW.`manage_token_issued_at`
  AND (NEW.`manage_token_revoked_at` IS NULL OR NEW.`manage_token_revoked_at` >= NEW.`manage_token_issued_at`)
  AND (NEW.`manage_token_last_used_at` IS NULL OR NEW.`manage_token_last_used_at` >= NEW.`manage_token_issued_at`)
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_token_lifecycle_invalid');
END;
