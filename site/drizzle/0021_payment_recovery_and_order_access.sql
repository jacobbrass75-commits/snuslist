ALTER TABLE `payment_events` ADD COLUMN `payload_cipher` text;
--> statement-breakpoint
ALTER TABLE `payment_events` ADD COLUMN `payload_iv` text;
--> statement-breakpoint
ALTER TABLE `payment_events` ADD COLUMN `pii_key_version` integer;
--> statement-breakpoint
ALTER TABLE `payment_events` ADD COLUMN `payload_delete_at` integer;
--> statement-breakpoint
ALTER TABLE `payment_events` ADD COLUMN `next_attempt_at` integer;
--> statement-breakpoint
CREATE INDEX `idx_payment_events_payload_retention`
	ON `payment_events` (`payload_delete_at`);
--> statement-breakpoint
CREATE INDEX `idx_payment_events_due`
	ON `payment_events` (`status`, `next_attempt_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_payment_event_payload_insert`
BEFORE INSERT ON `payment_events`
WHEN NOT (
	(NEW.`payload_cipher` IS NULL AND NEW.`payload_iv` IS NULL AND NEW.`pii_key_version` IS NULL AND NEW.`payload_delete_at` IS NULL)
	OR (NEW.`payload_cipher` IS NOT NULL AND NEW.`payload_iv` IS NOT NULL AND NEW.`pii_key_version` > 0 AND NEW.`payload_delete_at` > NEW.`received_at`)
)
BEGIN
	SELECT RAISE(ABORT, 'payment_event_payload_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_payment_event_payload_update`
BEFORE UPDATE OF `payload_cipher`, `payload_iv`, `pii_key_version`, `payload_delete_at` ON `payment_events`
WHEN NOT (
	(NEW.`payload_cipher` IS NULL AND NEW.`payload_iv` IS NULL AND NEW.`pii_key_version` IS NULL AND NEW.`payload_delete_at` IS NULL)
	OR (NEW.`payload_cipher` IS NOT NULL AND NEW.`payload_iv` IS NOT NULL AND NEW.`pii_key_version` > 0 AND NEW.`payload_delete_at` > NEW.`received_at`)
)
BEGIN
	SELECT RAISE(ABORT, 'payment_event_payload_invalid');
END;
--> statement-breakpoint
ALTER TABLE `orders` ADD COLUMN `payment_amount_authority` text
	CHECK (`payment_amount_authority` IS NULL OR `payment_amount_authority` IN ('provider_reported', 'local_fallback'));
--> statement-breakpoint
ALTER TABLE `orders` ADD COLUMN `payment_breakdown_authority` text
	CHECK (`payment_breakdown_authority` IS NULL OR `payment_breakdown_authority` IN ('provider_reported', 'local_calculated', 'unavailable'));
--> statement-breakpoint
ALTER TABLE `orders` ADD COLUMN `browser_status_access_disabled_at` integer;
--> statement-breakpoint
CREATE TABLE `order_status_tokens` (
	`id` text PRIMARY KEY NOT NULL,
	`order_id` text NOT NULL,
	`token_hash` text NOT NULL,
	`purpose` text DEFAULT 'email' NOT NULL,
	`issued_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` integer,
	`last_used_at` integer,
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT `ck_order_status_token_purpose` CHECK (`purpose` IN ('email', 'browser')),
	CONSTRAINT `ck_order_status_token_window` CHECK (`expires_at` > `issued_at`),
	CONSTRAINT `ck_order_status_token_revoked` CHECK (`revoked_at` IS NULL OR `revoked_at` >= `issued_at`),
	CONSTRAINT `ck_order_status_token_last_used` CHECK (`last_used_at` IS NULL OR `last_used_at` >= `issued_at`)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_order_status_token_hash` ON `order_status_tokens` (`token_hash`);
--> statement-breakpoint
CREATE INDEX `idx_order_status_tokens_order_expiry` ON `order_status_tokens` (`order_id`, `expires_at`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_order_status_token_active_browser`
	ON `order_status_tokens` (`order_id`)
	WHERE `purpose` = 'browser' AND `revoked_at` IS NULL;
