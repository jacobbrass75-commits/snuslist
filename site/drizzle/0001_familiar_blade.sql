PRAGMA defer_foreign_keys=ON;
--> statement-breakpoint
CREATE TABLE `__migration_guard_0001` (
	`checkout_attempt_count` integer NOT NULL,
	CONSTRAINT `ck_0001_checkout_attempts_empty` CHECK (`checkout_attempt_count` = 0)
);
--> statement-breakpoint
INSERT INTO `__migration_guard_0001` (`checkout_attempt_count`) SELECT COUNT(*) FROM `checkout_attempts`;
--> statement-breakpoint
DROP TABLE `__migration_guard_0001`;
--> statement-breakpoint
CREATE TABLE `__new_checkout_flows` (
	`id` text PRIMARY KEY NOT NULL,
	`cookie_secret_hash` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	CONSTRAINT "ck_checkout_flow_status" CHECK("__new_checkout_flows"."status" IN ('open', 'completed', 'expired', 'cancelled'))
);
--> statement-breakpoint
INSERT INTO `__new_checkout_flows` (`id`, `cookie_secret_hash`, `status`, `created_at`, `expires_at`)
SELECT `id`, `cookie_secret_hash`, 'open', `created_at`, `expires_at` FROM `checkout_flows`;
--> statement-breakpoint
DROP TABLE `checkout_flows`;
--> statement-breakpoint
ALTER TABLE `__new_checkout_flows` RENAME TO `checkout_flows`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_flow_cookie_hash` ON `checkout_flows` (`cookie_secret_hash`);
--> statement-breakpoint
CREATE INDEX `idx_checkout_flows_status_expiry` ON `checkout_flows` (`status`,`expires_at`);
--> statement-breakpoint
CREATE TABLE `__new_delivery_zones` (
	`id` text PRIMARY KEY NOT NULL,
	`postal_code` text NOT NULL,
	`locality` text NOT NULL,
	`zone_version` text NOT NULL,
	`status` text DEFAULT 'disabled' NOT NULL,
	`delivery_day` text,
	`order_cutoff` text,
	`delivery_fee_amount` integer DEFAULT 0 NOT NULL,
	`effective_at` integer NOT NULL,
	`expires_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_delivery_zone_postal" CHECK(length("__new_delivery_zones"."postal_code") = 5),
	CONSTRAINT "ck_delivery_zone_status" CHECK("__new_delivery_zones"."status" IN ('active', 'disabled')),
	CONSTRAINT "ck_delivery_zone_fee" CHECK("__new_delivery_zones"."delivery_fee_amount" >= 0)
);
--> statement-breakpoint
INSERT INTO `__new_delivery_zones` (
	`id`, `postal_code`, `locality`, `zone_version`, `status`, `delivery_day`, `order_cutoff`,
	`delivery_fee_amount`, `effective_at`, `expires_at`, `created_at`, `updated_at`
)
SELECT
	`id`, `postal_code`, `locality`, `zone_version`, `status`, `delivery_day`, `order_cutoff`,
	0, `effective_at`, `expires_at`, `created_at`, `updated_at`
FROM `delivery_zones`;
--> statement-breakpoint
DROP TABLE `delivery_zones`;
--> statement-breakpoint
ALTER TABLE `__new_delivery_zones` RENAME TO `delivery_zones`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_delivery_zone_postal_version` ON `delivery_zones` (`postal_code`,`zone_version`);
--> statement-breakpoint
CREATE INDEX `idx_delivery_zones_status` ON `delivery_zones` (`status`,`postal_code`);
--> statement-breakpoint
CREATE TABLE `__new_checkout_attempts` (
	`id` text PRIMARY KEY NOT NULL,
	`flow_id` text NOT NULL,
	`age_grant_id` text NOT NULL,
	`delivery_grant_id` text NOT NULL,
	`delivery_zone_id` text NOT NULL,
	`idempotency_hash` text NOT NULL,
	`request_fingerprint` text NOT NULL,
	`payment_provider` text NOT NULL,
	`provider_session_id` text,
	`provider_session_url` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`mode` text NOT NULL,
	`subtotal_amount` integer DEFAULT 0 NOT NULL,
	`discount_amount` integer DEFAULT 0 NOT NULL,
	`delivery_amount` integer DEFAULT 0 NOT NULL,
	`tax_amount` integer DEFAULT 0 NOT NULL,
	`total_amount` integer DEFAULT 0 NOT NULL,
	`currency` text DEFAULT 'usd' NOT NULL,
	`privacy_policy_version` text NOT NULL,
	`terms_version` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	FOREIGN KEY (`flow_id`) REFERENCES `checkout_flows`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`age_grant_id`) REFERENCES `verification_grants`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`delivery_grant_id`) REFERENCES `verification_grants`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`delivery_zone_id`) REFERENCES `delivery_zones`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_checkout_status" CHECK("__new_checkout_attempts"."status" IN ('pending', 'created', 'paid', 'expired', 'failed', 'refunded')),
	CONSTRAINT "ck_checkout_mode" CHECK("__new_checkout_attempts"."mode" IN ('one_time', 'subscription')),
	CONSTRAINT "ck_checkout_currency" CHECK("__new_checkout_attempts"."currency" = 'usd'),
	CONSTRAINT "ck_checkout_amounts" CHECK("__new_checkout_attempts"."subtotal_amount" >= 0 AND "__new_checkout_attempts"."discount_amount" >= 0 AND "__new_checkout_attempts"."delivery_amount" >= 0 AND "__new_checkout_attempts"."tax_amount" >= 0 AND "__new_checkout_attempts"."total_amount" >= 0)
);
--> statement-breakpoint
DROP TABLE `checkout_attempts`;
--> statement-breakpoint
ALTER TABLE `__new_checkout_attempts` RENAME TO `checkout_attempts`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_idempotency_hash` ON `checkout_attempts` (`idempotency_hash`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_provider_session` ON `checkout_attempts` (`payment_provider`,`provider_session_id`);
--> statement-breakpoint
CREATE INDEX `idx_checkout_status_expiry` ON `checkout_attempts` (`status`,`expires_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_before_insert`
BEFORE INSERT ON `inventory_reservations`
WHEN NEW.`status` = 'reserved' AND COALESCE((
	SELECT `quantity_available` FROM `inventory_lots`
	WHERE `id` = NEW.`lot_id` AND (`expires_at` IS NULL OR `expires_at` > unixepoch() * 1000)
), 0) < NEW.`quantity`
BEGIN
	SELECT RAISE(ABORT, 'inventory_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_after_insert`
AFTER INSERT ON `inventory_reservations`
WHEN NEW.`status` = 'reserved'
BEGIN
	UPDATE `inventory_lots`
	SET `quantity_available` = `quantity_available` - NEW.`quantity`, `updated_at` = unixepoch() * 1000
	WHERE `id` = NEW.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_immutable`
BEFORE UPDATE OF `lot_id`, `quantity`, `checkout_id` ON `inventory_reservations`
BEGIN
	SELECT RAISE(ABORT, 'inventory_reservation_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_release`
AFTER UPDATE OF `status` ON `inventory_reservations`
WHEN OLD.`status` = 'reserved' AND NEW.`status` IN ('released', 'expired')
BEGIN
	UPDATE `inventory_lots`
	SET `quantity_available` = `quantity_available` + OLD.`quantity`, `updated_at` = unixepoch() * 1000
	WHERE `id` = OLD.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_delete`
AFTER DELETE ON `inventory_reservations`
WHEN OLD.`status` = 'reserved'
BEGIN
	UPDATE `inventory_lots`
	SET `quantity_available` = `quantity_available` + OLD.`quantity`, `updated_at` = unixepoch() * 1000
	WHERE `id` = OLD.`lot_id`;
END;
--> statement-breakpoint
UPDATE `site_settings` SET `waitlist_open` = false, `updated_at` = unixepoch() * 1000 WHERE `id` = 1;
--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;
--> statement-breakpoint
PRAGMA optimize;
