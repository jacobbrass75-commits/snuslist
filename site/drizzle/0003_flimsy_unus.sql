PRAGMA defer_foreign_keys=ON;
--> statement-breakpoint
CREATE TABLE `__migration_guard_0003` (
	`checkout_attempt_count` integer NOT NULL CHECK (`checkout_attempt_count` = 0),
	`delivery_zone_count` integer NOT NULL CHECK (`delivery_zone_count` = 0),
	`payment_event_count` integer NOT NULL CHECK (`payment_event_count` = 0)
);
--> statement-breakpoint
INSERT INTO `__migration_guard_0003` (`checkout_attempt_count`, `delivery_zone_count`, `payment_event_count`)
SELECT
	(SELECT COUNT(*) FROM `checkout_attempts`),
	(SELECT COUNT(*) FROM `delivery_zones`),
	(SELECT COUNT(*) FROM `payment_events`);
--> statement-breakpoint
DROP TABLE `__migration_guard_0003`;
--> statement-breakpoint
CREATE TABLE `retail_locations` (
	`id` text PRIMARY KEY NOT NULL,
	`display_name` text NOT NULL,
	`status` text DEFAULT 'disabled' NOT NULL,
	`license_ref` text NOT NULL,
	`license_expires_at` integer NOT NULL,
	`delivery_permit_ref` text NOT NULL,
	`delivery_permit_expires_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_retail_location_status" CHECK("retail_locations"."status" IN ('active', 'disabled'))
);
--> statement-breakpoint
CREATE INDEX `idx_retail_locations_status_expiry` ON `retail_locations` (`status`,`license_expires_at`,`delivery_permit_expires_at`);
--> statement-breakpoint
CREATE TABLE `waitlist_outbox` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`kind` text NOT NULL,
	`payload_cipher` text NOT NULL,
	`payload_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer NOT NULL,
	`last_error_code` text,
	`created_at` integer NOT NULL,
	`sent_at` integer,
	FOREIGN KEY (`member_id`) REFERENCES `waitlist_members`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ck_waitlist_outbox_kind" CHECK("waitlist_outbox"."kind" IN ('confirmation')),
	CONSTRAINT "ck_waitlist_outbox_status" CHECK("waitlist_outbox"."status" IN ('pending', 'sending', 'sent', 'failed')),
	CONSTRAINT "ck_waitlist_outbox_attempts" CHECK("waitlist_outbox"."attempts" BETWEEN 0 AND 12)
);
--> statement-breakpoint
CREATE INDEX `idx_waitlist_outbox_status_attempt` ON `waitlist_outbox` (`status`,`next_attempt_at`);
--> statement-breakpoint
CREATE TABLE `__new_delivery_zones` (
	`id` text PRIMARY KEY NOT NULL,
	`retail_location_id` text NOT NULL,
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
	FOREIGN KEY (`retail_location_id`) REFERENCES `retail_locations`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_delivery_zone_postal" CHECK(length("__new_delivery_zones"."postal_code") = 5),
	CONSTRAINT "ck_delivery_zone_status" CHECK("__new_delivery_zones"."status" IN ('active', 'disabled')),
	CONSTRAINT "ck_delivery_zone_fee" CHECK("__new_delivery_zones"."delivery_fee_amount" >= 0)
);
--> statement-breakpoint
DROP TABLE `delivery_zones`;
--> statement-breakpoint
ALTER TABLE `__new_delivery_zones` RENAME TO `delivery_zones`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_delivery_zone_postal_version` ON `delivery_zones` (`postal_code`,`zone_version`);
--> statement-breakpoint
CREATE INDEX `idx_delivery_zones_status` ON `delivery_zones` (`status`,`postal_code`);
--> statement-breakpoint
CREATE TABLE `__new_checkout_flows` (
	`id` text PRIMARY KEY NOT NULL,
	`cookie_secret_hash` text NOT NULL,
	`status` text DEFAULT 'active' NOT NULL,
	`created_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	CONSTRAINT "ck_checkout_flow_status" CHECK("__new_checkout_flows"."status" IN ('active', 'checkout_created', 'closed', 'expired', 'cancelled'))
);
--> statement-breakpoint
INSERT INTO `__new_checkout_flows` (`id`, `cookie_secret_hash`, `status`, `created_at`, `last_seen_at`, `expires_at`)
SELECT
	`id`, `cookie_secret_hash`,
	CASE `status` WHEN 'completed' THEN 'closed' WHEN 'open' THEN 'active' ELSE `status` END,
	`created_at`, `created_at`, `expires_at`
FROM `checkout_flows`;
--> statement-breakpoint
DROP TABLE `checkout_flows`;
--> statement-breakpoint
ALTER TABLE `__new_checkout_flows` RENAME TO `checkout_flows`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_flow_cookie_hash` ON `checkout_flows` (`cookie_secret_hash`);
--> statement-breakpoint
CREATE INDEX `idx_checkout_flows_status_expiry` ON `checkout_flows` (`status`,`expires_at`);
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `callback_state_hash` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `failure_code` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `result_digest` text;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_verification_callback_state` ON `verification_grants` (`callback_state_hash`);
--> statement-breakpoint
CREATE TABLE `__new_checkout_attempts` (
	`id` text PRIMARY KEY NOT NULL,
	`flow_id` text NOT NULL,
	`age_grant_id` text NOT NULL,
	`delivery_grant_id` text NOT NULL,
	`delivery_zone_id` text NOT NULL,
	`retail_location_id` text NOT NULL,
	`idempotency_hash` text NOT NULL,
	`request_fingerprint` text NOT NULL,
	`payment_provider` text NOT NULL,
	`provider_session_id` text,
	`provider_session_url` text,
	`provider_customer_ref` text,
	`provider_payment_ref` text,
	`status` text DEFAULT 'creating' NOT NULL,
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
	FOREIGN KEY (`retail_location_id`) REFERENCES `retail_locations`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_checkout_status" CHECK("__new_checkout_attempts"."status" IN ('creating', 'created', 'paid', 'paid_exception', 'expired', 'failed', 'refunded', 'disputed')),
	CONSTRAINT "ck_checkout_mode" CHECK("__new_checkout_attempts"."mode" IN ('one_time', 'subscription')),
	CONSTRAINT "ck_checkout_currency" CHECK("__new_checkout_attempts"."currency" = 'usd'),
	CONSTRAINT "ck_checkout_amounts" CHECK("__new_checkout_attempts"."subtotal_amount" >= 0 AND "__new_checkout_attempts"."discount_amount" >= 0 AND "__new_checkout_attempts"."discount_amount" <= "__new_checkout_attempts"."subtotal_amount" AND "__new_checkout_attempts"."delivery_amount" >= 0 AND "__new_checkout_attempts"."tax_amount" >= 0 AND "__new_checkout_attempts"."total_amount" = "__new_checkout_attempts"."subtotal_amount" - "__new_checkout_attempts"."discount_amount" + "__new_checkout_attempts"."delivery_amount" + "__new_checkout_attempts"."tax_amount")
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
CREATE TABLE `fulfillment_claims` (
	`checkout_id` text PRIMARY KEY NOT NULL,
	`event_id` text NOT NULL,
	`provider_payment_ref` text NOT NULL,
	`claimed_at` integer NOT NULL,
	FOREIGN KEY (`checkout_id`) REFERENCES `checkout_attempts`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_fulfillment_provider_payment` ON `fulfillment_claims` (`provider_payment_ref`);
--> statement-breakpoint
CREATE TRIGGER `trg_fulfillment_claim_guard`
BEFORE INSERT ON `fulfillment_claims`
WHEN NOT EXISTS (
	SELECT 1 FROM `checkout_attempts` checkout
	WHERE checkout.`id` = NEW.`checkout_id`
		AND checkout.`status` = 'created'
		AND checkout.`provider_payment_ref` = NEW.`provider_payment_ref`
		AND NOT EXISTS (
			SELECT 1 FROM `checkout_lines` line
			WHERE line.`checkout_id` = checkout.`id`
				AND line.`quantity` != COALESCE((
					SELECT SUM(reservation.`quantity`)
					FROM `inventory_reservations` reservation
					JOIN `inventory_lots` lot ON lot.`id` = reservation.`lot_id`
					WHERE reservation.`checkout_id` = checkout.`id`
						AND lot.`sku` = line.`sku`
						AND reservation.`status` = 'reserved'
				), 0)
		)
)
BEGIN
	SELECT RAISE(ABORT, 'fulfillment_precondition_failed');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_fulfillment_insert_lock`
BEFORE INSERT ON `inventory_reservations`
WHEN EXISTS (SELECT 1 FROM `fulfillment_claims` claim WHERE claim.`checkout_id` = NEW.`checkout_id`)
BEGIN
	SELECT RAISE(ABORT, 'inventory_fulfillment_locked');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_fulfillment_release_lock`
BEFORE UPDATE OF `status` ON `inventory_reservations`
WHEN OLD.`status` = 'reserved' AND NEW.`status` != 'consumed'
	AND EXISTS (SELECT 1 FROM `fulfillment_claims` claim WHERE claim.`checkout_id` = OLD.`checkout_id`)
BEGIN
	SELECT RAISE(ABORT, 'inventory_fulfillment_locked');
END;
--> statement-breakpoint
CREATE TABLE `__new_payment_events` (
	`provider` text NOT NULL,
	`event_id` text NOT NULL,
	`event_type` text NOT NULL,
	`checkout_id` text,
	`object_ref` text NOT NULL,
	`livemode` integer NOT NULL,
	`payload_hash` text NOT NULL,
	`status` text DEFAULT 'received' NOT NULL,
	`received_at` integer NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`last_attempt_at` integer,
	`processed_at` integer,
	`error_code` text,
	PRIMARY KEY(`provider`, `event_id`),
	CONSTRAINT "ck_payment_event_status" CHECK("__new_payment_events"."status" IN ('received', 'processing', 'processed', 'failed', 'ignored')),
	CONSTRAINT "ck_payment_event_attempts" CHECK("__new_payment_events"."attempts" BETWEEN 0 AND 24)
);
--> statement-breakpoint
DROP TABLE `payment_events`;
--> statement-breakpoint
ALTER TABLE `__new_payment_events` RENAME TO `payment_events`;
--> statement-breakpoint
CREATE INDEX `idx_payment_events_status_received` ON `payment_events` (`status`,`received_at`);
--> statement-breakpoint
CREATE INDEX `idx_payment_events_object` ON `payment_events` (`provider`,`event_type`,`object_ref`);
--> statement-breakpoint
CREATE TABLE `__new_orders` (
	`id` text PRIMARY KEY NOT NULL,
	`checkout_id` text NOT NULL,
	`payment_provider` text NOT NULL,
	`provider_payment_ref` text NOT NULL,
	`customer_email_cipher` text,
	`customer_email_iv` text,
	`customer_phone_cipher` text,
	`customer_phone_iv` text,
	`delivery_address_cipher` text NOT NULL,
	`delivery_address_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`service_zip` text NOT NULL,
	`age_verification_ref` text NOT NULL,
	`source_retail_location_id` text NOT NULL,
	`status` text DEFAULT 'paid_pending_review' NOT NULL,
	`subtotal_amount` integer NOT NULL,
	`discount_amount` integer DEFAULT 0 NOT NULL,
	`delivery_amount` integer DEFAULT 0 NOT NULL,
	`tax_amount` integer DEFAULT 0 NOT NULL,
	`total_amount` integer NOT NULL,
	`currency` text DEFAULT 'usd' NOT NULL,
	`privacy_policy_version` text NOT NULL,
	`terms_version` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`retention_delete_at` integer NOT NULL,
	FOREIGN KEY (`checkout_id`) REFERENCES `checkout_attempts`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_orders_status" CHECK("__new_orders"."status" IN ('paid_pending_review', 'paid_exception', 'scheduled', 'out_for_delivery', 'delivered', 'failed_delivery', 'cancelled', 'refunded', 'disputed')),
	CONSTRAINT "ck_orders_currency" CHECK("__new_orders"."currency" = 'usd'),
	CONSTRAINT "ck_orders_amounts" CHECK("__new_orders"."subtotal_amount" >= 0 AND "__new_orders"."discount_amount" >= 0 AND "__new_orders"."discount_amount" <= "__new_orders"."subtotal_amount" AND "__new_orders"."delivery_amount" >= 0 AND "__new_orders"."tax_amount" >= 0 AND "__new_orders"."total_amount" = "__new_orders"."subtotal_amount" - "__new_orders"."discount_amount" + "__new_orders"."delivery_amount" + "__new_orders"."tax_amount")
);
--> statement-breakpoint
INSERT INTO `__new_orders` (
	`id`, `checkout_id`, `payment_provider`, `provider_payment_ref`, `customer_email_cipher`, `customer_email_iv`,
	`customer_phone_cipher`, `customer_phone_iv`, `delivery_address_cipher`, `delivery_address_iv`, `pii_key_version`,
	`service_zip`, `age_verification_ref`, `source_retail_location_id`, `status`, `subtotal_amount`, `discount_amount`,
	`delivery_amount`, `tax_amount`, `total_amount`, `currency`, `privacy_policy_version`, `terms_version`,
	`created_at`, `updated_at`, `retention_delete_at`
)
SELECT
	`id`, `checkout_id`, `payment_provider`, `provider_payment_ref`, `customer_email_cipher`, `customer_email_iv`,
	`customer_phone_cipher`, `customer_phone_iv`, `delivery_address_cipher`, `delivery_address_iv`, `pii_key_version`,
	`service_zip`, `age_verification_ref`, `source_retail_location_id`, `status`, `subtotal_amount`, `discount_amount`,
	`delivery_amount`, `tax_amount`, `total_amount`, `currency`, `privacy_policy_version`, `terms_version`,
	`created_at`, `updated_at`, `retention_delete_at`
FROM `orders`;
--> statement-breakpoint
DROP TABLE `orders`;
--> statement-breakpoint
ALTER TABLE `__new_orders` RENAME TO `orders`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_checkout` ON `orders` (`checkout_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_provider_payment` ON `orders` (`payment_provider`,`provider_payment_ref`);
--> statement-breakpoint
CREATE INDEX `idx_orders_status_created` ON `orders` (`status`,`created_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_transition`
BEFORE UPDATE OF `status` ON `inventory_reservations`
WHEN OLD.`status` != NEW.`status` AND NOT (
	OLD.`status` = 'reserved' AND NEW.`status` IN ('consumed', 'released', 'expired')
)
BEGIN
	SELECT RAISE(ABORT, 'inventory_reservation_transition_invalid');
END;
--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;
--> statement-breakpoint
PRAGMA optimize;
