PRAGMA defer_foreign_keys=ON;
--> statement-breakpoint
CREATE TABLE `__migration_guard_0008` (
	`subscription_count` integer NOT NULL,
	CONSTRAINT `ck_0008_subscriptions_empty` CHECK (`subscription_count` = 0)
);
--> statement-breakpoint
INSERT INTO `__migration_guard_0008` (`subscription_count`) SELECT COUNT(*) FROM `subscriptions`;
--> statement-breakpoint
DROP TABLE `__migration_guard_0008`;
--> statement-breakpoint
DROP TRIGGER `trg_delivery_status_fields`;
--> statement-breakpoint
DROP TRIGGER `trg_delivery_status_transition`;
--> statement-breakpoint
DROP TRIGGER `trg_delivery_status_sync`;
--> statement-breakpoint
CREATE TABLE `__new_orders` (
	`id` text PRIMARY KEY NOT NULL,
	`checkout_id` text,
	`subscription_id` text,
	`payment_provider` text NOT NULL,
	`provider_payment_ref` text NOT NULL,
	`provider_invoice_ref` text,
	`recipient_name_cipher` text,
	`recipient_name_iv` text,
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
	CONSTRAINT `ck_order_origin` CHECK(`checkout_id` IS NOT NULL OR `subscription_id` IS NOT NULL),
	CONSTRAINT `ck_orders_status` CHECK(`status` IN ('paid_pending_review', 'paid_exception', 'scheduled', 'out_for_delivery', 'delivered', 'failed_delivery', 'cancelled', 'refunded', 'disputed')),
	CONSTRAINT `ck_orders_currency` CHECK(`currency` = 'usd'),
	CONSTRAINT `ck_orders_amounts` CHECK(`subtotal_amount` >= 0 AND `discount_amount` >= 0 AND `discount_amount` <= `subtotal_amount` AND `delivery_amount` >= 0 AND `tax_amount` >= 0 AND `total_amount` = `subtotal_amount` - `discount_amount` + `delivery_amount` + `tax_amount`)
);
--> statement-breakpoint
INSERT INTO `__new_orders` (
	`id`, `checkout_id`, `subscription_id`, `payment_provider`, `provider_payment_ref`, `provider_invoice_ref`,
	`recipient_name_cipher`, `recipient_name_iv`, `customer_email_cipher`, `customer_email_iv`,
	`customer_phone_cipher`, `customer_phone_iv`, `delivery_address_cipher`, `delivery_address_iv`,
	`pii_key_version`, `service_zip`, `age_verification_ref`, `source_retail_location_id`, `status`,
	`subtotal_amount`, `discount_amount`, `delivery_amount`, `tax_amount`, `total_amount`, `currency`,
	`privacy_policy_version`, `terms_version`, `created_at`, `updated_at`, `retention_delete_at`
)
SELECT
	`id`, `checkout_id`, NULL, `payment_provider`, `provider_payment_ref`, NULL,
	`recipient_name_cipher`, `recipient_name_iv`, `customer_email_cipher`, `customer_email_iv`,
	`customer_phone_cipher`, `customer_phone_iv`, `delivery_address_cipher`, `delivery_address_iv`,
	`pii_key_version`, `service_zip`, `age_verification_ref`, `source_retail_location_id`, `status`,
	`subtotal_amount`, `discount_amount`, `delivery_amount`, `tax_amount`, `total_amount`, `currency`,
	`privacy_policy_version`, `terms_version`, `created_at`, `updated_at`, `retention_delete_at`
FROM `orders`;
--> statement-breakpoint
CREATE TABLE `__new_order_items` (
	`order_id` text NOT NULL,
	`sku` text NOT NULL,
	`product_name` text NOT NULL,
	`quantity` integer NOT NULL,
	`unit_amount` integer NOT NULL,
	`lot_id` text NOT NULL,
	PRIMARY KEY(`order_id`, `sku`, `lot_id`),
	FOREIGN KEY (`order_id`) REFERENCES `__new_orders`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`lot_id`) REFERENCES `inventory_lots`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_order_item_quantity` CHECK(`quantity` > 0),
	CONSTRAINT `ck_order_item_amount` CHECK(`unit_amount` > 0)
);
--> statement-breakpoint
INSERT INTO `__new_order_items` SELECT * FROM `order_items`;
--> statement-breakpoint
CREATE TABLE `__new_deliveries` (
	`id` text PRIMARY KEY NOT NULL,
	`order_id` text NOT NULL,
	`invoice_number` text NOT NULL,
	`order_received_at` integer NOT NULL,
	`assigned_employee_ref` text,
	`scheduled_at` integer,
	`delivered_at` integer,
	`recipient_age_checked_at` integer,
	`address_verified_at` integer,
	`id_type_checked` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`failed_reason` text,
	`delivery_address_cipher` text NOT NULL,
	`delivery_address_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`retention_delete_at` integer NOT NULL,
	FOREIGN KEY (`order_id`) REFERENCES `__new_orders`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_deliveries_status` CHECK(`status` IN ('pending', 'scheduled', 'out_for_delivery', 'delivered', 'failed', 'cancelled'))
);
--> statement-breakpoint
INSERT INTO `__new_deliveries` (
	`id`, `order_id`, `invoice_number`, `order_received_at`, `assigned_employee_ref`, `scheduled_at`,
	`delivered_at`, `recipient_age_checked_at`, `address_verified_at`, `id_type_checked`, `status`,
	`failed_reason`, `delivery_address_cipher`, `delivery_address_iv`, `pii_key_version`,
	`created_at`, `updated_at`, `retention_delete_at`
)
SELECT
	`id`, `order_id`, `invoice_number`, `order_received_at`, `assigned_employee_ref`, `scheduled_at`,
	`delivered_at`, `recipient_age_checked_at`, `address_verified_at`, `id_type_checked`, `status`,
	`failed_reason`, `delivery_address_cipher`, `delivery_address_iv`, `pii_key_version`,
	`created_at`, `updated_at`, `retention_delete_at`
FROM `deliveries`;
--> statement-breakpoint
DROP TABLE `order_items`;
--> statement-breakpoint
DROP TABLE `deliveries`;
--> statement-breakpoint
DROP TABLE `subscriptions`;
--> statement-breakpoint
DROP TABLE `orders`;
--> statement-breakpoint
ALTER TABLE `__new_orders` RENAME TO `orders`;
--> statement-breakpoint
ALTER TABLE `__new_order_items` RENAME TO `order_items`;
--> statement-breakpoint
ALTER TABLE `__new_deliveries` RENAME TO `deliveries`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_checkout` ON `orders` (`checkout_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_provider_payment` ON `orders` (`payment_provider`,`provider_payment_ref`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_provider_invoice` ON `orders` (`payment_provider`,`provider_invoice_ref`);
--> statement-breakpoint
CREATE INDEX `idx_orders_status_created` ON `orders` (`status`,`created_at`);
--> statement-breakpoint
CREATE INDEX `idx_orders_subscription_created` ON `orders` (`subscription_id`,`created_at`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_deliveries_order` ON `deliveries` (`order_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_deliveries_invoice` ON `deliveries` (`invoice_number`);
--> statement-breakpoint
CREATE INDEX `idx_deliveries_status_scheduled` ON `deliveries` (`status`,`scheduled_at`);
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD `recurring_consent_at` integer;
--> statement-breakpoint
ALTER TABLE `delivery_zones` ADD `subscription_delivery_price_ref` text;
--> statement-breakpoint
ALTER TABLE `site_settings` ADD `subscription_terms_version` text DEFAULT 'preview-subscriptions-2026-08-03' NOT NULL;
--> statement-breakpoint
CREATE TABLE `subscriptions` (
	`id` text PRIMARY KEY NOT NULL,
	`order_id` text NOT NULL,
	`payment_provider` text NOT NULL,
	`provider_subscription_ref` text NOT NULL,
	`provider_customer_ref` text NOT NULL,
	`last_invoice_ref` text,
	`status` text NOT NULL,
	`cadence_days` integer DEFAULT 30 NOT NULL,
	`terms_version` text NOT NULL,
	`manage_token_hash` text NOT NULL,
	`recipient_name_cipher` text NOT NULL,
	`recipient_name_iv` text NOT NULL,
	`customer_email_cipher` text NOT NULL,
	`customer_email_iv` text NOT NULL,
	`customer_phone_cipher` text NOT NULL,
	`customer_phone_iv` text NOT NULL,
	`delivery_address_cipher` text NOT NULL,
	`delivery_address_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`service_zip` text NOT NULL,
	`delivery_zone_id` text NOT NULL,
	`source_retail_location_id` text NOT NULL,
	`age_verification_ref` text NOT NULL,
	`next_charge_at` integer,
	`cancel_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`delivery_zone_id`) REFERENCES `delivery_zones`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`source_retail_location_id`) REFERENCES `retail_locations`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_subscription_status` CHECK(`status` IN ('active', 'paused', 'past_due', 'cancelled', 'ended')),
	CONSTRAINT `ck_subscription_cadence` CHECK(`cadence_days` BETWEEN 7 AND 365)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscriptions_provider_ref` ON `subscriptions` (`payment_provider`,`provider_subscription_ref`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscriptions_manage_token` ON `subscriptions` (`manage_token_hash`);
--> statement-breakpoint
CREATE TABLE `subscription_items` (
	`subscription_id` text NOT NULL,
	`sku` text NOT NULL,
	`product_name` text NOT NULL,
	`quantity` integer NOT NULL,
	`unit_amount` integer NOT NULL,
	`price_ref` text NOT NULL,
	PRIMARY KEY(`subscription_id`, `sku`),
	FOREIGN KEY (`subscription_id`) REFERENCES `subscriptions`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_subscription_item_quantity` CHECK(`quantity` BETWEEN 1 AND 24),
	CONSTRAINT `ck_subscription_item_amount` CHECK(`unit_amount` > 0)
);
--> statement-breakpoint
CREATE TABLE `subscription_renewal_claims` (
	`provider_invoice_ref` text PRIMARY KEY NOT NULL,
	`subscription_id` text NOT NULL,
	`event_id` text NOT NULL,
	`status` text NOT NULL,
	`error_code` text,
	`claimed_at` integer NOT NULL,
	`processed_at` integer,
	FOREIGN KEY (`subscription_id`) REFERENCES `subscriptions`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_subscription_renewal_status` CHECK(`status` IN ('processing', 'fulfilled', 'paid_exception'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_event` ON `subscription_renewal_claims` (`event_id`);
--> statement-breakpoint
CREATE TABLE `subscription_inventory_allocations` (
	`order_id` text NOT NULL,
	`provider_invoice_ref` text NOT NULL,
	`lot_id` text NOT NULL,
	`sku` text NOT NULL,
	`quantity` integer NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`order_id`, `lot_id`),
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`provider_invoice_ref`) REFERENCES `subscription_renewal_claims`(`provider_invoice_ref`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`lot_id`) REFERENCES `inventory_lots`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT `ck_subscription_allocation_quantity` CHECK(`quantity` > 0)
);
--> statement-breakpoint
CREATE INDEX `idx_subscription_allocations_invoice` ON `subscription_inventory_allocations` (`provider_invoice_ref`);
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_fields`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN (
	NEW.`status` = 'scheduled' AND (NEW.`assigned_employee_ref` IS NULL OR NEW.`scheduled_at` IS NULL)
) OR (
	NEW.`status` = 'out_for_delivery' AND NEW.`assigned_employee_ref` IS NULL
) OR (
	NEW.`status` = 'delivered' AND (
		NEW.`assigned_employee_ref` IS NULL OR NEW.`delivered_at` IS NULL OR NEW.`id_type_checked` IS NULL OR
		NEW.`recipient_age_checked_at` IS NULL OR NEW.`address_verified_at` IS NULL
	)
) OR (
	NEW.`status` = 'failed' AND (NEW.`assigned_employee_ref` IS NULL OR NEW.`failed_reason` IS NULL)
)
BEGIN
	SELECT RAISE(ABORT, 'delivery_status_fields_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_transition`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NOT (
	(OLD.`status` = 'pending' AND NEW.`status` IN ('scheduled', 'cancelled')) OR
	(OLD.`status` = 'scheduled' AND NEW.`status` IN ('out_for_delivery', 'cancelled')) OR
	(OLD.`status` = 'out_for_delivery' AND NEW.`status` IN ('delivered', 'failed')) OR
	(OLD.`status` = 'failed' AND NEW.`status` = 'scheduled')
)
BEGIN
	SELECT RAISE(ABORT, 'delivery_status_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_sync`
AFTER UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status`
BEGIN
	UPDATE `orders`
	SET `status` = CASE NEW.`status`
		WHEN 'scheduled' THEN 'scheduled'
		WHEN 'out_for_delivery' THEN 'out_for_delivery'
		WHEN 'delivered' THEN 'delivered'
		WHEN 'failed' THEN 'failed_delivery'
		WHEN 'cancelled' THEN CASE WHEN `status` IN ('refunded', 'disputed') THEN `status` ELSE 'cancelled' END
		ELSE `status`
	END,
	`updated_at` = NEW.`updated_at`
	WHERE `id` = NEW.`order_id`;

	INSERT INTO `audit_events` (`id`, `actor_ref`, `action`, `object_type`, `object_ref`, `metadata_json`, `occurred_at`)
	VALUES (
		lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' ||
			substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
		'operator:' || COALESCE(NEW.`assigned_employee_ref`, 'system'),
		'delivery.' || NEW.`status`,
		'order',
		NEW.`order_id`,
		json_object('deliveryId', NEW.`id`, 'from', OLD.`status`, 'to', NEW.`status`),
		NEW.`updated_at`
	);
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_inventory`
BEFORE INSERT ON `subscription_inventory_allocations`
BEGIN
	SELECT CASE WHEN NOT EXISTS (
		SELECT 1 FROM `inventory_lots`
		WHERE `id` = NEW.`lot_id` AND `sku` = NEW.`sku` AND `quantity_available` >= NEW.`quantity`
			AND (`expires_at` IS NULL OR `expires_at` > NEW.`created_at`)
	) THEN RAISE(ABORT, 'subscription_inventory_unavailable') END;
	SELECT CASE WHEN NOT EXISTS (
		SELECT 1 FROM `subscription_renewal_claims`
		WHERE `provider_invoice_ref` = NEW.`provider_invoice_ref` AND `status` = 'processing'
	) THEN RAISE(ABORT, 'subscription_renewal_not_processing') END;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_consume`
AFTER INSERT ON `subscription_inventory_allocations`
BEGIN
	UPDATE `inventory_lots`
	SET `quantity_available` = `quantity_available` - NEW.`quantity`, `updated_at` = NEW.`created_at`
	WHERE `id` = NEW.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_immutable_update`
BEFORE UPDATE ON `subscription_inventory_allocations`
BEGIN
	SELECT RAISE(ABORT, 'subscription_allocation_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_immutable_delete`
BEFORE DELETE ON `subscription_inventory_allocations`
BEGIN
	SELECT RAISE(ABORT, 'subscription_allocation_immutable');
END;
--> statement-breakpoint
PRAGMA optimize;
