PRAGMA defer_foreign_keys=ON;--> statement-breakpoint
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
	CONSTRAINT "ck_checkout_amounts" CHECK("__new_checkout_attempts"."subtotal_amount" >= 0 AND "__new_checkout_attempts"."discount_amount" >= 0 AND "__new_checkout_attempts"."discount_amount" <= "__new_checkout_attempts"."subtotal_amount" AND "__new_checkout_attempts"."delivery_amount" >= 0 AND "__new_checkout_attempts"."tax_amount" >= 0 AND "__new_checkout_attempts"."total_amount" = "__new_checkout_attempts"."subtotal_amount" - "__new_checkout_attempts"."discount_amount" + "__new_checkout_attempts"."delivery_amount" + "__new_checkout_attempts"."tax_amount")
);
--> statement-breakpoint
INSERT INTO `__new_checkout_attempts`("id", "flow_id", "age_grant_id", "delivery_grant_id", "delivery_zone_id", "idempotency_hash", "request_fingerprint", "payment_provider", "provider_session_id", "provider_session_url", "status", "mode", "subtotal_amount", "discount_amount", "delivery_amount", "tax_amount", "total_amount", "currency", "privacy_policy_version", "terms_version", "created_at", "updated_at", "expires_at") SELECT "id", "flow_id", "age_grant_id", "delivery_grant_id", "delivery_zone_id", "idempotency_hash", "request_fingerprint", "payment_provider", "provider_session_id", "provider_session_url", "status", "mode", "subtotal_amount", "discount_amount", "delivery_amount", "tax_amount", "total_amount", "currency", "privacy_policy_version", "terms_version", "created_at", "updated_at", "expires_at" FROM `checkout_attempts`;--> statement-breakpoint
DROP TABLE `checkout_attempts`;--> statement-breakpoint
ALTER TABLE `__new_checkout_attempts` RENAME TO `checkout_attempts`;--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_idempotency_hash` ON `checkout_attempts` (`idempotency_hash`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_provider_session` ON `checkout_attempts` (`payment_provider`,`provider_session_id`);--> statement-breakpoint
CREATE INDEX `idx_checkout_status_expiry` ON `checkout_attempts` (`status`,`expires_at`);--> statement-breakpoint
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
	CONSTRAINT "ck_orders_status" CHECK("__new_orders"."status" IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'delivered', 'failed_delivery', 'cancelled', 'refunded')),
	CONSTRAINT "ck_orders_currency" CHECK("__new_orders"."currency" = 'usd'),
	CONSTRAINT "ck_orders_amounts" CHECK("__new_orders"."subtotal_amount" >= 0 AND "__new_orders"."discount_amount" >= 0 AND "__new_orders"."discount_amount" <= "__new_orders"."subtotal_amount" AND "__new_orders"."delivery_amount" >= 0 AND "__new_orders"."tax_amount" >= 0 AND "__new_orders"."total_amount" = "__new_orders"."subtotal_amount" - "__new_orders"."discount_amount" + "__new_orders"."delivery_amount" + "__new_orders"."tax_amount")
);
--> statement-breakpoint
INSERT INTO `__new_orders`("id", "checkout_id", "payment_provider", "provider_payment_ref", "customer_email_cipher", "customer_email_iv", "customer_phone_cipher", "customer_phone_iv", "delivery_address_cipher", "delivery_address_iv", "pii_key_version", "service_zip", "age_verification_ref", "source_retail_location_id", "status", "subtotal_amount", "discount_amount", "delivery_amount", "tax_amount", "total_amount", "currency", "privacy_policy_version", "terms_version", "created_at", "updated_at", "retention_delete_at") SELECT "id", "checkout_id", "payment_provider", "provider_payment_ref", "customer_email_cipher", "customer_email_iv", "customer_phone_cipher", "customer_phone_iv", "delivery_address_cipher", "delivery_address_iv", "pii_key_version", "service_zip", "age_verification_ref", "source_retail_location_id", "status", "subtotal_amount", "discount_amount", "delivery_amount", "tax_amount", "total_amount", "currency", "privacy_policy_version", "terms_version", "created_at", "updated_at", "retention_delete_at" FROM `orders`;--> statement-breakpoint
DROP TABLE `orders`;--> statement-breakpoint
ALTER TABLE `__new_orders` RENAME TO `orders`;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_checkout` ON `orders` (`checkout_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_provider_payment` ON `orders` (`payment_provider`,`provider_payment_ref`);--> statement-breakpoint
CREATE INDEX `idx_orders_status_created` ON `orders` (`status`,`created_at`);
--> statement-breakpoint
PRAGMA optimize;
