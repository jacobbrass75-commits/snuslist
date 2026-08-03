CREATE TABLE `audit_events` (
	`id` text PRIMARY KEY NOT NULL,
	`actor_ref` text NOT NULL,
	`action` text NOT NULL,
	`object_type` text NOT NULL,
	`object_ref` text NOT NULL,
	`metadata_json` text DEFAULT '{}' NOT NULL,
	`occurred_at` integer NOT NULL,
	CONSTRAINT "ck_audit_metadata_json" CHECK(json_valid("audit_events"."metadata_json"))
);
--> statement-breakpoint
CREATE INDEX `idx_audit_object_occurred` ON `audit_events` (`object_type`,`object_ref`,`occurred_at`);--> statement-breakpoint
CREATE TABLE `catalog_prices` (
	`sku` text NOT NULL,
	`provider` text NOT NULL,
	`mode` text NOT NULL,
	`price_ref` text NOT NULL,
	`unit_amount` integer NOT NULL,
	`currency` text DEFAULT 'usd' NOT NULL,
	`tax_rate_ref` text,
	`active` integer DEFAULT false NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`sku`, `provider`, `mode`),
	FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ck_catalog_price_mode" CHECK("catalog_prices"."mode" IN ('one_time', 'subscription')),
	CONSTRAINT "ck_catalog_price_amount" CHECK("catalog_prices"."unit_amount" > 0),
	CONSTRAINT "ck_catalog_price_currency" CHECK("catalog_prices"."currency" = 'usd')
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_catalog_prices_provider_ref` ON `catalog_prices` (`provider`,`price_ref`);--> statement-breakpoint
CREATE TABLE `catalog_skus` (
	`sku` text PRIMARY KEY NOT NULL,
	`display_name` text NOT NULL,
	`brand` text NOT NULL,
	`country_of_manufacture` text NOT NULL,
	`product_class` text NOT NULL,
	`flavor` text NOT NULL,
	`format` text NOT NULL,
	`strength_mg` integer NOT NULL,
	`pouches_per_can` integer NOT NULL,
	`max_quantity` integer DEFAULT 12 NOT NULL,
	`active` integer DEFAULT false NOT NULL,
	`marketing_authority_ref` text NOT NULL,
	`authority_checked_at` integer NOT NULL,
	`authority_review_expires_at` integer NOT NULL,
	`distributor_sku` text NOT NULL,
	`tax_class` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_catalog_strength" CHECK("catalog_skus"."strength_mg" > 0),
	CONSTRAINT "ck_catalog_pouch_count" CHECK("catalog_skus"."pouches_per_can" > 0),
	CONSTRAINT "ck_catalog_max_quantity" CHECK("catalog_skus"."max_quantity" BETWEEN 1 AND 24),
	CONSTRAINT "ck_catalog_class" CHECK("catalog_skus"."product_class" IN ('nicotine_pouch', 'snus'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_catalog_distributor_sku` ON `catalog_skus` (`distributor_sku`);--> statement-breakpoint
CREATE INDEX `idx_catalog_active_review` ON `catalog_skus` (`active`,`authority_review_expires_at`);--> statement-breakpoint
CREATE TABLE `checkout_attempts` (
	`id` text PRIMARY KEY NOT NULL,
	`flow_id` text NOT NULL,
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
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	FOREIGN KEY (`flow_id`) REFERENCES `checkout_flows`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_checkout_status" CHECK("checkout_attempts"."status" IN ('pending', 'created', 'paid', 'expired', 'failed', 'refunded')),
	CONSTRAINT "ck_checkout_mode" CHECK("checkout_attempts"."mode" IN ('one_time', 'subscription')),
	CONSTRAINT "ck_checkout_currency" CHECK("checkout_attempts"."currency" = 'usd'),
	CONSTRAINT "ck_checkout_amounts" CHECK("checkout_attempts"."subtotal_amount" >= 0 AND "checkout_attempts"."discount_amount" >= 0 AND "checkout_attempts"."delivery_amount" >= 0 AND "checkout_attempts"."tax_amount" >= 0 AND "checkout_attempts"."total_amount" >= 0)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_idempotency_hash` ON `checkout_attempts` (`idempotency_hash`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_provider_session` ON `checkout_attempts` (`payment_provider`,`provider_session_id`);--> statement-breakpoint
CREATE INDEX `idx_checkout_status_expiry` ON `checkout_attempts` (`status`,`expires_at`);--> statement-breakpoint
CREATE TABLE `checkout_flows` (
	`id` text PRIMARY KEY NOT NULL,
	`cookie_secret_hash` text NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_flow_cookie_hash` ON `checkout_flows` (`cookie_secret_hash`);--> statement-breakpoint
CREATE TABLE `checkout_lines` (
	`checkout_id` text NOT NULL,
	`sku` text NOT NULL,
	`quantity` integer NOT NULL,
	`unit_amount` integer NOT NULL,
	`price_ref` text NOT NULL,
	PRIMARY KEY(`checkout_id`, `sku`),
	FOREIGN KEY (`checkout_id`) REFERENCES `checkout_attempts`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_checkout_line_quantity" CHECK("checkout_lines"."quantity" BETWEEN 1 AND 24),
	CONSTRAINT "ck_checkout_line_amount" CHECK("checkout_lines"."unit_amount" > 0)
);
--> statement-breakpoint
CREATE TABLE `compliance_controls` (
	`control` text PRIMARY KEY NOT NULL,
	`approved` integer DEFAULT false NOT NULL,
	`jurisdiction` text NOT NULL,
	`evidence_ref` text NOT NULL,
	`approved_at` integer NOT NULL,
	`expires_at` integer,
	`last_reviewed_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `idx_compliance_controls_approved_expiry` ON `compliance_controls` (`approved`,`expires_at`);--> statement-breakpoint
CREATE TABLE `consents` (
	`id` text PRIMARY KEY NOT NULL,
	`subject_ref` text NOT NULL,
	`purpose` text NOT NULL,
	`policy_version` text NOT NULL,
	`granted_at` integer NOT NULL,
	`withdrawn_at` integer,
	CONSTRAINT "ck_consent_purpose" CHECK("consents"."purpose" IN ('email_marketing', 'sms_marketing', 'recurring_charge', 'privacy_terms'))
);
--> statement-breakpoint
CREATE INDEX `idx_consents_subject_purpose` ON `consents` (`subject_ref`,`purpose`);--> statement-breakpoint
CREATE TABLE `deliveries` (
	`id` text PRIMARY KEY NOT NULL,
	`order_id` text NOT NULL,
	`invoice_number` text NOT NULL,
	`order_received_at` integer NOT NULL,
	`assigned_employee_ref` text,
	`scheduled_at` integer,
	`delivered_at` integer,
	`id_type_checked` text,
	`status` text DEFAULT 'pending' NOT NULL,
	`failed_reason` text,
	`delivery_address_cipher` text NOT NULL,
	`delivery_address_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`retention_delete_at` integer NOT NULL,
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_deliveries_status" CHECK("deliveries"."status" IN ('pending', 'scheduled', 'out_for_delivery', 'delivered', 'failed', 'cancelled'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_deliveries_order` ON `deliveries` (`order_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_deliveries_invoice` ON `deliveries` (`invoice_number`);--> statement-breakpoint
CREATE INDEX `idx_deliveries_status_scheduled` ON `deliveries` (`status`,`scheduled_at`);--> statement-breakpoint
CREATE TABLE `delivery_zones` (
	`id` text PRIMARY KEY NOT NULL,
	`postal_code` text NOT NULL,
	`locality` text NOT NULL,
	`zone_version` text NOT NULL,
	`status` text DEFAULT 'disabled' NOT NULL,
	`delivery_day` text,
	`order_cutoff` text,
	`effective_at` integer NOT NULL,
	`expires_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_delivery_zone_postal" CHECK(length("delivery_zones"."postal_code") = 5),
	CONSTRAINT "ck_delivery_zone_status" CHECK("delivery_zones"."status" IN ('active', 'disabled'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_delivery_zone_postal_version` ON `delivery_zones` (`postal_code`,`zone_version`);--> statement-breakpoint
CREATE INDEX `idx_delivery_zones_status` ON `delivery_zones` (`status`,`postal_code`);--> statement-breakpoint
CREATE TABLE `inventory_lots` (
	`id` text PRIMARY KEY NOT NULL,
	`sku` text NOT NULL,
	`lot_code` text NOT NULL,
	`supplier_invoice_ref` text NOT NULL,
	`quantity_received` integer NOT NULL,
	`quantity_available` integer NOT NULL,
	`received_at` integer NOT NULL,
	`expires_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_inventory_received" CHECK("inventory_lots"."quantity_received" >= 0),
	CONSTRAINT "ck_inventory_available" CHECK("inventory_lots"."quantity_available" >= 0 AND "inventory_lots"."quantity_available" <= "inventory_lots"."quantity_received")
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_lot_code` ON `inventory_lots` (`sku`,`lot_code`);--> statement-breakpoint
CREATE INDEX `idx_inventory_lots_available_expiry` ON `inventory_lots` (`sku`,`quantity_available`,`expires_at`);--> statement-breakpoint
CREATE TABLE `inventory_reservations` (
	`id` text PRIMARY KEY NOT NULL,
	`checkout_id` text NOT NULL,
	`lot_id` text NOT NULL,
	`quantity` integer NOT NULL,
	`status` text DEFAULT 'reserved' NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`released_at` integer,
	`consumed_at` integer,
	FOREIGN KEY (`checkout_id`) REFERENCES `checkout_attempts`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`lot_id`) REFERENCES `inventory_lots`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_inventory_reservation_quantity" CHECK("inventory_reservations"."quantity" > 0),
	CONSTRAINT "ck_inventory_reservation_status" CHECK("inventory_reservations"."status" IN ('reserved', 'released', 'consumed', 'expired'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_reservation_checkout_lot` ON `inventory_reservations` (`checkout_id`,`lot_id`);--> statement-breakpoint
CREATE INDEX `idx_inventory_reservations_status_expiry` ON `inventory_reservations` (`status`,`expires_at`);--> statement-breakpoint
CREATE TABLE `order_items` (
	`order_id` text NOT NULL,
	`sku` text NOT NULL,
	`product_name` text NOT NULL,
	`quantity` integer NOT NULL,
	`unit_amount` integer NOT NULL,
	`lot_id` text NOT NULL,
	PRIMARY KEY(`order_id`, `sku`, `lot_id`),
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`lot_id`) REFERENCES `inventory_lots`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_order_item_quantity" CHECK("order_items"."quantity" > 0),
	CONSTRAINT "ck_order_item_amount" CHECK("order_items"."unit_amount" > 0)
);
--> statement-breakpoint
CREATE TABLE `orders` (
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
	CONSTRAINT "ck_orders_status" CHECK("orders"."status" IN ('paid_pending_review', 'scheduled', 'out_for_delivery', 'delivered', 'failed_delivery', 'cancelled', 'refunded')),
	CONSTRAINT "ck_orders_currency" CHECK("orders"."currency" = 'usd'),
	CONSTRAINT "ck_orders_amounts" CHECK("orders"."subtotal_amount" >= 0 AND "orders"."discount_amount" >= 0 AND "orders"."delivery_amount" >= 0 AND "orders"."tax_amount" >= 0 AND "orders"."total_amount" >= 0)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_checkout` ON `orders` (`checkout_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_orders_provider_payment` ON `orders` (`payment_provider`,`provider_payment_ref`);--> statement-breakpoint
CREATE INDEX `idx_orders_status_created` ON `orders` (`status`,`created_at`);--> statement-breakpoint
CREATE TABLE `payment_events` (
	`provider` text NOT NULL,
	`event_id` text NOT NULL,
	`event_type` text NOT NULL,
	`payload_hash` text NOT NULL,
	`status` text DEFAULT 'received' NOT NULL,
	`received_at` integer NOT NULL,
	`processed_at` integer,
	`error_code` text,
	PRIMARY KEY(`provider`, `event_id`),
	CONSTRAINT "ck_payment_event_status" CHECK("payment_events"."status" IN ('received', 'processed', 'failed', 'ignored'))
);
--> statement-breakpoint
CREATE INDEX `idx_payment_events_status_received` ON `payment_events` (`status`,`received_at`);--> statement-breakpoint
CREATE TABLE `promotions` (
	`id` text PRIMARY KEY NOT NULL,
	`code` text NOT NULL,
	`kind` text NOT NULL,
	`configuration_json` text NOT NULL,
	`status` text DEFAULT 'disabled' NOT NULL,
	`starts_at` integer,
	`ends_at` integer,
	`compliance_evidence_ref` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_promotion_kind" CHECK("promotions"."kind" IN ('fixed_bundle', 'percent_off', 'amount_off')),
	CONSTRAINT "ck_promotion_status" CHECK("promotions"."status" IN ('disabled', 'scheduled', 'active', 'ended')),
	CONSTRAINT "ck_promotion_configuration" CHECK(json_valid("promotions"."configuration_json"))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_promotions_code` ON `promotions` (`code`);--> statement-breakpoint
CREATE INDEX `idx_promotions_status_window` ON `promotions` (`status`,`starts_at`,`ends_at`);--> statement-breakpoint
CREATE TABLE `rate_limits` (
	`key_hash` text NOT NULL,
	`bucket` integer NOT NULL,
	`hits` integer DEFAULT 1 NOT NULL,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`key_hash`, `bucket`),
	CONSTRAINT "ck_rate_limit_hits" CHECK("rate_limits"."hits" > 0)
);
--> statement-breakpoint
CREATE TABLE `site_settings` (
	`id` integer PRIMARY KEY NOT NULL,
	`waitlist_capacity` integer DEFAULT 100 NOT NULL,
	`waitlist_open` integer DEFAULT true NOT NULL,
	`marketing_consent_version` text NOT NULL,
	`privacy_policy_version` text NOT NULL,
	`terms_version` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_site_settings_singleton" CHECK("site_settings"."id" = 1),
	CONSTRAINT "ck_site_settings_capacity" CHECK("site_settings"."waitlist_capacity" BETWEEN 1 AND 10000)
);
--> statement-breakpoint
CREATE TABLE `subscriptions` (
	`id` text PRIMARY KEY NOT NULL,
	`order_id` text NOT NULL,
	`payment_provider` text NOT NULL,
	`provider_subscription_ref` text NOT NULL,
	`status` text NOT NULL,
	`cadence_days` integer DEFAULT 30 NOT NULL,
	`terms_version` text NOT NULL,
	`next_charge_at` integer,
	`cancel_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_subscription_status" CHECK("subscriptions"."status" IN ('active', 'paused', 'past_due', 'cancelled', 'ended')),
	CONSTRAINT "ck_subscription_cadence" CHECK("subscriptions"."cadence_days" BETWEEN 7 AND 365)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscriptions_provider_ref` ON `subscriptions` (`payment_provider`,`provider_subscription_ref`);--> statement-breakpoint
CREATE TABLE `verification_grants` (
	`id` text PRIMARY KEY NOT NULL,
	`flow_id` text NOT NULL,
	`kind` text NOT NULL,
	`provider` text NOT NULL,
	`provider_ref` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`zone_id` text,
	`payload_key_version` integer,
	`payload_cipher` text,
	`payload_iv` text,
	`verified_at` integer,
	`expires_at` integer NOT NULL,
	`consumed_at` integer,
	FOREIGN KEY (`flow_id`) REFERENCES `checkout_flows`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`zone_id`) REFERENCES `delivery_zones`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_verification_kind" CHECK("verification_grants"."kind" IN ('age', 'delivery')),
	CONSTRAINT "ck_verification_status" CHECK("verification_grants"."status" IN ('pending', 'verified', 'failed', 'consumed', 'expired'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_verification_provider_ref` ON `verification_grants` (`provider`,`provider_ref`);--> statement-breakpoint
CREATE INDEX `idx_verification_flow_kind_status` ON `verification_grants` (`flow_id`,`kind`,`status`);--> statement-breakpoint
CREATE TABLE `waitlist_events` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`kind` text NOT NULL,
	`consent_version` text,
	`occurred_at` integer NOT NULL,
	FOREIGN KEY (`member_id`) REFERENCES `waitlist_members`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ck_waitlist_event_kind" CHECK("waitlist_events"."kind" IN ('joined', 'confirmed', 'reconsented', 'unsubscribed', 'deleted'))
);
--> statement-breakpoint
CREATE INDEX `idx_waitlist_events_member` ON `waitlist_events` (`member_id`,`occurred_at`);--> statement-breakpoint
CREATE TABLE `waitlist_members` (
	`id` text PRIMARY KEY NOT NULL,
	`email_lookup_hmac` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`email_cipher` text NOT NULL,
	`email_iv` text NOT NULL,
	`first_name_cipher` text,
	`first_name_iv` text,
	`postal_code` text NOT NULL,
	`lanes_json` text DEFAULT '[]' NOT NULL,
	`cadence` text DEFAULT 'drops' NOT NULL,
	`invite_code_hmac` text,
	`age_attested_at` integer NOT NULL,
	`consent_version` text NOT NULL,
	`consent_at` integer NOT NULL,
	`confirmation_token_hash` text,
	`confirmation_expires_at` integer,
	`unsubscribe_token_hash` text NOT NULL,
	`confirmed_at` integer,
	`status` text DEFAULT 'pending' NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`unsubscribed_at` integer,
	`retention_delete_at` integer,
	CONSTRAINT "ck_waitlist_postal_code" CHECK(length("waitlist_members"."postal_code") = 5),
	CONSTRAINT "ck_waitlist_cadence" CHECK("waitlist_members"."cadence" IN ('drops', 'monthly')),
	CONSTRAINT "ck_waitlist_status" CHECK("waitlist_members"."status" IN ('pending', 'active', 'unsubscribed', 'deleted')),
	CONSTRAINT "ck_waitlist_lanes_json" CHECK(json_valid("waitlist_members"."lanes_json"))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_waitlist_email_hmac` ON `waitlist_members` (`email_lookup_hmac`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_waitlist_unsubscribe_token` ON `waitlist_members` (`unsubscribe_token_hash`);--> statement-breakpoint
CREATE INDEX `idx_waitlist_status_created` ON `waitlist_members` (`status`,`created_at`);--> statement-breakpoint
CREATE INDEX `idx_waitlist_postal_code` ON `waitlist_members` (`postal_code`);
--> statement-breakpoint
INSERT INTO `site_settings` (
	`id`,
	`waitlist_capacity`,
	`waitlist_open`,
	`marketing_consent_version`,
	`privacy_policy_version`,
	`terms_version`,
	`created_at`,
	`updated_at`
) VALUES (1, 100, true, 'waitlist-2026-08-02', 'preview-2026-08-02', 'preview-2026-08-02', unixepoch() * 1000, unixepoch() * 1000);
--> statement-breakpoint
PRAGMA optimize;
