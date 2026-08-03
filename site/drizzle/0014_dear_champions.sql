DROP TRIGGER `trg_subscription_allocation_inventory`;--> statement-breakpoint
CREATE TABLE `__ck_0014_legacy_paid_exceptions_clean` (
	`clean` integer NOT NULL,
	CONSTRAINT `ck_0014_legacy_paid_exceptions_clean` CHECK (`clean` = 1)
);--> statement-breakpoint
INSERT INTO `__ck_0014_legacy_paid_exceptions_clean` (`clean`)
SELECT CASE WHEN COUNT(*) = 0 THEN 1 ELSE 0 END
FROM `subscription_renewal_claims`
WHERE `status` = 'paid_exception';--> statement-breakpoint
DROP TABLE `__ck_0014_legacy_paid_exceptions_clean`;--> statement-breakpoint
PRAGMA defer_foreign_keys=ON;--> statement-breakpoint
CREATE TABLE `__new_subscription_renewal_claims` (
	`provider_invoice_ref` text PRIMARY KEY NOT NULL,
	`subscription_id` text NOT NULL,
	`event_id` text NOT NULL,
	`provider_payment_ref` text,
	`amount_total` integer,
	`currency` text,
	`refunded_amount` integer DEFAULT 0 NOT NULL,
	`financial_status` text DEFAULT 'paid' NOT NULL,
	`status` text NOT NULL,
	`error_code` text,
	`claimed_at` integer NOT NULL,
	`processed_at` integer,
	`resolved_at` integer,
	FOREIGN KEY (`subscription_id`) REFERENCES `subscriptions`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "ck_subscription_renewal_status" CHECK("__new_subscription_renewal_claims"."status" IN ('processing', 'fulfilled', 'paid_exception')),
	CONSTRAINT "ck_subscription_renewal_financial_status" CHECK("__new_subscription_renewal_claims"."financial_status" IN ('paid', 'partially_refunded', 'refunded', 'disputed', 'resolved')),
	CONSTRAINT "ck_subscription_renewal_amounts" CHECK("__new_subscription_renewal_claims"."refunded_amount" >= 0 AND ("__new_subscription_renewal_claims"."amount_total" IS NULL OR "__new_subscription_renewal_claims"."refunded_amount" <= "__new_subscription_renewal_claims"."amount_total"))
);
--> statement-breakpoint
INSERT INTO `__new_subscription_renewal_claims`("provider_invoice_ref", "subscription_id", "event_id", "provider_payment_ref", "amount_total", "currency", "refunded_amount", "financial_status", "status", "error_code", "claimed_at", "processed_at", "resolved_at")
SELECT "provider_invoice_ref", "subscription_id", "event_id", NULL, NULL, NULL, 0, 'paid', "status", "error_code", "claimed_at", "processed_at", NULL
FROM `subscription_renewal_claims`;--> statement-breakpoint
DROP TABLE `subscription_renewal_claims`;--> statement-breakpoint
ALTER TABLE `__new_subscription_renewal_claims` RENAME TO `subscription_renewal_claims`;--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_event` ON `subscription_renewal_claims` (`event_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_payment` ON `subscription_renewal_claims` (`provider_payment_ref`);
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_inventory`
BEFORE INSERT ON `subscription_inventory_allocations`
BEGIN
	SELECT RAISE(ABORT, 'subscription_inventory_unavailable') WHERE NOT EXISTS (
		SELECT 1 FROM `inventory_lots` lot JOIN `catalog_skus` sku ON sku.`sku` = lot.`sku`
		WHERE lot.`id` = NEW.`lot_id` AND lot.`sku` = NEW.`sku` AND lot.`quantity_available` >= NEW.`quantity`
			AND (lot.`expires_at` IS NULL OR lot.`expires_at` > NEW.`created_at` + 1209600000)
			AND length(trim(lot.`supplier_invoice_ref`)) > 0 AND length(trim(lot.`lot_code`)) > 0
			AND sku.`active` = 1 AND sku.`authority_review_expires_at` > NEW.`created_at` + 1209600000
			AND length(trim(sku.`marketing_authority_ref`)) > 0 AND length(trim(sku.`distributor_sku`)) > 0
	);
	SELECT RAISE(ABORT, 'subscription_renewal_not_processing') WHERE NOT EXISTS (
		SELECT 1 FROM `subscription_renewal_claims`
		WHERE `provider_invoice_ref` = NEW.`provider_invoice_ref` AND `status` = 'processing'
	);
END;
--> statement-breakpoint
PRAGMA optimize;
