CREATE TABLE `maintenance_state` (
	`id` integer PRIMARY KEY NOT NULL,
	`status` text NOT NULL,
	`started_at` integer NOT NULL,
	`completed_at` integer,
	`last_error_code` text,
	`updated_at` integer NOT NULL,
	CONSTRAINT "ck_maintenance_state_singleton" CHECK("maintenance_state"."id" = 1),
	CONSTRAINT "ck_maintenance_state_status" CHECK("maintenance_state"."status" IN ('running', 'succeeded', 'failed'))
);
--> statement-breakpoint
PRAGMA defer_foreign_keys=ON;--> statement-breakpoint
CREATE TABLE `__new_commerce_outbox` (
	`id` text PRIMARY KEY NOT NULL,
	`subject_ref` text NOT NULL,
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
	CONSTRAINT "ck_commerce_outbox_kind" CHECK("__new_commerce_outbox"."kind" IN ('order_confirmation', 'operator_new_order', 'operator_paid_exception', 'delivery_update')),
	CONSTRAINT "ck_commerce_outbox_status" CHECK("__new_commerce_outbox"."status" IN ('pending', 'sending', 'sent', 'failed')),
	CONSTRAINT "ck_commerce_outbox_attempts" CHECK("__new_commerce_outbox"."attempts" BETWEEN 0 AND 12)
);
--> statement-breakpoint
INSERT INTO `__new_commerce_outbox`("id", "subject_ref", "kind", "payload_cipher", "payload_iv", "pii_key_version", "status", "attempts", "next_attempt_at", "last_error_code", "created_at", "sent_at") SELECT "id", "subject_ref", "kind", "payload_cipher", "payload_iv", "pii_key_version", "status", "attempts", "next_attempt_at", "last_error_code", "created_at", "sent_at" FROM `commerce_outbox`;--> statement-breakpoint
DROP TABLE `commerce_outbox`;--> statement-breakpoint
ALTER TABLE `__new_commerce_outbox` RENAME TO `commerce_outbox`;--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_subject_kind` ON `commerce_outbox` (`subject_ref`,`kind`);--> statement-breakpoint
CREATE INDEX `idx_commerce_outbox_status_attempt` ON `commerce_outbox` (`status`,`next_attempt_at`);
--> statement-breakpoint
DROP TRIGGER `trg_delivery_status_transition`;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_transition`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NOT (
	(OLD.`status` = 'pending' AND NEW.`status` IN ('scheduled', 'cancelled')) OR
	(OLD.`status` = 'scheduled' AND NEW.`status` IN ('out_for_delivery', 'cancelled')) OR
	(OLD.`status` = 'out_for_delivery' AND NEW.`status` IN ('delivered', 'failed', 'cancelled')) OR
	(OLD.`status` = 'failed' AND NEW.`status` IN ('scheduled', 'cancelled'))
)
BEGIN
	SELECT RAISE(ABORT, 'delivery_status_transition_invalid');
END;
--> statement-breakpoint
DROP TRIGGER `trg_delivery_status_sync`;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_sync`
AFTER UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status`
BEGIN
	UPDATE `orders`
	SET `status` = CASE
		WHEN `status` IN ('refunded', 'disputed') THEN `status`
		ELSE CASE NEW.`status`
			WHEN 'scheduled' THEN 'scheduled'
			WHEN 'out_for_delivery' THEN 'out_for_delivery'
			WHEN 'delivered' THEN 'delivered'
			WHEN 'failed' THEN 'failed_delivery'
			WHEN 'cancelled' THEN 'cancelled'
			ELSE `status`
		END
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
DROP TRIGGER `trg_subscription_allocation_inventory`;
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
