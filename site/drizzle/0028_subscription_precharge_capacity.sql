CREATE TABLE `__ck_0028_no_collectible_legacy_subscriptions` (
  `collectible_subscription_count` integer NOT NULL,
  CONSTRAINT `ck_0028_no_collectible_legacy_subscriptions` CHECK (`collectible_subscription_count` = 0)
);
--> statement-breakpoint
INSERT INTO `__ck_0028_no_collectible_legacy_subscriptions` (`collectible_subscription_count`)
SELECT COUNT(*) FROM `subscriptions` WHERE `status` IN ('active', 'paused', 'past_due');
--> statement-breakpoint
DROP TABLE `__ck_0028_no_collectible_legacy_subscriptions`;
--> statement-breakpoint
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
  CONSTRAINT `ck_commerce_outbox_kind` CHECK (`kind` IN (
    'order_confirmation', 'operator_new_order', 'operator_paid_exception', 'delivery_update',
    'subscription_payment_failure', 'operator_subscription_payment_failure'
  )),
  CONSTRAINT `ck_commerce_outbox_status` CHECK (`status` IN ('pending', 'sending', 'sent', 'failed')),
  CONSTRAINT `ck_commerce_outbox_attempts` CHECK (`attempts` BETWEEN 0 AND 12)
);
--> statement-breakpoint
INSERT INTO `__new_commerce_outbox` (
  `id`, `subject_ref`, `kind`, `payload_cipher`, `payload_iv`, `pii_key_version`,
  `status`, `attempts`, `next_attempt_at`, `last_error_code`, `created_at`, `sent_at`
)
SELECT
  `id`, `subject_ref`, `kind`, `payload_cipher`, `payload_iv`, `pii_key_version`,
  `status`, `attempts`, `next_attempt_at`, `last_error_code`, `created_at`, `sent_at`
FROM `commerce_outbox`;
--> statement-breakpoint
DROP TABLE `commerce_outbox`;
--> statement-breakpoint
ALTER TABLE `__new_commerce_outbox` RENAME TO `commerce_outbox`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_subject_kind` ON `commerce_outbox` (`subject_ref`, `kind`);
--> statement-breakpoint
CREATE INDEX `idx_commerce_outbox_status_attempt` ON `commerce_outbox` (`status`, `next_attempt_at`);
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `collection_guarded` integer NOT NULL DEFAULT 0 CHECK (`collection_guarded` IN (0, 1));
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `collection_guarded_at` integer;
--> statement-breakpoint
ALTER TABLE `subscriptions` ADD COLUMN `renewal_scan_at` integer;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_collection_guard_insert`
BEFORE INSERT ON `subscriptions`
WHEN NOT (
  (NEW.`collection_guarded` = 0 AND NEW.`collection_guarded_at` IS NULL)
  OR (NEW.`collection_guarded` = 1 AND NEW.`collection_guarded_at` IS NOT NULL)
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_collection_guard_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_collection_guard_update`
BEFORE UPDATE OF `collection_guarded`, `collection_guarded_at` ON `subscriptions`
WHEN NOT (
  (NEW.`collection_guarded` = 0 AND NEW.`collection_guarded_at` IS NULL)
  OR (NEW.`collection_guarded` = 1 AND NEW.`collection_guarded_at` IS NOT NULL)
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_collection_guard_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_items_immutable_update`
BEFORE UPDATE ON `subscription_items`
BEGIN
  SELECT RAISE(ABORT, 'subscription_item_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_items_immutable_delete`
BEFORE DELETE ON `subscription_items`
BEGIN
  SELECT RAISE(ABORT, 'subscription_item_delete_forbidden');
END;
--> statement-breakpoint
CREATE TABLE `subscription_renewal_attempts` (
  `id` text PRIMARY KEY NOT NULL,
  `provider_invoice_ref` text NOT NULL,
  `subscription_id` text NOT NULL REFERENCES `subscriptions`(`id`),
  `created_event_id` text NOT NULL,
  `billing_period_start` integer NOT NULL,
  `billing_period_end` integer NOT NULL,
  `route_slot_id` text REFERENCES `delivery_route_slots`(`id`),
  `policy_evidence_ref` text NOT NULL,
  `manifest_digest` text NOT NULL,
  `subtotal_amount` integer NOT NULL,
  `delivery_amount` integer NOT NULL,
  `amount_total` integer,
  `currency` text NOT NULL DEFAULT 'usd',
  `provider_payment_ref` text,
  `status` text NOT NULL DEFAULT 'planning',
  `finalize_idempotency_key` text NOT NULL,
  `pay_idempotency_key` text NOT NULL,
  `void_idempotency_key` text NOT NULL,
  `lease_until` integer,
  `attempts` integer NOT NULL DEFAULT 0,
  `last_error_code` text,
  `processed_at` integer,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_subscription_renewal_attempt_period` CHECK (`billing_period_start` < `billing_period_end`),
  CONSTRAINT `ck_subscription_renewal_attempt_currency` CHECK (`currency` = 'usd'),
  CONSTRAINT `ck_subscription_renewal_attempt_amounts` CHECK (
    `subtotal_amount` >= 0 AND `delivery_amount` >= 0
    AND (`amount_total` IS NULL OR `amount_total` >= 0)
  ),
  CONSTRAINT `ck_subscription_renewal_attempt_digest` CHECK (length(`manifest_digest`) = 64),
  CONSTRAINT `ck_subscription_renewal_attempt_status` CHECK (`status` IN (
    'planning', 'held', 'finalize_dispatching', 'finalized', 'pay_dispatching', 'paid',
    'materializing', 'fulfilled', 'void_dispatching', 'voided', 'blocked', 'paid_exception'
  )),
  CONSTRAINT `ck_subscription_renewal_attempt_attempts` CHECK (`attempts` >= 0)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_attempt_invoice` ON `subscription_renewal_attempts` (`provider_invoice_ref`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_attempt_period` ON `subscription_renewal_attempts` (`subscription_id`, `billing_period_start`, `billing_period_end`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_attempt_created_event` ON `subscription_renewal_attempts` (`created_event_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_attempt_payment` ON `subscription_renewal_attempts` (`provider_payment_ref`) WHERE `provider_payment_ref` IS NOT NULL;
--> statement-breakpoint
CREATE INDEX `idx_subscription_renewal_attempt_status_lease` ON `subscription_renewal_attempts` (`status`, `lease_until`);
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_insert_valid`
BEFORE INSERT ON `subscription_renewal_attempts`
WHEN NEW.`status` != 'planning' OR NEW.`provider_payment_ref` IS NOT NULL OR NEW.`amount_total` IS NOT NULL
  OR NEW.`lease_until` IS NOT NULL OR NEW.`attempts` != 0 OR NEW.`processed_at` IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_attempt_insert_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_transition`
BEFORE UPDATE ON `subscription_renewal_attempts`
WHEN
  NEW.`id` != OLD.`id`
  OR NEW.`provider_invoice_ref` != OLD.`provider_invoice_ref`
  OR NEW.`subscription_id` != OLD.`subscription_id`
  OR NEW.`created_event_id` != OLD.`created_event_id`
  OR NEW.`billing_period_start` != OLD.`billing_period_start`
  OR NEW.`billing_period_end` != OLD.`billing_period_end`
  OR NEW.`route_slot_id` IS NOT OLD.`route_slot_id`
  OR NEW.`policy_evidence_ref` != OLD.`policy_evidence_ref`
  OR NEW.`manifest_digest` != OLD.`manifest_digest`
  OR NEW.`subtotal_amount` != OLD.`subtotal_amount`
  OR NEW.`delivery_amount` != OLD.`delivery_amount`
  OR NEW.`currency` != OLD.`currency`
  OR NEW.`finalize_idempotency_key` != OLD.`finalize_idempotency_key`
  OR NEW.`pay_idempotency_key` != OLD.`pay_idempotency_key`
  OR NEW.`void_idempotency_key` != OLD.`void_idempotency_key`
  OR NEW.`created_at` != OLD.`created_at`
  OR NOT (
    (OLD.`status` = 'planning' AND NEW.`status` IN ('planning', 'held', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'held' AND NEW.`status` IN ('held', 'finalize_dispatching', 'void_dispatching', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'finalize_dispatching' AND NEW.`status` IN ('finalize_dispatching', 'finalized', 'void_dispatching', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'finalized' AND NEW.`status` IN ('finalized', 'pay_dispatching', 'void_dispatching', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'pay_dispatching' AND NEW.`status` IN ('pay_dispatching', 'paid', 'void_dispatching', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'paid' AND NEW.`status` IN ('paid', 'materializing', 'paid_exception'))
    OR (OLD.`status` = 'materializing' AND NEW.`status` IN ('materializing', 'fulfilled', 'paid_exception'))
    OR (OLD.`status` = 'void_dispatching' AND NEW.`status` IN ('void_dispatching', 'voided', 'paid', 'blocked', 'paid_exception'))
    OR (OLD.`status` = 'blocked' AND NEW.`status` IN ('blocked', 'planning', 'finalize_dispatching', 'void_dispatching', 'paid_exception'))
    OR (OLD.`status` IN ('fulfilled', 'voided', 'paid_exception') AND NEW.`status` = OLD.`status`)
  )
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_attempt_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_payment_identity`
BEFORE UPDATE OF `status`, `provider_payment_ref`, `amount_total` ON `subscription_renewal_attempts`
WHEN NEW.`status` IN ('paid', 'materializing', 'fulfilled', 'paid_exception') AND (
  NEW.`provider_payment_ref` IS NULL OR NOT (
    NEW.`provider_payment_ref` GLOB 'pi_[A-Za-z0-9]*' OR NEW.`provider_payment_ref` GLOB 'in_[A-Za-z0-9]*'
  )
  OR NEW.`amount_total` IS NULL
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_payment_identity_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_payment_identity_immutable`
BEFORE UPDATE OF `provider_payment_ref`, `amount_total` ON `subscription_renewal_attempts`
WHEN (OLD.`provider_payment_ref` IS NOT NULL OR OLD.`amount_total` IS NOT NULL) AND (
  NEW.`provider_payment_ref` IS NOT OLD.`provider_payment_ref` OR NEW.`amount_total` IS NOT OLD.`amount_total`
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_payment_identity_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_immutable_delete`
BEFORE DELETE ON `subscription_renewal_attempts`
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_attempt_delete_forbidden');
END;
--> statement-breakpoint
CREATE TABLE `subscription_renewal_inventory_reservations` (
  `id` text PRIMARY KEY NOT NULL,
  `renewal_attempt_id` text NOT NULL REFERENCES `subscription_renewal_attempts`(`id`),
  `lot_id` text NOT NULL REFERENCES `inventory_lots`(`id`),
  `sku` text NOT NULL REFERENCES `catalog_skus`(`sku`),
  `quantity` integer NOT NULL,
  `status` text NOT NULL DEFAULT 'reserved',
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  `released_at` integer,
  `consumed_at` integer,
  CONSTRAINT `ck_subscription_renewal_inventory_quantity` CHECK (`quantity` > 0),
  CONSTRAINT `ck_subscription_renewal_inventory_status` CHECK (`status` IN ('reserved', 'released', 'consumed')),
  CONSTRAINT `ck_subscription_renewal_inventory_timestamps` CHECK (
    (`status` = 'reserved' AND `released_at` IS NULL AND `consumed_at` IS NULL)
    OR (`status` = 'released' AND `released_at` IS NOT NULL AND `consumed_at` IS NULL)
    OR (`status` = 'consumed' AND `released_at` IS NULL AND `consumed_at` IS NOT NULL)
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_renewal_inventory_lot` ON `subscription_renewal_inventory_reservations` (`renewal_attempt_id`, `lot_id`);
--> statement-breakpoint
CREATE INDEX `idx_subscription_renewal_inventory_status` ON `subscription_renewal_inventory_reservations` (`status`, `updated_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_before_insert`
BEFORE INSERT ON `subscription_renewal_inventory_reservations`
WHEN NEW.`status` = 'reserved' AND NOT EXISTS (
  SELECT 1
  FROM `subscription_renewal_attempts` attempt
  JOIN `subscriptions` subscription ON subscription.`id` = attempt.`subscription_id`
  JOIN `subscription_items` item ON item.`subscription_id` = subscription.`id` AND item.`sku` = NEW.`sku`
  JOIN `inventory_lots` lot ON lot.`id` = NEW.`lot_id` AND lot.`sku` = item.`sku`
  JOIN `inventory_lot_receipts` receipt ON receipt.`lot_id` = lot.`id`
  JOIN `catalog_skus` sku ON sku.`sku` = item.`sku`
  JOIN `catalog_prices` price ON price.`sku` = item.`sku`
  JOIN `delivery_route_slots` slot ON slot.`id` = attempt.`route_slot_id`
  JOIN `delivery_zones` zone ON zone.`id` = subscription.`delivery_zone_id` AND zone.`id` = slot.`zone_id`
  JOIN `retail_locations` location ON location.`id` = subscription.`source_retail_location_id` AND location.`id` = zone.`retail_location_id`
  WHERE attempt.`id` = NEW.`renewal_attempt_id`
    AND attempt.`status` = 'planning'
    AND subscription.`status` = 'active' AND subscription.`collection_guarded` = 1
    AND lot.`quantity_available` >= NEW.`quantity`
    AND lot.`expires_at` IS NOT NULL AND lot.`expires_at` > slot.`ends_at`
    AND length(trim(lot.`supplier_invoice_ref`)) BETWEEN 8 AND 200
    AND length(trim(lot.`lot_code`)) BETWEEN 2 AND 100
    AND sku.`active` = 1
    AND sku.`authority_review_expires_at` > slot.`ends_at`
    AND sku.`product_media_review_expires_at` > slot.`ends_at`
    AND length(trim(sku.`marketing_authority_ref`)) >= 8
    AND length(trim(sku.`product_media_ref`)) >= 8
    AND length(trim(sku.`distributor_sku`)) > 0
    AND price.`provider` = 'stripe' AND price.`mode` = 'subscription' AND price.`active` = 1
    AND price.`price_ref` = item.`price_ref` AND price.`unit_amount` = item.`unit_amount` AND price.`currency` = 'usd'
    AND zone.`status` = 'active' AND zone.`effective_at` <= NEW.`created_at`
    AND (zone.`expires_at` IS NULL OR zone.`expires_at` > slot.`ends_at`)
    AND location.`status` = 'active'
    AND location.`license_expires_at` > slot.`ends_at`
    AND location.`delivery_permit_expires_at` > slot.`ends_at`
    AND slot.`status` = 'open' AND slot.`cutoff_at` > NEW.`created_at` AND slot.`starts_at` > NEW.`created_at`
    AND (
      SELECT COUNT(DISTINCT control.`control`) FROM `compliance_controls` control
      WHERE control.`control` IN (
        'final_policies', 'processor_approval', 'state_retail_license', 'delivery_permit',
        'exact_sku_catalog', 'product_media_rights', 'tax_configuration', 'age_verification',
        'service_zone', 'notification_delivery', 'subscription_approval'
      )
        AND control.`approved` = 1 AND control.`approved_at` <= NEW.`created_at`
        AND length(trim(control.`evidence_ref`)) > 0
        AND (control.`expires_at` IS NULL OR control.`expires_at` > slot.`ends_at`)
        AND (control.`control` != 'final_policies' OR control.`evidence_ref` = attempt.`policy_evidence_ref`)
    ) = 11
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_after_insert`
AFTER INSERT ON `subscription_renewal_inventory_reservations`
WHEN NEW.`status` = 'reserved'
BEGIN
  UPDATE `inventory_lots`
  SET `quantity_available` = `quantity_available` - NEW.`quantity`, `updated_at` = NEW.`created_at`
  WHERE `id` = NEW.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_transition`
BEFORE UPDATE ON `subscription_renewal_inventory_reservations`
WHEN
  NEW.`id` != OLD.`id`
  OR NEW.`renewal_attempt_id` != OLD.`renewal_attempt_id`
  OR NEW.`lot_id` != OLD.`lot_id`
  OR NEW.`sku` != OLD.`sku`
  OR NEW.`quantity` != OLD.`quantity`
  OR NEW.`created_at` != OLD.`created_at`
  OR NOT (
    (OLD.`status` = 'reserved' AND NEW.`status` IN ('reserved', 'released', 'consumed'))
    OR (OLD.`status` IN ('released', 'consumed') AND NEW.`status` = OLD.`status`)
  )
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_consume_guard`
BEFORE UPDATE OF `status` ON `subscription_renewal_inventory_reservations`
WHEN OLD.`status` = 'reserved' AND NEW.`status` = 'consumed' AND NOT EXISTS (
  SELECT 1 FROM `subscription_renewal_attempts` attempt
  WHERE attempt.`id` = OLD.`renewal_attempt_id` AND attempt.`status` = 'materializing'
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_consumption_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_release`
AFTER UPDATE OF `status` ON `subscription_renewal_inventory_reservations`
WHEN OLD.`status` = 'reserved' AND NEW.`status` = 'released'
BEGIN
  UPDATE `inventory_lots`
  SET `quantity_available` = `quantity_available` + OLD.`quantity`, `updated_at` = NEW.`updated_at`
  WHERE `id` = OLD.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_inventory_immutable_delete`
BEFORE DELETE ON `subscription_renewal_inventory_reservations`
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_delete_forbidden');
END;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_hold_insert`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_rebook_insert`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_transition`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_confirm_valid`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_immutable_delete`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_materialized_refs_immutable`;
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_cancel_materialization_valid`;
--> statement-breakpoint
DROP TRIGGER `trg_checkout_delivery_requires_route_hold`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_protect_historical_booking`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_cancel_requires_empty`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_complete_requires_empty`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_dispatch_requires_ready`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_transition_insert_valid`;
--> statement-breakpoint
PRAGMA defer_foreign_keys=ON;
--> statement-breakpoint
CREATE TABLE `__new_delivery_route_reservations` (
  `id` text PRIMARY KEY NOT NULL,
  `slot_id` text NOT NULL REFERENCES `delivery_route_slots`(`id`),
  `checkout_id` text REFERENCES `checkout_attempts`(`id`) ON DELETE CASCADE,
  `renewal_attempt_id` text REFERENCES `subscription_renewal_attempts`(`id`),
  `order_id` text REFERENCES `orders`(`id`),
  `delivery_id` text REFERENCES `deliveries`(`id`),
  `status` text NOT NULL DEFAULT 'held',
  `hold_expires_at` integer NOT NULL,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_route_reservation_owner` CHECK ((`checkout_id` IS NOT NULL) <> (`renewal_attempt_id` IS NOT NULL)),
  CONSTRAINT `ck_route_reservation_status` CHECK (`status` IN ('held', 'confirmed', 'released', 'expired', 'completed', 'failed', 'cancelled')),
  CONSTRAINT `ck_route_reservation_expiry` CHECK (`hold_expires_at` > `created_at`),
  CONSTRAINT `ck_route_reservation_materialization` CHECK (
    (`status` = 'held' AND `order_id` IS NULL AND `delivery_id` IS NULL)
    OR (`status` IN ('released', 'expired') AND `order_id` IS NULL AND `delivery_id` IS NULL)
    OR (`status` IN ('confirmed', 'completed', 'failed', 'cancelled') AND `order_id` IS NOT NULL AND `delivery_id` IS NOT NULL)
  )
);
--> statement-breakpoint
INSERT INTO `__new_delivery_route_reservations` (
  `id`, `slot_id`, `checkout_id`, `renewal_attempt_id`, `order_id`, `delivery_id`, `status`,
  `hold_expires_at`, `created_at`, `updated_at`
) SELECT
  `id`, `slot_id`, `checkout_id`, NULL, `order_id`, `delivery_id`, `status`,
  `hold_expires_at`, `created_at`, `updated_at`
FROM `delivery_route_reservations`;
--> statement-breakpoint
DROP TABLE `delivery_route_reservations`;
--> statement-breakpoint
ALTER TABLE `__new_delivery_route_reservations` RENAME TO `delivery_route_reservations`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reservation_checkout_slot` ON `delivery_route_reservations` (`checkout_id`, `slot_id`) WHERE `checkout_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reservation_renewal_slot` ON `delivery_route_reservations` (`renewal_attempt_id`, `slot_id`) WHERE `renewal_attempt_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_active_route_reservation_order` ON `delivery_route_reservations` (`order_id`) WHERE `order_id` IS NOT NULL AND `status` = 'confirmed';
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_active_route_reservation_delivery` ON `delivery_route_reservations` (`delivery_id`) WHERE `delivery_id` IS NOT NULL AND `status` = 'confirmed';
--> statement-breakpoint
CREATE INDEX `idx_route_reservations_slot_status` ON `delivery_route_reservations` (`slot_id`, `status`, `hold_expires_at`);
--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_protect_historical_booking`
BEFORE UPDATE OF `zone_id`, `starts_at`, `ends_at`, `cutoff_at`, `stop_capacity`, `assigned_employee_ref`, `evidence_ref`, `idempotency_key` ON `delivery_route_slots`
WHEN EXISTS (
  SELECT 1 FROM `delivery_route_reservations` reservation WHERE reservation.`slot_id` = OLD.`id`
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_has_booking_history');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_cancel_requires_empty`
BEFORE UPDATE OF `status` ON `delivery_route_slots`
WHEN NEW.`status` = 'cancelled' AND EXISTS (
  SELECT 1 FROM `delivery_route_reservations` reservation
  WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` IN ('held', 'confirmed')
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_has_active_bookings');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_complete_requires_empty`
BEFORE UPDATE OF `status` ON `delivery_route_slots`
WHEN NEW.`status` = 'completed' AND EXISTS (
  SELECT 1 FROM `delivery_route_reservations` reservation
  WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` IN ('held', 'confirmed')
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_has_active_bookings');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_dispatch_requires_ready`
BEFORE UPDATE OF `status` ON `delivery_route_slots`
WHEN NEW.`status` = 'in_progress' AND OLD.`status` IN ('open', 'closed') AND NOT (
  NEW.`updated_at` >= OLD.`cutoff_at`
  AND NEW.`updated_at` >= OLD.`starts_at` - 3600000
  AND NEW.`updated_at` < OLD.`ends_at`
  AND EXISTS (
    SELECT 1 FROM `delivery_route_reservations` reservation
    WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` = 'confirmed'
  )
  AND NOT EXISTS (
    SELECT 1 FROM `delivery_route_reservations` reservation
    WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` = 'held'
  )
  AND NOT EXISTS (
    SELECT 1 FROM `delivery_route_reservations` reservation
    JOIN `deliveries` delivery ON delivery.`id` = reservation.`delivery_id`
    WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` = 'confirmed'
      AND delivery.`status` NOT IN ('scheduled', 'out_for_delivery')
  )
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_dispatch_not_ready');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_transition_insert_valid`
BEFORE INSERT ON `delivery_route_slot_transitions`
WHEN NOT EXISTS (
  SELECT 1 FROM `delivery_route_slots` slot
  WHERE slot.`id` = NEW.`slot_id`
    AND slot.`status` = NEW.`from_status`
    AND (
      (NEW.`from_status` = 'open' AND NEW.`to_status` = 'closed')
      OR (
        NEW.`from_status` IN ('open', 'closed') AND NEW.`to_status` = 'cancelled'
        AND NOT EXISTS (
          SELECT 1 FROM `delivery_route_reservations` reservation
          WHERE reservation.`slot_id` = slot.`id` AND reservation.`status` IN ('held', 'confirmed')
        )
      )
    )
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_transition_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_hold_insert`
BEFORE INSERT ON `delivery_route_reservations`
WHEN NEW.`status` = 'held' AND NOT (
  (
    (
      NEW.`checkout_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `checkout_attempts` checkout
        JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`slot_id`
        WHERE checkout.`id` = NEW.`checkout_id`
          AND checkout.`route_slot_id` = slot.`id`
          AND checkout.`delivery_zone_id` = slot.`zone_id`
          AND checkout.`status` = 'creating'
          AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`hold_expires_at`
          AND slot.`starts_at` > NEW.`created_at`
      )
    ) OR (
      NEW.`renewal_attempt_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `subscription_renewal_attempts` attempt
        JOIN `subscriptions` subscription ON subscription.`id` = attempt.`subscription_id`
        JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`slot_id`
        WHERE attempt.`id` = NEW.`renewal_attempt_id`
          AND attempt.`route_slot_id` = slot.`id`
          AND attempt.`status` = 'planning'
          AND subscription.`status` = 'active' AND subscription.`collection_guarded` = 1
          AND subscription.`delivery_zone_id` = slot.`zone_id`
          AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`hold_expires_at`
          AND slot.`starts_at` > NEW.`created_at`
          AND EXISTS (SELECT 1 FROM `subscription_items` item WHERE item.`subscription_id` = subscription.`id`)
          AND NOT EXISTS (
            SELECT 1 FROM `subscription_items` item
            WHERE item.`subscription_id` = subscription.`id`
              AND item.`quantity` != COALESCE((
                SELECT SUM(reservation.`quantity`)
                FROM `subscription_renewal_inventory_reservations` reservation
                WHERE reservation.`renewal_attempt_id` = attempt.`id`
                  AND reservation.`sku` = item.`sku` AND reservation.`status` = 'reserved'
              ), 0)
          )
      )
    )
  )
  AND (
    SELECT COUNT(*) FROM `delivery_route_reservations` active
    WHERE active.`slot_id` = NEW.`slot_id` AND active.`status` IN ('held', 'confirmed')
  ) < (SELECT `stop_capacity` FROM `delivery_route_slots` WHERE `id` = NEW.`slot_id`)
)
BEGIN
  SELECT RAISE(ABORT, 'route_capacity_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_rebook_insert`
BEFORE INSERT ON `delivery_route_reservations`
WHEN NEW.`status` = 'confirmed' AND NOT (
  (
    (
      NEW.`checkout_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `orders` orders
        JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
        JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
        JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`slot_id`
        WHERE orders.`id` = NEW.`order_id` AND delivery.`id` = NEW.`delivery_id`
          AND checkout.`id` = NEW.`checkout_id` AND delivery.`status` = 'failed'
          AND slot.`zone_id` = checkout.`delivery_zone_id` AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`created_at` AND slot.`starts_at` > NEW.`created_at`
      )
    ) OR (
      NEW.`renewal_attempt_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `orders` orders
        JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
        JOIN `subscription_renewal_attempts` attempt ON attempt.`id` = NEW.`renewal_attempt_id`
        JOIN `subscriptions` subscription ON subscription.`id` = attempt.`subscription_id`
        JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`slot_id`
        WHERE orders.`id` = NEW.`order_id` AND delivery.`id` = NEW.`delivery_id`
          AND orders.`subscription_id` = subscription.`id`
          AND orders.`provider_invoice_ref` = attempt.`provider_invoice_ref`
          AND attempt.`status` = 'fulfilled' AND delivery.`status` = 'failed'
          AND slot.`zone_id` = subscription.`delivery_zone_id` AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`created_at` AND slot.`starts_at` > NEW.`created_at`
      )
    )
  )
  AND (
    SELECT COUNT(*) FROM `delivery_route_reservations` active
    WHERE active.`slot_id` = NEW.`slot_id` AND active.`status` IN ('held', 'confirmed')
  ) < (SELECT `stop_capacity` FROM `delivery_route_slots` WHERE `id` = NEW.`slot_id`)
)
BEGIN
  SELECT RAISE(ABORT, 'route_capacity_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_transition`
BEFORE UPDATE ON `delivery_route_reservations`
WHEN
  NEW.`id` != OLD.`id`
  OR NEW.`slot_id` != OLD.`slot_id`
  OR NEW.`checkout_id` IS NOT OLD.`checkout_id`
  OR NEW.`renewal_attempt_id` IS NOT OLD.`renewal_attempt_id`
  OR NEW.`hold_expires_at` != OLD.`hold_expires_at`
  OR NEW.`created_at` != OLD.`created_at`
  OR NOT (
    (OLD.`status` = 'held' AND NEW.`status` IN ('held', 'confirmed', 'released', 'expired', 'cancelled'))
    OR (OLD.`status` = 'confirmed' AND NEW.`status` IN ('confirmed', 'completed', 'failed', 'cancelled'))
    OR (OLD.`status` IN ('released', 'expired', 'completed', 'failed', 'cancelled') AND NEW.`status` = OLD.`status`)
  )
BEGIN
  SELECT RAISE(ABORT, 'route_reservation_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_confirm_valid`
BEFORE UPDATE OF `status`, `order_id`, `delivery_id`, `updated_at` ON `delivery_route_reservations`
WHEN NEW.`status` = 'confirmed' AND NOT (
  OLD.`status` = 'held'
  AND NEW.`updated_at` <= OLD.`hold_expires_at`
  AND EXISTS (
    SELECT 1 FROM `delivery_route_slots` slot
    WHERE slot.`id` = OLD.`slot_id` AND slot.`status` IN ('open', 'closed') AND slot.`starts_at` > NEW.`updated_at`
  )
  AND (
    (
      OLD.`checkout_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `orders` orders JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
        WHERE orders.`id` = NEW.`order_id` AND orders.`checkout_id` = OLD.`checkout_id`
          AND delivery.`id` = NEW.`delivery_id` AND delivery.`route_slot_id` = OLD.`slot_id`
      )
    ) OR (
      OLD.`renewal_attempt_id` IS NOT NULL AND EXISTS (
        SELECT 1 FROM `subscription_renewal_attempts` attempt
        JOIN `orders` orders ON orders.`subscription_id` = attempt.`subscription_id`
          AND orders.`provider_invoice_ref` = attempt.`provider_invoice_ref`
        JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
        WHERE attempt.`id` = OLD.`renewal_attempt_id` AND attempt.`status` = 'materializing'
          AND orders.`id` = NEW.`order_id` AND delivery.`id` = NEW.`delivery_id`
          AND delivery.`route_slot_id` = OLD.`slot_id`
      )
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'route_confirmation_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_delivery_requires_route_hold`
BEFORE INSERT ON `deliveries`
WHEN EXISTS (
  SELECT 1 FROM `orders` orders WHERE orders.`id` = NEW.`order_id`
    AND (orders.`checkout_id` IS NOT NULL OR orders.`subscription_id` IS NOT NULL)
) AND NOT EXISTS (
  SELECT 1 FROM `orders` orders
  WHERE orders.`id` = NEW.`order_id` AND orders.`status` = 'paid_exception' AND NEW.`status` = 'cancelled'
) AND NOT (
  EXISTS (
    SELECT 1 FROM `orders` orders
    JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
    JOIN `delivery_route_reservations` reservation ON reservation.`checkout_id` = checkout.`id`
    WHERE orders.`id` = NEW.`order_id` AND NEW.`route_slot_id` = checkout.`route_slot_id`
      AND reservation.`slot_id` = NEW.`route_slot_id` AND reservation.`status` = 'held'
  ) OR EXISTS (
    SELECT 1 FROM `orders` orders
    JOIN `subscription_renewal_attempts` attempt
      ON attempt.`subscription_id` = orders.`subscription_id` AND attempt.`provider_invoice_ref` = orders.`provider_invoice_ref`
    JOIN `delivery_route_reservations` reservation ON reservation.`renewal_attempt_id` = attempt.`id`
    WHERE orders.`id` = NEW.`order_id` AND NEW.`route_slot_id` = attempt.`route_slot_id`
      AND attempt.`status` = 'materializing'
      AND reservation.`slot_id` = NEW.`route_slot_id` AND reservation.`status` = 'held'
  )
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_route_hold_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_materialized_refs_immutable`
BEFORE UPDATE OF `order_id`, `delivery_id` ON `delivery_route_reservations`
WHEN OLD.`status` != 'held' AND (
  NEW.`order_id` IS NOT OLD.`order_id` OR NEW.`delivery_id` IS NOT OLD.`delivery_id`
)
BEGIN
  SELECT RAISE(ABORT, 'route_reservation_identity_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_cancel_materialization_valid`
BEFORE UPDATE OF `status`, `order_id`, `delivery_id`, `updated_at` ON `delivery_route_reservations`
WHEN OLD.`status` = 'held' AND NEW.`status` = 'cancelled' AND NOT (
  (
    OLD.`checkout_id` IS NOT NULL AND EXISTS (
      SELECT 1 FROM `orders` orders
      JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
      JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
      WHERE orders.`id` = NEW.`order_id` AND delivery.`id` = NEW.`delivery_id`
        AND checkout.`id` = OLD.`checkout_id` AND checkout.`route_slot_id` = OLD.`slot_id`
        AND delivery.`route_slot_id` = OLD.`slot_id`
    )
  ) OR (
    OLD.`renewal_attempt_id` IS NOT NULL AND EXISTS (
      SELECT 1 FROM `subscription_renewal_attempts` attempt
      JOIN `orders` orders ON orders.`subscription_id` = attempt.`subscription_id`
        AND orders.`provider_invoice_ref` = attempt.`provider_invoice_ref`
      JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
      WHERE attempt.`id` = OLD.`renewal_attempt_id` AND orders.`id` = NEW.`order_id`
        AND delivery.`id` = NEW.`delivery_id` AND delivery.`route_slot_id` = OLD.`slot_id`
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'route_cancellation_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_immutable_delete`
BEFORE DELETE ON `delivery_route_reservations`
BEGIN
  SELECT RAISE(ABORT, 'route_reservation_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_held_valid`
BEFORE UPDATE OF `status` ON `subscription_renewal_attempts`
WHEN NEW.`status` = 'held' AND NOT (
  OLD.`status` = 'planning'
  AND NEW.`route_slot_id` IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM `delivery_route_reservations` reservation
    WHERE reservation.`renewal_attempt_id` = NEW.`id`
      AND reservation.`slot_id` = NEW.`route_slot_id` AND reservation.`status` = 'held'
  )
  AND NOT EXISTS (
    SELECT 1 FROM `subscription_items` item
    WHERE item.`subscription_id` = NEW.`subscription_id`
      AND item.`quantity` != COALESCE((
        SELECT SUM(reservation.`quantity`)
        FROM `subscription_renewal_inventory_reservations` reservation
        WHERE reservation.`renewal_attempt_id` = NEW.`id`
          AND reservation.`sku` = item.`sku` AND reservation.`status` = 'reserved'
      ), 0)
  )
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_hold_incomplete');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_renewal_attempt_fulfilled_valid`
BEFORE UPDATE OF `status` ON `subscription_renewal_attempts`
WHEN NEW.`status` = 'fulfilled' AND NOT (
  OLD.`status` = 'materializing'
  AND EXISTS (
    SELECT 1 FROM `subscription_renewal_claims` claim
    WHERE claim.`provider_invoice_ref` = NEW.`provider_invoice_ref`
      AND claim.`subscription_id` = NEW.`subscription_id` AND claim.`status` = 'fulfilled'
  )
  AND EXISTS (
    SELECT 1 FROM `delivery_route_reservations` reservation
    WHERE reservation.`renewal_attempt_id` = NEW.`id`
      AND reservation.`slot_id` = NEW.`route_slot_id` AND reservation.`status` = 'confirmed'
  )
  AND NOT EXISTS (
    SELECT 1 FROM `subscription_renewal_inventory_reservations` reservation
    WHERE reservation.`renewal_attempt_id` = NEW.`id` AND reservation.`status` != 'consumed'
  )
  AND EXISTS (
    SELECT 1 FROM `subscription_renewal_inventory_reservations` reservation
    WHERE reservation.`renewal_attempt_id` = NEW.`id` AND reservation.`status` = 'consumed'
  )
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_renewal_fulfillment_incomplete');
END;
--> statement-breakpoint
DROP TRIGGER `trg_subscription_allocation_inventory`;
--> statement-breakpoint
DROP TRIGGER `trg_subscription_allocation_consume`;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_inventory`
BEFORE INSERT ON `subscription_inventory_allocations`
WHEN NOT EXISTS (
  SELECT 1 FROM `subscription_renewal_attempts` attempt
  JOIN `subscription_renewal_inventory_reservations` reservation
    ON reservation.`renewal_attempt_id` = attempt.`id`
  JOIN `orders` orders ON orders.`id` = NEW.`order_id`
  WHERE attempt.`provider_invoice_ref` = NEW.`provider_invoice_ref`
    AND attempt.`status` = 'materializing'
    AND orders.`subscription_id` = attempt.`subscription_id`
    AND orders.`provider_invoice_ref` = attempt.`provider_invoice_ref`
    AND reservation.`lot_id` = NEW.`lot_id` AND reservation.`sku` = NEW.`sku`
    AND reservation.`quantity` = NEW.`quantity` AND reservation.`status` = 'reserved'
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_allocation_invalid');
END;
--> statement-breakpoint
PRAGMA optimize;
