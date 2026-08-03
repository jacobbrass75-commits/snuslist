CREATE TABLE `__new_inventory_custody_movements` (
  `id` text PRIMARY KEY NOT NULL,
  `idempotency_key` text NOT NULL,
  `payload_digest` text NOT NULL,
  `order_id` text NOT NULL REFERENCES `orders`(`id`),
  `lot_id` text NOT NULL REFERENCES `inventory_lots`(`id`),
  `from_bucket` text NOT NULL,
  `to_bucket` text NOT NULL,
  `quantity` integer NOT NULL,
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `actor_ref` text NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_inventory_custody_quantity` CHECK (`quantity` > 0),
  CONSTRAINT `ck_inventory_custody_digest` CHECK (length(`payload_digest`) = 64),
  CONSTRAINT `ck_inventory_custody_reason` CHECK (length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_inventory_custody_evidence` CHECK (length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_inventory_custody_actor` CHECK (length(trim(`actor_ref`)) BETWEEN 3 AND 100),
  CONSTRAINT `ck_inventory_custody_transition` CHECK (
    (`from_bucket` = 'allocated' AND `to_bucket` IN ('quarantine', 'damaged', 'destroyed', 'returned_supplier', 'not_recovered'))
    OR (`from_bucket` = 'customer' AND `to_bucket` = 'quarantine')
    OR (`from_bucket` = 'quarantine' AND `to_bucket` IN ('available', 'damaged', 'destroyed', 'returned_supplier'))
    OR (`from_bucket` = 'damaged' AND `to_bucket` = 'destroyed')
  )
);
--> statement-breakpoint
INSERT INTO `__new_inventory_custody_movements` SELECT * FROM `inventory_custody_movements`;
--> statement-breakpoint
DROP TABLE `inventory_custody_movements`;
--> statement-breakpoint
ALTER TABLE `__new_inventory_custody_movements` RENAME TO `inventory_custody_movements`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_custody_idempotency` ON `inventory_custody_movements` (`idempotency_key`);
--> statement-breakpoint
CREATE INDEX `idx_inventory_custody_order_lot` ON `inventory_custody_movements` (`order_id`, `lot_id`, `recorded_at`);
--> statement-breakpoint
CREATE INDEX `idx_inventory_custody_bucket` ON `inventory_custody_movements` (`to_bucket`, `recorded_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_custody_insert_valid`
BEFORE INSERT ON `inventory_custody_movements`
WHEN NOT (
  EXISTS (
    SELECT 1 FROM `order_items` item
    WHERE item.`order_id` = NEW.`order_id` AND item.`lot_id` = NEW.`lot_id`
  )
  AND (
    CASE
      WHEN NEW.`from_bucket` = 'customer' THEN
        CASE WHEN EXISTS (
          SELECT 1 FROM `deliveries` delivery
          WHERE delivery.`order_id` = NEW.`order_id` AND delivery.`status` = 'delivered'
        ) THEN (SELECT `quantity` FROM `order_items` WHERE `order_id` = NEW.`order_id` AND `lot_id` = NEW.`lot_id`) ELSE 0 END
      WHEN NEW.`from_bucket` = 'allocated' THEN
        CASE WHEN EXISTS (
          SELECT 1 FROM `orders` orders JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
          WHERE orders.`id` = NEW.`order_id`
            AND orders.`status` IN ('paid_exception', 'cancelled', 'refunded', 'disputed')
            AND delivery.`status` != 'delivered'
        ) THEN (SELECT `quantity` FROM `order_items` WHERE `order_id` = NEW.`order_id` AND `lot_id` = NEW.`lot_id`) ELSE 0 END
      ELSE 0
    END
    + COALESCE((SELECT SUM(`quantity`) FROM `inventory_custody_movements`
      WHERE `order_id` = NEW.`order_id` AND `lot_id` = NEW.`lot_id` AND `to_bucket` = NEW.`from_bucket`), 0)
    - COALESCE((SELECT SUM(`quantity`) FROM `inventory_custody_movements`
      WHERE `order_id` = NEW.`order_id` AND `lot_id` = NEW.`lot_id` AND `from_bucket` = NEW.`from_bucket`), 0)
  ) >= NEW.`quantity`
  AND (
    NEW.`to_bucket` != 'available'
    OR EXISTS (
      SELECT 1 FROM `inventory_lots` lot
      WHERE lot.`id` = NEW.`lot_id`
        AND lot.`expires_at` IS NOT NULL AND lot.`expires_at` > NEW.`recorded_at`
        AND lot.`quantity_available` + NEW.`quantity` <= lot.`quantity_received`
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'inventory_custody_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_custody_restock`
AFTER INSERT ON `inventory_custody_movements`
WHEN NEW.`to_bucket` = 'available'
BEGIN
  UPDATE `inventory_lots`
  SET `quantity_available` = `quantity_available` + NEW.`quantity`, `updated_at` = NEW.`recorded_at`
  WHERE `id` = NEW.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_custody_immutable_update`
BEFORE UPDATE ON `inventory_custody_movements`
BEGIN
  SELECT RAISE(ABORT, 'inventory_custody_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_custody_immutable_delete`
BEFORE DELETE ON `inventory_custody_movements`
BEGIN
  SELECT RAISE(ABORT, 'inventory_custody_delete_forbidden');
END;
--> statement-breakpoint
DROP INDEX `uq_inventory_lot_code`;
--> statement-breakpoint
CREATE INDEX `idx_inventory_lot_code` ON `inventory_lots` (`sku`, `lot_code`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_lot_batch` ON `inventory_lots` (`sku`, `lot_code`, `supplier_invoice_ref`);
--> statement-breakpoint
CREATE TABLE `inventory_lot_receipts` (
  `id` text PRIMARY KEY NOT NULL,
  `idempotency_key` text NOT NULL,
  `payload_digest` text NOT NULL,
  `lot_id` text NOT NULL REFERENCES `inventory_lots`(`id`),
  `supplier_invoice_ref` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `quantity_invoiced` integer NOT NULL,
  `quantity_counted` integer NOT NULL,
  `quantity_accepted` integer NOT NULL,
  `quantity_rejected` integer NOT NULL,
  `variance_reason` text,
  `actor_ref` text NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_inventory_receipt_digest` CHECK (length(`payload_digest`) = 64),
  CONSTRAINT `ck_inventory_receipt_quantities` CHECK (
    `quantity_invoiced` > 0 AND `quantity_counted` >= 0 AND `quantity_accepted` > 0 AND `quantity_rejected` >= 0
    AND `quantity_counted` = `quantity_accepted` + `quantity_rejected`
  ),
  CONSTRAINT `ck_inventory_receipt_variance` CHECK (
    (`quantity_invoiced` = `quantity_counted` AND `quantity_rejected` = 0 AND `variance_reason` IS NULL)
    OR (`variance_reason` IS NOT NULL AND length(trim(`variance_reason`)) BETWEEN 3 AND 200)
  ),
  CONSTRAINT `ck_inventory_receipt_invoice` CHECK (length(trim(`supplier_invoice_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_inventory_receipt_evidence` CHECK (length(trim(`evidence_ref`)) BETWEEN 8 AND 200)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_lot_receipt_idempotency` ON `inventory_lot_receipts` (`idempotency_key`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_lot_receipt_lot` ON `inventory_lot_receipts` (`lot_id`);
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_receipt_insert_valid`
BEFORE INSERT ON `inventory_lot_receipts`
WHEN NOT EXISTS (
  SELECT 1 FROM `inventory_lots` lot
  JOIN `catalog_skus` sku ON sku.`sku` = lot.`sku`
  WHERE lot.`id` = NEW.`lot_id`
    AND lot.`supplier_invoice_ref` = NEW.`supplier_invoice_ref`
    AND lot.`quantity_received` = NEW.`quantity_accepted`
    AND lot.`quantity_available` = NEW.`quantity_accepted`
    AND lot.`received_at` = NEW.`occurred_at`
    AND lot.`expires_at` IS NOT NULL
    AND lot.`expires_at` > NEW.`occurred_at`
    AND length(trim(lot.`lot_code`)) BETWEEN 2 AND 100
    AND length(trim(sku.`marketing_authority_ref`)) >= 8
)
BEGIN
  SELECT RAISE(ABORT, 'inventory_receipt_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_receipt_immutable_update`
BEFORE UPDATE ON `inventory_lot_receipts`
BEGIN
  SELECT RAISE(ABORT, 'inventory_receipt_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_receipt_immutable_delete`
BEFORE DELETE ON `inventory_lot_receipts`
BEGIN
  SELECT RAISE(ABORT, 'inventory_receipt_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_received_fields_immutable`
BEFORE UPDATE OF `sku`, `lot_code`, `supplier_invoice_ref`, `quantity_received`, `received_at`, `expires_at` ON `inventory_lots`
WHEN EXISTS (SELECT 1 FROM `inventory_lot_receipts` receipt WHERE receipt.`lot_id` = OLD.`id`)
BEGIN
  SELECT RAISE(ABORT, 'inventory_received_fields_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_received_delete_forbidden`
BEFORE DELETE ON `inventory_lots`
WHEN EXISTS (SELECT 1 FROM `inventory_lot_receipts` receipt WHERE receipt.`lot_id` = OLD.`id`)
BEGIN
  SELECT RAISE(ABORT, 'inventory_received_lot_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_receipt_required`
BEFORE INSERT ON `inventory_reservations`
WHEN NEW.`status` = 'reserved' AND NOT EXISTS (
  SELECT 1 FROM `inventory_lot_receipts` receipt WHERE receipt.`lot_id` = NEW.`lot_id`
)
BEGIN
  SELECT RAISE(ABORT, 'inventory_receipt_required');
END;
--> statement-breakpoint
DROP TRIGGER `trg_subscription_allocation_inventory`;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_allocation_inventory`
BEFORE INSERT ON `subscription_inventory_allocations`
BEGIN
  SELECT RAISE(ABORT, 'subscription_inventory_unavailable') WHERE NOT EXISTS (
    SELECT 1 FROM `inventory_lots` lot
    JOIN `inventory_lot_receipts` receipt ON receipt.`lot_id` = lot.`id`
    WHERE lot.`id` = NEW.`lot_id` AND lot.`sku` = NEW.`sku` AND lot.`quantity_available` >= NEW.`quantity`
      AND lot.`expires_at` IS NOT NULL AND lot.`expires_at` > NEW.`created_at`
  );
  SELECT RAISE(ABORT, 'subscription_renewal_not_processing') WHERE NOT EXISTS (
    SELECT 1 FROM `subscription_renewal_claims`
    WHERE `provider_invoice_ref` = NEW.`provider_invoice_ref` AND `status` = 'processing'
  );
END;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_no_driver_overlap_insert`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_no_driver_overlap_update`;
--> statement-breakpoint
DROP TRIGGER `trg_route_slot_protect_booked_window`;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_no_driver_overlap_insert`
BEFORE INSERT ON `delivery_route_slots`
WHEN NEW.`status` IN ('open', 'closed', 'in_progress') AND EXISTS (
  SELECT 1 FROM `delivery_route_slots` existing
  WHERE existing.`assigned_employee_ref` = NEW.`assigned_employee_ref`
    AND existing.`status` IN ('open', 'closed', 'in_progress')
    AND NEW.`starts_at` < existing.`ends_at`
    AND NEW.`ends_at` > existing.`starts_at`
)
BEGIN
  SELECT RAISE(ABORT, 'route_driver_overlap');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_no_driver_overlap_update`
BEFORE UPDATE OF `starts_at`, `ends_at`, `status`, `assigned_employee_ref` ON `delivery_route_slots`
WHEN NEW.`status` IN ('open', 'closed', 'in_progress') AND EXISTS (
  SELECT 1 FROM `delivery_route_slots` existing
  WHERE existing.`id` != OLD.`id`
    AND existing.`assigned_employee_ref` = NEW.`assigned_employee_ref`
    AND existing.`status` IN ('open', 'closed', 'in_progress')
    AND NEW.`starts_at` < existing.`ends_at`
    AND NEW.`ends_at` > existing.`starts_at`
)
BEGIN
  SELECT RAISE(ABORT, 'route_driver_overlap');
END;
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
CREATE TRIGGER `trg_route_reservation_materialized_refs_immutable`
BEFORE UPDATE OF `order_id`, `delivery_id` ON `delivery_route_reservations`
WHEN OLD.`status` != 'held' AND (
  NEW.`order_id` IS NOT OLD.`order_id` OR NEW.`delivery_id` IS NOT OLD.`delivery_id`
)
BEGIN
  SELECT RAISE(ABORT, 'route_reservation_identity_immutable');
END;
--> statement-breakpoint
CREATE TABLE `delivery_route_slot_transitions` (
  `id` text PRIMARY KEY NOT NULL,
  `idempotency_key` text NOT NULL,
  `payload_digest` text NOT NULL,
  `slot_id` text NOT NULL REFERENCES `delivery_route_slots`(`id`),
  `from_status` text NOT NULL,
  `to_status` text NOT NULL,
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `actor_ref` text NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_route_slot_transition_digest` CHECK (length(`payload_digest`) = 64),
  CONSTRAINT `ck_route_slot_transition_statuses` CHECK (
    (`from_status` = 'open' AND `to_status` IN ('closed', 'cancelled'))
    OR (`from_status` = 'closed' AND `to_status` = 'cancelled')
  ),
  CONSTRAINT `ck_route_slot_transition_reason` CHECK (length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_route_slot_transition_evidence` CHECK (length(trim(`evidence_ref`)) BETWEEN 8 AND 200)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_slot_transition_idempotency` ON `delivery_route_slot_transitions` (`idempotency_key`);
--> statement-breakpoint
CREATE INDEX `idx_route_slot_transitions_slot` ON `delivery_route_slot_transitions` (`slot_id`, `recorded_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_status_transition`
BEFORE UPDATE OF `status` ON `delivery_route_slots`
WHEN NOT (
  NEW.`status` = OLD.`status`
  OR (OLD.`status` = 'draft' AND NEW.`status` IN ('open', 'cancelled'))
  OR (OLD.`status` = 'open' AND NEW.`status` IN ('closed', 'in_progress', 'cancelled'))
  OR (OLD.`status` = 'closed' AND NEW.`status` IN ('in_progress', 'cancelled'))
  OR (OLD.`status` = 'in_progress' AND NEW.`status` = 'completed')
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_transition_invalid');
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
CREATE TRIGGER `trg_route_reservation_cancel_materialization_valid`
BEFORE UPDATE OF `status`, `order_id`, `delivery_id`, `updated_at` ON `delivery_route_reservations`
WHEN OLD.`status` = 'held' AND NEW.`status` = 'cancelled' AND NOT EXISTS (
  SELECT 1 FROM `orders` orders
  JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
  JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
  WHERE orders.`id` = NEW.`order_id`
    AND delivery.`id` = NEW.`delivery_id`
    AND checkout.`id` = OLD.`checkout_id`
    AND checkout.`route_slot_id` = OLD.`slot_id`
    AND delivery.`route_slot_id` = OLD.`slot_id`
)
BEGIN
  SELECT RAISE(ABORT, 'route_cancellation_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_transition_apply`
AFTER INSERT ON `delivery_route_slot_transitions`
BEGIN
  UPDATE `delivery_route_slots`
  SET `status` = NEW.`to_status`, `updated_at` = NEW.`recorded_at`
  WHERE `id` = NEW.`slot_id` AND `status` = NEW.`from_status`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_transition_immutable_update`
BEFORE UPDATE ON `delivery_route_slot_transitions`
BEGIN
  SELECT RAISE(ABORT, 'route_slot_transition_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_transition_immutable_delete`
BEFORE DELETE ON `delivery_route_slot_transitions`
BEGIN
  SELECT RAISE(ABORT, 'route_slot_transition_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_manual_transition_requires_ledger`
BEFORE UPDATE OF `status` ON `delivery_route_slots`
WHEN (
  (OLD.`status` = 'open' AND NEW.`status` IN ('closed', 'cancelled'))
  OR (OLD.`status` = 'closed' AND NEW.`status` = 'cancelled')
) AND NOT EXISTS (
  SELECT 1 FROM `delivery_route_slot_transitions` transition
  WHERE transition.`slot_id` = OLD.`id`
    AND transition.`from_status` = OLD.`status`
    AND transition.`to_status` = NEW.`status`
    AND transition.`recorded_at` = NEW.`updated_at`
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_transition_ledger_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_audit_event_immutable_update`
BEFORE UPDATE ON `audit_events`
BEGIN
  SELECT RAISE(ABORT, 'audit_event_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_audit_event_immutable_delete`
BEFORE DELETE ON `audit_events`
BEGIN
  SELECT RAISE(ABORT, 'audit_event_delete_forbidden');
END;
