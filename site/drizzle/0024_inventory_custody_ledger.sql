CREATE TABLE `inventory_custody_movements` (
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
  )
);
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
    JOIN `orders` orders ON orders.`id` = item.`order_id`
    WHERE item.`order_id` = NEW.`order_id` AND item.`lot_id` = NEW.`lot_id`
      AND orders.`status` IN ('paid_exception', 'cancelled', 'refunded', 'disputed')
  )
  AND (
    CASE
      WHEN NEW.`from_bucket` = 'customer' THEN
        CASE WHEN EXISTS (
          SELECT 1 FROM `audit_events` event
          WHERE event.`object_type` = 'order' AND event.`object_ref` = NEW.`order_id`
            AND event.`action` = 'delivery.delivered'
        ) THEN (SELECT `quantity` FROM `order_items` WHERE `order_id` = NEW.`order_id` AND `lot_id` = NEW.`lot_id`) ELSE 0 END
      WHEN NEW.`from_bucket` = 'allocated' THEN
        CASE WHEN NOT EXISTS (
          SELECT 1 FROM `audit_events` event
          WHERE event.`object_type` = 'order' AND event.`object_ref` = NEW.`order_id`
            AND event.`action` = 'delivery.delivered'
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
        AND (lot.`expires_at` IS NULL OR lot.`expires_at` > NEW.`occurred_at`)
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
CREATE TABLE `inventory_lot_adjustments` (
  `id` text PRIMARY KEY NOT NULL,
  `idempotency_key` text NOT NULL,
  `payload_digest` text NOT NULL,
  `lot_id` text NOT NULL REFERENCES `inventory_lots`(`id`),
  `kind` text NOT NULL,
  `quantity` integer NOT NULL,
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `actor_ref` text NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_inventory_adjustment_kind` CHECK (`kind` IN ('damage', 'destroy', 'expire', 'count_decrease', 'count_increase')),
  CONSTRAINT `ck_inventory_adjustment_quantity` CHECK (`quantity` > 0),
  CONSTRAINT `ck_inventory_adjustment_digest` CHECK (length(`payload_digest`) = 64),
  CONSTRAINT `ck_inventory_adjustment_reason` CHECK (length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_inventory_adjustment_evidence` CHECK (length(trim(`evidence_ref`)) BETWEEN 8 AND 200)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_inventory_lot_adjustment_idempotency` ON `inventory_lot_adjustments` (`idempotency_key`);
--> statement-breakpoint
CREATE INDEX `idx_inventory_lot_adjustment_lot` ON `inventory_lot_adjustments` (`lot_id`, `recorded_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_adjustment_insert_valid`
BEFORE INSERT ON `inventory_lot_adjustments`
WHEN NOT EXISTS (
  SELECT 1 FROM `inventory_lots` lot
  WHERE lot.`id` = NEW.`lot_id`
    AND (
      (NEW.`kind` IN ('damage', 'destroy', 'count_decrease') AND lot.`quantity_available` >= NEW.`quantity`)
      OR (NEW.`kind` = 'expire' AND lot.`expires_at` IS NOT NULL AND lot.`expires_at` <= NEW.`occurred_at` AND lot.`quantity_available` >= NEW.`quantity`)
      OR (NEW.`kind` = 'count_increase' AND lot.`quantity_available` + NEW.`quantity` <= lot.`quantity_received`)
    )
)
BEGIN
  SELECT RAISE(ABORT, 'inventory_adjustment_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_adjustment_apply`
AFTER INSERT ON `inventory_lot_adjustments`
BEGIN
  UPDATE `inventory_lots`
  SET `quantity_available` = `quantity_available` + CASE WHEN NEW.`kind` = 'count_increase' THEN NEW.`quantity` ELSE -NEW.`quantity` END,
      `updated_at` = NEW.`recorded_at`
  WHERE `id` = NEW.`lot_id`;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_adjustment_immutable_update`
BEFORE UPDATE ON `inventory_lot_adjustments`
BEGIN
  SELECT RAISE(ABORT, 'inventory_adjustment_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_lot_adjustment_immutable_delete`
BEFORE DELETE ON `inventory_lot_adjustments`
BEGIN
  SELECT RAISE(ABORT, 'inventory_adjustment_delete_forbidden');
END;
