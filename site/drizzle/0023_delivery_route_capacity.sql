CREATE TABLE `delivery_route_slots` (
  `id` text PRIMARY KEY NOT NULL,
  `zone_id` text NOT NULL REFERENCES `delivery_zones`(`id`),
  `starts_at` integer NOT NULL,
  `ends_at` integer NOT NULL,
  `cutoff_at` integer NOT NULL,
  `stop_capacity` integer NOT NULL,
  `status` text NOT NULL DEFAULT 'draft',
  `assigned_employee_ref` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `idempotency_key` text NOT NULL,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_route_slot_window` CHECK (`cutoff_at` < `starts_at` AND `starts_at` < `ends_at`),
  CONSTRAINT `ck_route_slot_capacity` CHECK (`stop_capacity` BETWEEN 1 AND 100),
  CONSTRAINT `ck_route_slot_status` CHECK (`status` IN ('draft', 'open', 'closed', 'in_progress', 'completed', 'cancelled')),
  CONSTRAINT `ck_route_slot_employee` CHECK (length(trim(`assigned_employee_ref`)) BETWEEN 2 AND 80),
  CONSTRAINT `ck_route_slot_evidence` CHECK (length(trim(`evidence_ref`)) >= 8)
);
--> statement-breakpoint
CREATE INDEX `idx_route_slots_zone_window` ON `delivery_route_slots` (`zone_id`, `status`, `cutoff_at`, `starts_at`);
--> statement-breakpoint
CREATE INDEX `idx_route_slots_employee_window` ON `delivery_route_slots` (`assigned_employee_ref`, `status`, `starts_at`, `ends_at`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_slots_idempotency` ON `delivery_route_slots` (`idempotency_key`);
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_no_driver_overlap_insert`
BEFORE INSERT ON `delivery_route_slots`
WHEN NEW.`status` IN ('open', 'in_progress') AND EXISTS (
  SELECT 1 FROM `delivery_route_slots` existing
  WHERE existing.`assigned_employee_ref` = NEW.`assigned_employee_ref`
    AND existing.`status` IN ('open', 'in_progress')
    AND NEW.`starts_at` < existing.`ends_at`
    AND NEW.`ends_at` > existing.`starts_at`
)
BEGIN
  SELECT RAISE(ABORT, 'route_driver_overlap');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_no_driver_overlap_update`
BEFORE UPDATE OF `starts_at`, `ends_at`, `status`, `assigned_employee_ref` ON `delivery_route_slots`
WHEN NEW.`status` IN ('open', 'in_progress') AND EXISTS (
  SELECT 1 FROM `delivery_route_slots` existing
  WHERE existing.`id` != OLD.`id`
    AND existing.`assigned_employee_ref` = NEW.`assigned_employee_ref`
    AND existing.`status` IN ('open', 'in_progress')
    AND NEW.`starts_at` < existing.`ends_at`
    AND NEW.`ends_at` > existing.`starts_at`
)
BEGIN
  SELECT RAISE(ABORT, 'route_driver_overlap');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_slot_protect_booked_window`
BEFORE UPDATE OF `zone_id`, `starts_at`, `ends_at`, `cutoff_at`, `stop_capacity`, `assigned_employee_ref` ON `delivery_route_slots`
WHEN EXISTS (
  SELECT 1 FROM `delivery_route_reservations` reservation
  WHERE reservation.`slot_id` = OLD.`id` AND reservation.`status` IN ('held', 'confirmed')
)
BEGIN
  SELECT RAISE(ABORT, 'route_slot_has_active_bookings');
END;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD COLUMN `route_slot_id` text REFERENCES `delivery_route_slots`(`id`);
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `route_slot_id` text REFERENCES `delivery_route_slots`(`id`);
--> statement-breakpoint
ALTER TABLE `deliveries` ADD COLUMN `route_slot_id` text REFERENCES `delivery_route_slots`(`id`);
--> statement-breakpoint
CREATE TABLE `delivery_route_reservations` (
  `id` text PRIMARY KEY NOT NULL,
  `slot_id` text NOT NULL REFERENCES `delivery_route_slots`(`id`),
  `checkout_id` text NOT NULL REFERENCES `checkout_attempts`(`id`) ON DELETE CASCADE,
  `order_id` text REFERENCES `orders`(`id`),
  `delivery_id` text REFERENCES `deliveries`(`id`),
  `status` text NOT NULL DEFAULT 'held',
  `hold_expires_at` integer NOT NULL,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_route_reservation_status` CHECK (`status` IN ('held', 'confirmed', 'released', 'expired', 'completed', 'failed', 'cancelled')),
  CONSTRAINT `ck_route_reservation_expiry` CHECK (`hold_expires_at` > `created_at`),
  CONSTRAINT `ck_route_reservation_materialization` CHECK (
    (`status` = 'held' AND `order_id` IS NULL AND `delivery_id` IS NULL)
    OR (`status` IN ('released', 'expired') AND `order_id` IS NULL AND `delivery_id` IS NULL)
    OR (`status` IN ('confirmed', 'completed', 'failed', 'cancelled') AND `order_id` IS NOT NULL AND `delivery_id` IS NOT NULL)
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reservation_checkout_slot` ON `delivery_route_reservations` (`checkout_id`, `slot_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_active_route_reservation_order` ON `delivery_route_reservations` (`order_id`) WHERE `order_id` IS NOT NULL AND `status` = 'confirmed';
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_active_route_reservation_delivery` ON `delivery_route_reservations` (`delivery_id`) WHERE `delivery_id` IS NOT NULL AND `status` = 'confirmed';
--> statement-breakpoint
CREATE INDEX `idx_route_reservations_slot_status` ON `delivery_route_reservations` (`slot_id`, `status`, `hold_expires_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_hold_insert`
BEFORE INSERT ON `delivery_route_reservations`
WHEN NEW.`status` = 'held' AND NOT (
  EXISTS (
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
  EXISTS (
    SELECT 1 FROM `orders` orders
    JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
    JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
    JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`slot_id`
    WHERE orders.`id` = NEW.`order_id`
      AND delivery.`id` = NEW.`delivery_id`
      AND checkout.`id` = NEW.`checkout_id`
      AND delivery.`status` = 'failed'
      AND slot.`zone_id` = checkout.`delivery_zone_id`
      AND slot.`status` = 'open'
      AND slot.`cutoff_at` >= NEW.`created_at`
      AND slot.`starts_at` > NEW.`created_at`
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
  OR NEW.`checkout_id` != OLD.`checkout_id`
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
    WHERE slot.`id` = OLD.`slot_id`
      AND slot.`status` IN ('open', 'closed')
      AND slot.`starts_at` > NEW.`updated_at`
  )
  AND EXISTS (
    SELECT 1 FROM `orders` orders
    JOIN `deliveries` delivery ON delivery.`order_id` = orders.`id`
    WHERE orders.`id` = NEW.`order_id`
      AND orders.`checkout_id` = OLD.`checkout_id`
      AND delivery.`id` = NEW.`delivery_id`
      AND delivery.`route_slot_id` = OLD.`slot_id`
  )
)
BEGIN
  SELECT RAISE(ABORT, 'route_confirmation_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_delivery_requires_route_hold`
BEFORE INSERT ON `deliveries`
WHEN EXISTS (
  SELECT 1 FROM `orders` orders WHERE orders.`id` = NEW.`order_id` AND orders.`checkout_id` IS NOT NULL
) AND NOT EXISTS (
  SELECT 1 FROM `orders` orders
  WHERE orders.`id` = NEW.`order_id` AND orders.`status` = 'paid_exception' AND NEW.`status` = 'cancelled'
) AND NOT EXISTS (
  SELECT 1 FROM `orders` orders
  JOIN `checkout_attempts` checkout ON checkout.`id` = orders.`checkout_id`
  JOIN `delivery_route_reservations` reservation ON reservation.`checkout_id` = checkout.`id`
  WHERE orders.`id` = NEW.`order_id`
    AND NEW.`route_slot_id` = checkout.`route_slot_id`
    AND reservation.`slot_id` = NEW.`route_slot_id`
    AND reservation.`status` = 'held'
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_route_hold_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_immutable_delete`
BEFORE DELETE ON `delivery_route_reservations`
BEGIN
  SELECT RAISE(ABORT, 'route_reservation_delete_forbidden');
END;
