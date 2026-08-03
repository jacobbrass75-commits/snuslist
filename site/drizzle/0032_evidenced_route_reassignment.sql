CREATE TABLE `delivery_route_reassignments` (
  `id` text PRIMARY KEY NOT NULL,
  `idempotency_key` text NOT NULL,
  `payload_digest` text NOT NULL,
  `order_id` text NOT NULL REFERENCES `orders`(`id`),
  `delivery_id` text NOT NULL REFERENCES `deliveries`(`id`),
  `from_reservation_id` text NOT NULL REFERENCES `delivery_route_reservations`(`id`),
  `to_reservation_id` text NOT NULL REFERENCES `delivery_route_reservations`(`id`),
  `from_slot_id` text NOT NULL REFERENCES `delivery_route_slots`(`id`),
  `to_slot_id` text NOT NULL REFERENCES `delivery_route_slots`(`id`),
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `actor_ref` text NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_route_reassignment_digest` CHECK (length(`payload_digest`) = 64),
  CONSTRAINT `ck_route_reassignment_slots` CHECK (`from_slot_id` != `to_slot_id`),
  CONSTRAINT `ck_route_reassignment_reason` CHECK (length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_route_reassignment_evidence` CHECK (length(trim(`evidence_ref`)) BETWEEN 8 AND 200)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reassignment_idempotency` ON `delivery_route_reassignments` (`idempotency_key`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reassignment_from_reservation` ON `delivery_route_reassignments` (`from_reservation_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_route_reassignment_to_reservation` ON `delivery_route_reassignments` (`to_reservation_id`);
--> statement-breakpoint
CREATE INDEX `idx_route_reassignments_delivery_recorded` ON `delivery_route_reassignments` (`delivery_id`, `recorded_at`);
--> statement-breakpoint
DROP TRIGGER `trg_route_reservation_rebook_insert`;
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
          AND checkout.`id` = NEW.`checkout_id`
          AND slot.`zone_id` = checkout.`delivery_zone_id` AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`created_at` AND slot.`starts_at` > NEW.`created_at`
          AND (
            delivery.`status` = 'failed'
            OR (
              delivery.`status` IN ('pending', 'scheduled')
              AND ((delivery.`status` = 'pending' AND orders.`status` = 'paid_pending_review')
                OR (delivery.`status` = 'scheduled' AND orders.`status` = 'scheduled'))
              AND delivery.`route_slot_id` != NEW.`slot_id`
              AND slot.`cutoff_at` > NEW.`created_at` + 900000
              AND slot.`starts_at` > NEW.`created_at` + 900000
              AND EXISTS (
                SELECT 1 FROM `delivery_route_reservations` prior
                WHERE prior.`checkout_id` = NEW.`checkout_id`
                  AND prior.`order_id` = NEW.`order_id` AND prior.`delivery_id` = NEW.`delivery_id`
                  AND prior.`slot_id` = delivery.`route_slot_id` AND prior.`status` = 'cancelled'
              )
            )
          )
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
          AND attempt.`status` = 'fulfilled'
          AND slot.`zone_id` = subscription.`delivery_zone_id` AND slot.`status` = 'open'
          AND slot.`cutoff_at` >= NEW.`created_at` AND slot.`starts_at` > NEW.`created_at`
          AND (
            delivery.`status` = 'failed'
            OR (
              delivery.`status` IN ('pending', 'scheduled')
              AND ((delivery.`status` = 'pending' AND orders.`status` = 'paid_pending_review')
                OR (delivery.`status` = 'scheduled' AND orders.`status` = 'scheduled'))
              AND delivery.`route_slot_id` != NEW.`slot_id`
              AND slot.`cutoff_at` > NEW.`created_at` + 900000
              AND slot.`starts_at` > NEW.`created_at` + 900000
              AND EXISTS (
                SELECT 1 FROM `delivery_route_reservations` prior
                WHERE prior.`renewal_attempt_id` = NEW.`renewal_attempt_id`
                  AND prior.`order_id` = NEW.`order_id` AND prior.`delivery_id` = NEW.`delivery_id`
                  AND prior.`slot_id` = delivery.`route_slot_id` AND prior.`status` = 'cancelled'
              )
            )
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
CREATE TRIGGER `trg_route_reassignment_insert_valid`
BEFORE INSERT ON `delivery_route_reassignments`
WHEN NOT (
  NEW.`actor_ref` = 'operator:route-desk'
  AND EXISTS (
    SELECT 1 FROM `deliveries` delivery
    JOIN `orders` orders ON orders.`id` = delivery.`order_id`
    JOIN `delivery_route_reservations` prior ON prior.`id` = NEW.`from_reservation_id`
    JOIN `delivery_route_reservations` replacement ON replacement.`id` = NEW.`to_reservation_id`
    JOIN `delivery_route_slots` from_slot ON from_slot.`id` = NEW.`from_slot_id`
    JOIN `delivery_route_slots` to_slot ON to_slot.`id` = NEW.`to_slot_id`
    WHERE delivery.`id` = NEW.`delivery_id` AND orders.`id` = NEW.`order_id`
      AND delivery.`route_slot_id` = NEW.`to_slot_id`
      AND delivery.`status` IN ('pending', 'scheduled')
      AND ((delivery.`status` = 'pending' AND orders.`status` = 'paid_pending_review')
        OR (delivery.`status` = 'scheduled' AND orders.`status` = 'scheduled'))
      AND prior.`order_id` = NEW.`order_id` AND prior.`delivery_id` = NEW.`delivery_id`
      AND prior.`slot_id` = NEW.`from_slot_id` AND prior.`status` = 'cancelled'
      AND replacement.`order_id` = NEW.`order_id` AND replacement.`delivery_id` = NEW.`delivery_id`
      AND replacement.`slot_id` = NEW.`to_slot_id` AND replacement.`status` = 'confirmed'
      AND prior.`checkout_id` IS replacement.`checkout_id`
      AND prior.`renewal_attempt_id` IS replacement.`renewal_attempt_id`
      AND from_slot.`zone_id` = to_slot.`zone_id`
  )
)
BEGIN
  SELECT RAISE(ABORT, 'route_reassignment_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reassignment_immutable_update`
BEFORE UPDATE ON `delivery_route_reassignments`
BEGIN
  SELECT RAISE(ABORT, 'route_reassignment_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reassignment_immutable_delete`
BEFORE DELETE ON `delivery_route_reassignments`
BEGIN
  SELECT RAISE(ABORT, 'route_reassignment_delete_forbidden');
END;
--> statement-breakpoint
PRAGMA optimize;
