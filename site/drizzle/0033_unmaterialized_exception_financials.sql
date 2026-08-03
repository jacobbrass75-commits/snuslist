CREATE TABLE `checkout_exception_financials` (
  `checkout_id` text PRIMARY KEY NOT NULL REFERENCES `checkout_attempts`(`id`),
  `payment_provider` text DEFAULT 'stripe' NOT NULL,
  `provider_session_ref` text,
  `provider_payment_ref` text NOT NULL,
  `provider_charge_ref` text,
  `provider_currency` text NOT NULL,
  `amount_total` integer,
  `amount_authority` text NOT NULL,
  `refunded_amount` integer DEFAULT 0 NOT NULL,
  `refund_status` text DEFAULT 'none' NOT NULL,
  `provider_dispute_ref` text,
  `dispute_status` text DEFAULT 'none' NOT NULL,
  `financial_status` text DEFAULT 'paid' NOT NULL,
  `resolution_state` text DEFAULT 'manual_review' NOT NULL,
  `claims_released_at` integer,
  `last_event_id` text,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_checkout_exception_provider` CHECK (`payment_provider` = 'stripe'),
  CONSTRAINT `ck_checkout_exception_currency` CHECK (length(`provider_currency`) = 3 AND `provider_currency` = lower(`provider_currency`)),
  CONSTRAINT `ck_checkout_exception_authority` CHECK (`amount_authority` IN ('unavailable', 'provider_session', 'provider_charge')),
  CONSTRAINT `ck_checkout_exception_amounts` CHECK (
    (`amount_authority` = 'unavailable' AND `amount_total` IS NULL AND `refunded_amount` = 0)
    OR (`amount_authority` IN ('provider_session', 'provider_charge') AND `amount_total` > 0
      AND `refunded_amount` BETWEEN 0 AND `amount_total`)
  ),
  CONSTRAINT `ck_checkout_exception_refund` CHECK (
    (`refund_status` = 'none' AND `refunded_amount` = 0)
    OR (`refund_status` = 'partial' AND `refunded_amount` > 0 AND `refunded_amount` < `amount_total`)
    OR (`refund_status` = 'full' AND `amount_total` IS NOT NULL AND `refunded_amount` = `amount_total`)
  ),
  CONSTRAINT `ck_checkout_exception_dispute` CHECK (`dispute_status` IN ('none', 'open', 'won', 'lost', 'warning_closed')),
  CONSTRAINT `ck_checkout_exception_financial` CHECK (`financial_status` IN ('paid', 'partially_refunded', 'refunded', 'disputed')),
  CONSTRAINT `ck_checkout_exception_resolution_state` CHECK (`resolution_state` IN (
    'manual_review', 'partial_refund_review', 'fully_refunded', 'dispute_open',
    'dispute_lost', 'dispute_won_review', 'warning_closed_review'
  )),
  CONSTRAINT `ck_checkout_exception_claim_release` CHECK (
    (`claims_released_at` IS NULL AND `dispute_status` = 'none' AND `refund_status` != 'full')
    OR (`claims_released_at` IS NOT NULL AND (`dispute_status` != 'none' OR `refund_status` = 'full'))
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_exception_payment_ref` ON `checkout_exception_financials` (`payment_provider`, `provider_payment_ref`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_exception_charge_ref` ON `checkout_exception_financials` (`payment_provider`, `provider_charge_ref`) WHERE `provider_charge_ref` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_exception_dispute_ref` ON `checkout_exception_financials` (`payment_provider`, `provider_dispute_ref`) WHERE `provider_dispute_ref` IS NOT NULL;
--> statement-breakpoint
CREATE INDEX `idx_checkout_exception_resolution` ON `checkout_exception_financials` (`resolution_state`, `updated_at`);
--> statement-breakpoint
CREATE TABLE `checkout_exception_financial_events` (
  `id` text PRIMARY KEY NOT NULL,
  `checkout_id` text NOT NULL REFERENCES `checkout_attempts`(`id`),
  `payment_event_id` text NOT NULL,
  `payload_hash` text NOT NULL,
  `event_type` text NOT NULL,
  `provider_payment_ref` text NOT NULL,
  `provider_charge_ref` text NOT NULL,
  `provider_dispute_ref` text,
  `provider_currency` text NOT NULL,
  `charge_amount` integer NOT NULL,
  `snapshot_refunded_amount` integer NOT NULL,
  `snapshot_dispute_status` text NOT NULL,
  `prior_refunded_amount` integer NOT NULL,
  `prior_dispute_status` text NOT NULL,
  `prior_last_event_id` text,
  `result_refunded_amount` integer NOT NULL,
  `result_refund_status` text NOT NULL,
  `result_dispute_status` text NOT NULL,
  `result_financial_status` text NOT NULL,
  `result_resolution_state` text NOT NULL,
  `stale_snapshot` integer DEFAULT 0 NOT NULL,
  `claims_release_required` integer DEFAULT 0 NOT NULL,
  `occurred_at` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_checkout_exception_event_hash` CHECK (length(`payload_hash`) = 64),
  CONSTRAINT `ck_checkout_exception_event_type` CHECK (`event_type` IN ('charge.refunded', 'charge.dispute.created', 'charge.dispute.closed')),
  CONSTRAINT `ck_checkout_exception_event_amounts` CHECK (`charge_amount` > 0 AND `snapshot_refunded_amount` BETWEEN 0 AND `charge_amount` AND `prior_refunded_amount` BETWEEN 0 AND `charge_amount` AND `result_refunded_amount` BETWEEN 0 AND `charge_amount`),
  CONSTRAINT `ck_checkout_exception_event_refund` CHECK (`result_refund_status` IN ('none', 'partial', 'full')),
  CONSTRAINT `ck_checkout_exception_event_dispute` CHECK (`snapshot_dispute_status` IN ('none', 'open', 'won', 'lost', 'warning_closed') AND `prior_dispute_status` IN ('none', 'open', 'won', 'lost', 'warning_closed') AND `result_dispute_status` IN ('none', 'open', 'won', 'lost', 'warning_closed')),
  CONSTRAINT `ck_checkout_exception_event_financial` CHECK (`result_financial_status` IN ('paid', 'partially_refunded', 'refunded', 'disputed')),
  CONSTRAINT `ck_checkout_exception_event_resolution` CHECK (`result_resolution_state` IN (
    'manual_review', 'partial_refund_review', 'fully_refunded', 'dispute_open',
    'dispute_lost', 'dispute_won_review', 'warning_closed_review'
  )),
  CONSTRAINT `ck_checkout_exception_event_flags` CHECK (`stale_snapshot` IN (0, 1) AND `claims_release_required` IN (0, 1))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_exception_financial_event` ON `checkout_exception_financial_events` (`payment_event_id`);
--> statement-breakpoint
CREATE INDEX `idx_checkout_exception_events_checkout` ON `checkout_exception_financial_events` (`checkout_id`, `recorded_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_financial_insert_valid`
BEFORE INSERT ON `checkout_exception_financials`
WHEN NOT (
  NEW.`payment_provider` = 'stripe'
  AND NEW.`provider_payment_ref` GLOB 'pi_[A-Za-z0-9]*'
  AND length(NEW.`provider_payment_ref`) >= 4
  AND NEW.`provider_charge_ref` IS NULL
  AND NEW.`provider_dispute_ref` IS NULL
  AND NEW.`refunded_amount` = 0 AND NEW.`refund_status` = 'none'
  AND NEW.`dispute_status` = 'none' AND NEW.`financial_status` = 'paid'
  AND NEW.`resolution_state` = 'manual_review' AND NEW.`claims_released_at` IS NULL
  AND NEW.`last_event_id` IS NULL
  AND EXISTS (
    SELECT 1 FROM `checkout_attempts` checkout
    WHERE checkout.`id` = NEW.`checkout_id` AND checkout.`payment_provider` = 'stripe'
      AND checkout.`provider_payment_ref` = NEW.`provider_payment_ref`
      AND checkout.`status` IN ('paid_exception', 'refunded', 'disputed')
      AND NOT EXISTS (SELECT 1 FROM `orders` WHERE `checkout_id` = checkout.`id`)
  )
)
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_financial_insert_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_event_insert_valid`
BEFORE INSERT ON `checkout_exception_financial_events`
WHEN NOT (
  NEW.`provider_payment_ref` GLOB 'pi_[A-Za-z0-9]*' AND length(NEW.`provider_payment_ref`) >= 4
  AND NEW.`provider_charge_ref` GLOB 'ch_[A-Za-z0-9]*' AND length(NEW.`provider_charge_ref`) >= 4
  AND length(NEW.`provider_currency`) = 3 AND NEW.`provider_currency` = lower(NEW.`provider_currency`)
  AND ((NEW.`event_type` = 'charge.refunded' AND NEW.`snapshot_dispute_status` = 'none'
      AND (NEW.`provider_dispute_ref` IS NULL OR NEW.`provider_dispute_ref` GLOB 'dp_[A-Za-z0-9]*'))
    OR (NEW.`event_type` = 'charge.dispute.created' AND NEW.`provider_dispute_ref` GLOB 'dp_[A-Za-z0-9]*' AND NEW.`snapshot_dispute_status` = 'open')
    OR (NEW.`event_type` = 'charge.dispute.closed' AND NEW.`provider_dispute_ref` GLOB 'dp_[A-Za-z0-9]*' AND NEW.`snapshot_dispute_status` IN ('won', 'lost', 'warning_closed')))
  AND NEW.`claims_release_required` = CASE WHEN NEW.`result_refund_status` = 'full' OR NEW.`result_dispute_status` != 'none' THEN 1 ELSE 0 END
  AND EXISTS (
    SELECT 1 FROM `payment_events` payment_event
    WHERE payment_event.`provider` = 'stripe' AND payment_event.`event_id` = NEW.`payment_event_id`
      AND payment_event.`event_type` = NEW.`event_type` AND payment_event.`payload_hash` = NEW.`payload_hash`
      AND payment_event.`status` = 'processing'
  )
  AND EXISTS (
    SELECT 1 FROM `checkout_exception_financials` financial
    JOIN `checkout_attempts` checkout ON checkout.`id` = financial.`checkout_id`
    WHERE financial.`checkout_id` = NEW.`checkout_id`
      AND financial.`provider_payment_ref` = NEW.`provider_payment_ref`
      AND financial.`provider_currency` = NEW.`provider_currency`
      AND (financial.`amount_total` IS NULL OR financial.`amount_total` = NEW.`charge_amount`)
      AND financial.`refunded_amount` = NEW.`prior_refunded_amount`
      AND financial.`dispute_status` = NEW.`prior_dispute_status`
      AND financial.`last_event_id` IS NEW.`prior_last_event_id`
      AND ((NEW.`event_type` = 'charge.refunded' AND financial.`provider_dispute_ref` IS NEW.`provider_dispute_ref`)
        OR (NEW.`event_type` != 'charge.refunded' AND (financial.`provider_dispute_ref` IS NULL OR financial.`provider_dispute_ref` = NEW.`provider_dispute_ref`)))
      AND checkout.`status` IN ('paid_exception', 'refunded', 'disputed')
      AND NOT EXISTS (SELECT 1 FROM `orders` WHERE `checkout_id` = checkout.`id`)
  )
)
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_event_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_financial_identity_immutable`
BEFORE UPDATE ON `checkout_exception_financials`
WHEN NEW.`checkout_id` != OLD.`checkout_id`
  OR NEW.`payment_provider` != OLD.`payment_provider`
  OR NEW.`provider_session_ref` IS NOT OLD.`provider_session_ref`
  OR NEW.`provider_payment_ref` != OLD.`provider_payment_ref`
  OR NEW.`provider_currency` != OLD.`provider_currency`
  OR NEW.`created_at` != OLD.`created_at`
  OR (OLD.`provider_charge_ref` IS NOT NULL AND NEW.`provider_charge_ref` IS NOT OLD.`provider_charge_ref`)
  OR (OLD.`provider_dispute_ref` IS NOT NULL AND NEW.`provider_dispute_ref` IS NOT OLD.`provider_dispute_ref`)
  OR (OLD.`amount_total` IS NOT NULL AND NEW.`amount_total` IS NOT OLD.`amount_total`)
  OR (OLD.`amount_authority` != 'unavailable' AND NEW.`amount_authority` != OLD.`amount_authority`)
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_financial_identity_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_financial_update_evidenced`
BEFORE UPDATE ON `checkout_exception_financials`
WHEN NEW.`last_event_id` IS OLD.`last_event_id` OR NOT EXISTS (
  SELECT 1 FROM `checkout_exception_financial_events` event
  WHERE event.`id` = NEW.`last_event_id` AND event.`checkout_id` = OLD.`checkout_id`
    AND event.`recorded_at` = NEW.`updated_at`
    AND event.`provider_charge_ref` = NEW.`provider_charge_ref`
    AND event.`charge_amount` = NEW.`amount_total`
    AND event.`provider_dispute_ref` IS NEW.`provider_dispute_ref`
    AND event.`result_refunded_amount` = NEW.`refunded_amount`
    AND event.`result_refund_status` = NEW.`refund_status`
    AND event.`result_dispute_status` = NEW.`dispute_status`
    AND event.`result_financial_status` = NEW.`financial_status`
    AND event.`result_resolution_state` = NEW.`resolution_state`
    AND NEW.`amount_authority` IN ('provider_session', 'provider_charge')
    AND NEW.`claims_released_at` IS (CASE WHEN event.`claims_release_required` = 1 THEN COALESCE(OLD.`claims_released_at`, event.`recorded_at`) ELSE OLD.`claims_released_at` END)
)
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_financial_update_unevidenced');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_financial_delete_forbidden`
BEFORE DELETE ON `checkout_exception_financials`
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_financial_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_event_update_forbidden`
BEFORE UPDATE ON `checkout_exception_financial_events`
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_event_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_exception_event_delete_forbidden`
BEFORE DELETE ON `checkout_exception_financial_events`
BEGIN
  SELECT RAISE(ABORT, 'checkout_exception_event_delete_forbidden');
END;
--> statement-breakpoint
DROP TRIGGER `trg_inventory_reservation_transition`;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_transition`
BEFORE UPDATE OF `status` ON `inventory_reservations`
WHEN OLD.`status` != NEW.`status` AND NOT (
  (OLD.`status` = 'reserved' AND NEW.`status` IN ('consumed', 'released', 'expired'))
  OR (
    OLD.`status` = 'consumed' AND NEW.`status` = 'released'
    AND NEW.`released_at` IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM `orders` WHERE `checkout_id` = OLD.`checkout_id`)
    AND EXISTS (
      SELECT 1 FROM `checkout_exception_financials` financial
      JOIN `checkout_exception_financial_events` event ON event.`id` = financial.`last_event_id`
      WHERE financial.`checkout_id` = OLD.`checkout_id`
        AND event.`claims_release_required` = 1 AND event.`recorded_at` = NEW.`released_at`
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'inventory_reservation_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_exception_claim_release`
AFTER UPDATE OF `status` ON `inventory_reservations`
WHEN OLD.`status` = 'consumed' AND NEW.`status` = 'released'
BEGIN
  UPDATE `inventory_lots`
  SET `quantity_available` = `quantity_available` + OLD.`quantity`, `updated_at` = NEW.`released_at`
  WHERE `id` = OLD.`lot_id`;
END;
--> statement-breakpoint
PRAGMA optimize;
