-- Versioned workforce and location authority evidence. This migration seeds no
-- approvals: existing routes remain present but cannot accept or advance work
-- until genuine evidence versions are attached.
CREATE TABLE `retail_location_authority_reviews` (
  `id` text PRIMARY KEY NOT NULL,
  `retail_location_id` text NOT NULL,
  `authority_kind` text NOT NULL,
  `authority_ref` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `reviewer_ref` text NOT NULL,
  `reviewed_at` integer NOT NULL,
  `valid_from` integer NOT NULL,
  `valid_through` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  FOREIGN KEY (`retail_location_id`) REFERENCES `retail_locations`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_location_authority_kind` CHECK(`authority_kind` IN ('retail_license', 'delivery_permit')),
  CONSTRAINT `ck_location_authority_ref` CHECK(length(trim(`authority_ref`)) BETWEEN 4 AND 200),
  CONSTRAINT `ck_location_authority_evidence` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_location_authority_reviewer` CHECK(length(trim(`reviewer_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_location_authority_window` CHECK(`reviewed_at` > 0 AND `valid_from` > 0 AND `valid_through` > `valid_from` AND `recorded_at` >= `reviewed_at`)
);
--> statement-breakpoint
CREATE INDEX `idx_location_authority_validity`
  ON `retail_location_authority_reviews` (`retail_location_id`, `authority_kind`, `valid_from`, `valid_through`);
--> statement-breakpoint
CREATE TABLE `retail_location_authority_revocations` (
  `id` text PRIMARY KEY NOT NULL,
  `authority_review_id` text NOT NULL,
  `revoked_at` integer NOT NULL,
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `recorded_by_ref` text NOT NULL,
  `recorded_at` integer NOT NULL,
  FOREIGN KEY (`authority_review_id`) REFERENCES `retail_location_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_location_authority_revocation_reason` CHECK(length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_location_authority_revocation_evidence` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_location_authority_revocation_actor` CHECK(length(trim(`recorded_by_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_location_authority_revocation_time` CHECK(`revoked_at` > 0 AND `recorded_at` >= `revoked_at`)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_location_authority_revocation`
  ON `retail_location_authority_revocations` (`authority_review_id`);
--> statement-breakpoint
CREATE TABLE `delivery_employee_eligibility_reviews` (
  `id` text PRIMARY KEY NOT NULL,
  `employee_ref` text NOT NULL,
  `role` text NOT NULL,
  `age_21_verified_at` integer NOT NULL,
  `evidence_ref` text NOT NULL,
  `reviewer_ref` text NOT NULL,
  `valid_from` integer NOT NULL,
  `valid_through` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  CONSTRAINT `ck_employee_eligibility_ref` CHECK(length(trim(`employee_ref`)) BETWEEN 2 AND 80),
  CONSTRAINT `ck_employee_eligibility_role` CHECK(`role` IN ('owner', 'employee')),
  CONSTRAINT `ck_employee_eligibility_evidence` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_employee_eligibility_reviewer` CHECK(length(trim(`reviewer_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_employee_eligibility_window` CHECK(`age_21_verified_at` > 0 AND `valid_from` >= `age_21_verified_at` AND `valid_through` > `valid_from` AND `recorded_at` >= `age_21_verified_at`)
);
--> statement-breakpoint
CREATE INDEX `idx_employee_eligibility_validity`
  ON `delivery_employee_eligibility_reviews` (`employee_ref`, `valid_from`, `valid_through`);
--> statement-breakpoint
CREATE TABLE `delivery_employee_eligibility_revocations` (
  `id` text PRIMARY KEY NOT NULL,
  `eligibility_review_id` text NOT NULL,
  `revoked_at` integer NOT NULL,
  `reason_code` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `recorded_by_ref` text NOT NULL,
  `recorded_at` integer NOT NULL,
  FOREIGN KEY (`eligibility_review_id`) REFERENCES `delivery_employee_eligibility_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_employee_eligibility_revocation_reason` CHECK(length(trim(`reason_code`)) BETWEEN 3 AND 80),
  CONSTRAINT `ck_employee_eligibility_revocation_evidence` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_employee_eligibility_revocation_actor` CHECK(length(trim(`recorded_by_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_employee_eligibility_revocation_time` CHECK(`revoked_at` > 0 AND `recorded_at` >= `revoked_at`)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_employee_eligibility_revocation`
  ON `delivery_employee_eligibility_revocations` (`eligibility_review_id`);
--> statement-breakpoint
ALTER TABLE `delivery_route_slots` ADD COLUMN `employee_eligibility_id` text
  REFERENCES `delivery_employee_eligibility_reviews`(`id`) ON UPDATE no action ON DELETE restrict;
--> statement-breakpoint
ALTER TABLE `delivery_route_slots` ADD COLUMN `retail_license_evidence_id` text
  REFERENCES `retail_location_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict;
--> statement-breakpoint
ALTER TABLE `delivery_route_slots` ADD COLUMN `delivery_permit_evidence_id` text
  REFERENCES `retail_location_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict;
--> statement-breakpoint
CREATE TABLE `delivery_non_event_reviews` (
  `id` text PRIMARY KEY NOT NULL,
  `delivery_id` text NOT NULL,
  `route_slot_id` text NOT NULL,
  `decision` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `address_evidence_digest` text NOT NULL,
  `reviewed_by_ref` text NOT NULL,
  `reviewed_at` integer NOT NULL,
  `valid_through` integer NOT NULL,
  `recorded_at` integer NOT NULL,
  FOREIGN KEY (`delivery_id`) REFERENCES `deliveries`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`route_slot_id`) REFERENCES `delivery_route_slots`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_non_event_decision` CHECK(`decision` IN ('non_event', 'event', 'unverified')),
  CONSTRAINT `ck_non_event_evidence` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_non_event_address_digest` CHECK(length(`address_evidence_digest`) = 64 AND `address_evidence_digest` NOT GLOB '*[^a-f0-9]*'),
  CONSTRAINT `ck_non_event_reviewer` CHECK(length(trim(`reviewed_by_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_non_event_window` CHECK(`reviewed_at` > 0 AND `valid_through` > `reviewed_at` AND `recorded_at` >= `reviewed_at`)
);
--> statement-breakpoint
CREATE INDEX `idx_non_event_delivery_review`
  ON `delivery_non_event_reviews` (`delivery_id`, `route_slot_id`, `reviewed_at`);
--> statement-breakpoint
ALTER TABLE `deliveries` ADD COLUMN `non_event_review_id` text
  REFERENCES `delivery_non_event_reviews`(`id`) ON UPDATE no action ON DELETE restrict;
--> statement-breakpoint
CREATE TABLE `delivery_compliance_snapshots` (
  `id` text PRIMARY KEY NOT NULL,
  `delivery_id` text NOT NULL,
  `order_id` text NOT NULL,
  `route_slot_id` text NOT NULL,
  `origin_retail_location_id` text NOT NULL,
  `order_received_channel` text NOT NULL,
  `order_received_at` integer NOT NULL,
  `invoice_number` text NOT NULL,
  `retail_license_evidence_id` text NOT NULL,
  `delivery_permit_evidence_id` text NOT NULL,
  `employee_eligibility_id` text NOT NULL,
  `scheduled_non_event_review_id` text NOT NULL,
  `handoff_employee_ref` text NOT NULL,
  `handoff_non_event_confirmed_at` integer NOT NULL,
  `handoff_non_event_evidence_ref` text NOT NULL,
  `delivered_at` integer NOT NULL,
  `id_type_checked` text NOT NULL,
  `address_evidence_digest` text NOT NULL,
  `address_pii_key_version` integer NOT NULL,
  `recorded_by_ref` text NOT NULL,
  `recorded_at` integer NOT NULL,
  FOREIGN KEY (`delivery_id`) REFERENCES `deliveries`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`order_id`) REFERENCES `orders`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`route_slot_id`) REFERENCES `delivery_route_slots`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`origin_retail_location_id`) REFERENCES `retail_locations`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`retail_license_evidence_id`) REFERENCES `retail_location_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`delivery_permit_evidence_id`) REFERENCES `retail_location_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`employee_eligibility_id`) REFERENCES `delivery_employee_eligibility_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`scheduled_non_event_review_id`) REFERENCES `delivery_non_event_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_delivery_compliance_channel` CHECK(`order_received_channel` IN ('web_checkout', 'subscription_renewal')),
  CONSTRAINT `ck_delivery_compliance_invoice` CHECK(length(trim(`invoice_number`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_delivery_compliance_employee` CHECK(length(trim(`handoff_employee_ref`)) BETWEEN 2 AND 80),
  CONSTRAINT `ck_delivery_compliance_non_event_evidence` CHECK(length(trim(`handoff_non_event_evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_delivery_compliance_id_type` CHECK(`id_type_checked` IN ('driver_license', 'state_id', 'passport', 'military_id')),
  CONSTRAINT `ck_delivery_compliance_address_digest` CHECK(length(`address_evidence_digest`) = 64 AND `address_evidence_digest` NOT GLOB '*[^a-f0-9]*'),
  CONSTRAINT `ck_delivery_compliance_times` CHECK(`order_received_at` > 0 AND `delivered_at` >= `order_received_at` AND `handoff_non_event_confirmed_at` = `delivered_at` AND `recorded_at` >= `delivered_at`),
  CONSTRAINT `ck_delivery_compliance_pii_key` CHECK(`address_pii_key_version` > 0)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_delivery_compliance_snapshot`
  ON `delivery_compliance_snapshots` (`delivery_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_delivery_compliance_invoice`
  ON `delivery_compliance_snapshots` (`invoice_number`);
--> statement-breakpoint
CREATE INDEX `idx_delivery_compliance_order`
  ON `delivery_compliance_snapshots` (`order_id`, `delivered_at`);
--> statement-breakpoint

-- Evidence and revocation ledgers are append-only.
CREATE TRIGGER `trg_location_authority_review_update_forbidden`
BEFORE UPDATE ON `retail_location_authority_reviews`
BEGIN
  SELECT RAISE(ABORT, 'location_authority_review_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_location_authority_review_delete_forbidden`
BEFORE DELETE ON `retail_location_authority_reviews`
BEGIN
  SELECT RAISE(ABORT, 'location_authority_review_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_location_authority_revocation_update_forbidden`
BEFORE UPDATE ON `retail_location_authority_revocations`
BEGIN
  SELECT RAISE(ABORT, 'location_authority_revocation_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_location_authority_revocation_delete_forbidden`
BEFORE DELETE ON `retail_location_authority_revocations`
BEGIN
  SELECT RAISE(ABORT, 'location_authority_revocation_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_employee_eligibility_review_update_forbidden`
BEFORE UPDATE ON `delivery_employee_eligibility_reviews`
BEGIN
  SELECT RAISE(ABORT, 'employee_eligibility_review_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_employee_eligibility_review_delete_forbidden`
BEFORE DELETE ON `delivery_employee_eligibility_reviews`
BEGIN
  SELECT RAISE(ABORT, 'employee_eligibility_review_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_employee_eligibility_revocation_update_forbidden`
BEFORE UPDATE ON `delivery_employee_eligibility_revocations`
BEGIN
  SELECT RAISE(ABORT, 'employee_eligibility_revocation_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_employee_eligibility_revocation_delete_forbidden`
BEFORE DELETE ON `delivery_employee_eligibility_revocations`
BEGIN
  SELECT RAISE(ABORT, 'employee_eligibility_revocation_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_non_event_review_update_forbidden`
BEFORE UPDATE ON `delivery_non_event_reviews`
BEGIN
  SELECT RAISE(ABORT, 'non_event_review_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_non_event_review_delete_forbidden`
BEFORE DELETE ON `delivery_non_event_reviews`
BEGIN
  SELECT RAISE(ABORT, 'non_event_review_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_compliance_snapshot_update_forbidden`
BEFORE UPDATE ON `delivery_compliance_snapshots`
BEGIN
  SELECT RAISE(ABORT, 'delivery_compliance_snapshot_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_compliance_snapshot_delete_forbidden`
BEFORE DELETE ON `delivery_compliance_snapshots`
BEGIN
  SELECT RAISE(ABORT, 'delivery_compliance_snapshot_delete_forbidden');
END;
--> statement-breakpoint

-- A route may become operational only when exact location and employee evidence
-- versions cover the entire route window and no effective revocation exists.
CREATE TRIGGER `trg_route_slot_exact_evidence_insert`
BEFORE INSERT ON `delivery_route_slots`
WHEN NEW.`status` IN ('open', 'closed', 'in_progress') AND NOT EXISTS (
  SELECT 1
  FROM `delivery_zones` zone
  JOIN `retail_locations` location ON location.`id` = zone.`retail_location_id`
  JOIN `delivery_employee_eligibility_reviews` employee ON employee.`id` = NEW.`employee_eligibility_id`
  JOIN `retail_location_authority_reviews` license ON license.`id` = NEW.`retail_license_evidence_id`
  JOIN `retail_location_authority_reviews` permit ON permit.`id` = NEW.`delivery_permit_evidence_id`
  WHERE zone.`id` = NEW.`zone_id`
    AND employee.`employee_ref` = NEW.`assigned_employee_ref`
    AND employee.`role` IN ('owner', 'employee')
    AND employee.`age_21_verified_at` <= NEW.`starts_at`
    AND employee.`valid_from` <= NEW.`starts_at` AND employee.`valid_through` > NEW.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `delivery_employee_eligibility_revocations` revocation WHERE revocation.`eligibility_review_id` = employee.`id` AND revocation.`revoked_at` <= NEW.`ends_at`)
    AND license.`retail_location_id` = location.`id` AND license.`authority_kind` = 'retail_license'
    AND license.`authority_ref` = location.`license_ref`
    AND license.`valid_from` <= NEW.`starts_at` AND license.`valid_through` > NEW.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = license.`id` AND revocation.`revoked_at` <= NEW.`ends_at`)
    AND permit.`retail_location_id` = location.`id` AND permit.`authority_kind` = 'delivery_permit'
    AND permit.`authority_ref` = location.`delivery_permit_ref`
    AND permit.`valid_from` <= NEW.`starts_at` AND permit.`valid_through` > NEW.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = permit.`id` AND revocation.`revoked_at` <= NEW.`ends_at`)
)
BEGIN
  SELECT RAISE(ABORT, 'route_compliance_evidence_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_route_reservation_exact_evidence_insert`
BEFORE INSERT ON `delivery_route_reservations`
WHEN NEW.`status` IN ('held', 'confirmed') AND NOT EXISTS (
  SELECT 1
  FROM `delivery_route_slots` slot
  JOIN `delivery_zones` zone ON zone.`id` = slot.`zone_id`
  JOIN `retail_locations` location ON location.`id` = zone.`retail_location_id`
  JOIN `delivery_employee_eligibility_reviews` employee ON employee.`id` = slot.`employee_eligibility_id`
  JOIN `retail_location_authority_reviews` license ON license.`id` = slot.`retail_license_evidence_id`
  JOIN `retail_location_authority_reviews` permit ON permit.`id` = slot.`delivery_permit_evidence_id`
  WHERE slot.`id` = NEW.`slot_id`
    AND employee.`employee_ref` = slot.`assigned_employee_ref`
    AND employee.`valid_from` <= slot.`starts_at` AND employee.`valid_through` > slot.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `delivery_employee_eligibility_revocations` revocation WHERE revocation.`eligibility_review_id` = employee.`id` AND revocation.`revoked_at` <= slot.`ends_at`)
    AND license.`retail_location_id` = location.`id` AND license.`authority_kind` = 'retail_license' AND license.`authority_ref` = location.`license_ref`
    AND license.`valid_from` <= slot.`starts_at` AND license.`valid_through` > slot.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = license.`id` AND revocation.`revoked_at` <= slot.`ends_at`)
    AND permit.`retail_location_id` = location.`id` AND permit.`authority_kind` = 'delivery_permit' AND permit.`authority_ref` = location.`delivery_permit_ref`
    AND permit.`valid_from` <= slot.`starts_at` AND permit.`valid_through` > slot.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = permit.`id` AND revocation.`revoked_at` <= slot.`ends_at`)
)
BEGIN
  SELECT RAISE(ABORT, 'route_compliance_evidence_unavailable');
END;
--> statement-breakpoint

CREATE TRIGGER `trg_non_event_review_insert_valid`
BEFORE INSERT ON `delivery_non_event_reviews`
WHEN NOT EXISTS (
  SELECT 1 FROM `deliveries` delivery
  JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`route_slot_id`
  WHERE delivery.`id` = NEW.`delivery_id`
    AND delivery.`status` IN ('pending', 'failed', 'scheduled')
    AND slot.`ends_at` <= NEW.`valid_through`
    AND NEW.`reviewed_at` <= slot.`starts_at`
)
BEGIN
  SELECT RAISE(ABORT, 'non_event_review_invalid');
END;
--> statement-breakpoint

-- Scheduling, reassignment, dispatch, and handoff all re-check the exact
-- versions instead of trusting the environment roster or mutable references.
CREATE TRIGGER `trg_delivery_exact_evidence_before_transition`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NEW.`status` IN ('scheduled', 'out_for_delivery', 'delivered') AND NOT EXISTS (
  SELECT 1
  FROM `orders` orders
  JOIN `delivery_route_slots` slot ON slot.`id` = NEW.`route_slot_id`
  JOIN `delivery_zones` zone ON zone.`id` = slot.`zone_id`
  JOIN `retail_locations` location ON location.`id` = orders.`source_retail_location_id` AND location.`id` = zone.`retail_location_id`
  JOIN `delivery_employee_eligibility_reviews` employee ON employee.`id` = slot.`employee_eligibility_id`
  JOIN `retail_location_authority_reviews` license ON license.`id` = slot.`retail_license_evidence_id`
  JOIN `retail_location_authority_reviews` permit ON permit.`id` = slot.`delivery_permit_evidence_id`
  JOIN `delivery_non_event_reviews` non_event ON non_event.`id` = NEW.`non_event_review_id`
  WHERE orders.`id` = NEW.`order_id`
    AND employee.`employee_ref` = NEW.`assigned_employee_ref`
    AND employee.`valid_from` <= NEW.`updated_at` AND employee.`valid_through` > NEW.`updated_at`
    AND NOT EXISTS (SELECT 1 FROM `delivery_employee_eligibility_revocations` revocation WHERE revocation.`eligibility_review_id` = employee.`id` AND revocation.`revoked_at` <= NEW.`updated_at`)
    AND license.`retail_location_id` = location.`id` AND license.`authority_kind` = 'retail_license' AND license.`authority_ref` = location.`license_ref`
    AND license.`valid_from` <= NEW.`updated_at` AND license.`valid_through` > NEW.`updated_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = license.`id` AND revocation.`revoked_at` <= NEW.`updated_at`)
    AND permit.`retail_location_id` = location.`id` AND permit.`authority_kind` = 'delivery_permit' AND permit.`authority_ref` = location.`delivery_permit_ref`
    AND permit.`valid_from` <= NEW.`updated_at` AND permit.`valid_through` > NEW.`updated_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = permit.`id` AND revocation.`revoked_at` <= NEW.`updated_at`)
    AND non_event.`delivery_id` = NEW.`id` AND non_event.`route_slot_id` = slot.`id`
    AND non_event.`decision` = 'non_event' AND non_event.`valid_through` >= slot.`ends_at`
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_compliance_evidence_unavailable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_scheduled_delivery_reassignment_evidence`
BEFORE UPDATE OF `route_slot_id`, `assigned_employee_ref`, `non_event_review_id` ON `deliveries`
WHEN NEW.`status` = 'scheduled' AND (
  OLD.`route_slot_id` != NEW.`route_slot_id`
  OR OLD.`assigned_employee_ref` != NEW.`assigned_employee_ref`
  OR COALESCE(OLD.`non_event_review_id`, '') != COALESCE(NEW.`non_event_review_id`, '')
) AND NOT EXISTS (
  SELECT 1
  FROM `delivery_route_slots` slot
  JOIN `delivery_employee_eligibility_reviews` employee ON employee.`id` = slot.`employee_eligibility_id`
  JOIN `delivery_non_event_reviews` non_event ON non_event.`id` = NEW.`non_event_review_id`
  WHERE slot.`id` = NEW.`route_slot_id`
    AND employee.`employee_ref` = NEW.`assigned_employee_ref`
    AND employee.`valid_from` <= NEW.`updated_at` AND employee.`valid_through` > slot.`ends_at`
    AND NOT EXISTS (SELECT 1 FROM `delivery_employee_eligibility_revocations` revocation WHERE revocation.`eligibility_review_id` = employee.`id` AND revocation.`revoked_at` <= slot.`ends_at`)
    AND non_event.`delivery_id` = NEW.`id` AND non_event.`route_slot_id` = slot.`id`
    AND non_event.`decision` = 'non_event' AND non_event.`valid_through` >= slot.`ends_at`
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_reassignment_compliance_evidence_unavailable');
END;
--> statement-breakpoint

CREATE TRIGGER `trg_delivery_compliance_snapshot_insert_valid`
BEFORE INSERT ON `delivery_compliance_snapshots`
WHEN NOT EXISTS (
  SELECT 1
  FROM `deliveries` delivery
  JOIN `orders` orders ON orders.`id` = delivery.`order_id`
  JOIN `delivery_route_slots` slot ON slot.`id` = delivery.`route_slot_id`
  JOIN `delivery_zones` zone ON zone.`id` = slot.`zone_id`
  JOIN `retail_locations` location ON location.`id` = orders.`source_retail_location_id` AND location.`id` = zone.`retail_location_id`
  JOIN `delivery_employee_eligibility_reviews` employee ON employee.`id` = slot.`employee_eligibility_id`
  JOIN `retail_location_authority_reviews` license ON license.`id` = slot.`retail_license_evidence_id`
  JOIN `retail_location_authority_reviews` permit ON permit.`id` = slot.`delivery_permit_evidence_id`
  JOIN `delivery_non_event_reviews` non_event ON non_event.`id` = delivery.`non_event_review_id`
  WHERE delivery.`id` = NEW.`delivery_id` AND delivery.`status` = 'out_for_delivery'
    AND NEW.`order_id` = orders.`id` AND NEW.`route_slot_id` = slot.`id`
    AND NEW.`origin_retail_location_id` = location.`id`
    AND NEW.`order_received_channel` = CASE WHEN orders.`checkout_id` IS NOT NULL THEN 'web_checkout' ELSE 'subscription_renewal' END
    AND NEW.`order_received_at` = delivery.`order_received_at` AND NEW.`invoice_number` = delivery.`invoice_number`
    AND NEW.`retail_license_evidence_id` = license.`id` AND NEW.`delivery_permit_evidence_id` = permit.`id`
    AND NEW.`employee_eligibility_id` = employee.`id` AND NEW.`scheduled_non_event_review_id` = non_event.`id`
    AND NEW.`handoff_employee_ref` = delivery.`assigned_employee_ref`
    AND NEW.`address_evidence_digest` = non_event.`address_evidence_digest`
    AND NEW.`address_pii_key_version` = delivery.`pii_key_version`
    AND employee.`employee_ref` = delivery.`assigned_employee_ref`
    AND employee.`valid_from` <= NEW.`delivered_at` AND employee.`valid_through` > NEW.`delivered_at`
    AND NOT EXISTS (SELECT 1 FROM `delivery_employee_eligibility_revocations` revocation WHERE revocation.`eligibility_review_id` = employee.`id` AND revocation.`revoked_at` <= NEW.`delivered_at`)
    AND license.`authority_kind` = 'retail_license' AND license.`retail_location_id` = location.`id` AND license.`authority_ref` = location.`license_ref`
    AND license.`valid_from` <= NEW.`delivered_at` AND license.`valid_through` > NEW.`delivered_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = license.`id` AND revocation.`revoked_at` <= NEW.`delivered_at`)
    AND permit.`authority_kind` = 'delivery_permit' AND permit.`retail_location_id` = location.`id` AND permit.`authority_ref` = location.`delivery_permit_ref`
    AND permit.`valid_from` <= NEW.`delivered_at` AND permit.`valid_through` > NEW.`delivered_at`
    AND NOT EXISTS (SELECT 1 FROM `retail_location_authority_revocations` revocation WHERE revocation.`authority_review_id` = permit.`id` AND revocation.`revoked_at` <= NEW.`delivered_at`)
    AND non_event.`decision` = 'non_event' AND non_event.`route_slot_id` = slot.`id` AND non_event.`valid_through` >= NEW.`delivered_at`
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_compliance_snapshot_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_snapshot_required_before_handoff`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NEW.`status` = 'delivered' AND NOT EXISTS (
  SELECT 1 FROM `delivery_compliance_snapshots` snapshot
  WHERE snapshot.`delivery_id` = NEW.`id`
    AND snapshot.`order_id` = NEW.`order_id`
    AND snapshot.`route_slot_id` = NEW.`route_slot_id`
    AND snapshot.`delivered_at` = NEW.`delivered_at`
    AND snapshot.`id_type_checked` = NEW.`id_type_checked`
    AND snapshot.`handoff_employee_ref` = NEW.`assigned_employee_ref`
    AND snapshot.`scheduled_non_event_review_id` = NEW.`non_event_review_id`
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_compliance_snapshot_required');
END;
--> statement-breakpoint
PRAGMA optimize;
