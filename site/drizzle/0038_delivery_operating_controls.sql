-- The environment roster is not evidence. These two operator-reviewed controls
-- are required at the database boundary before stock or delivery can progress.
CREATE TRIGGER `trg_inventory_delivery_controls_before_reservation`
BEFORE INSERT ON `inventory_reservations`
WHEN NEW.`status` = 'reserved'
BEGIN
  SELECT RAISE(ABORT, 'delivery_operating_controls_unavailable') WHERE (
    SELECT COUNT(DISTINCT `control`) FROM `compliance_controls`
    WHERE `control` IN ('delivery_employee_eligibility', 'non_event_delivery')
      AND `approved` = 1
      AND `approved_at` <= NEW.`created_at`
      AND length(trim(`evidence_ref`)) >= 8
      AND (`expires_at` IS NULL OR `expires_at` > NEW.`created_at` + 1209600000)
  ) != 2;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_delivery_controls_before_allocation`
BEFORE INSERT ON `subscription_inventory_allocations`
BEGIN
  SELECT RAISE(ABORT, 'delivery_operating_controls_unavailable') WHERE (
    SELECT COUNT(DISTINCT `control`) FROM `compliance_controls`
    WHERE `control` IN ('delivery_employee_eligibility', 'non_event_delivery')
      AND `approved` = 1
      AND `approved_at` <= NEW.`created_at`
      AND length(trim(`evidence_ref`)) >= 8
      AND (`expires_at` IS NULL OR `expires_at` > NEW.`created_at` + 1209600000)
  ) != 2;
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_operating_controls_before_transition`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NEW.`status` IN ('scheduled', 'out_for_delivery', 'delivered')
BEGIN
  SELECT RAISE(ABORT, 'delivery_operating_controls_unavailable') WHERE (
    SELECT COUNT(DISTINCT `control`) FROM `compliance_controls`
    WHERE `control` IN ('delivery_employee_eligibility', 'non_event_delivery')
      AND `approved` = 1
      AND `approved_at` <= NEW.`updated_at`
      AND length(trim(`evidence_ref`)) >= 8
      AND (`expires_at` IS NULL OR `expires_at` > COALESCE(NEW.`scheduled_at`, NEW.`updated_at`))
  ) != 2;
END;
--> statement-breakpoint
PRAGMA optimize;
