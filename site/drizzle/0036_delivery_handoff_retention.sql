-- Keep the complete Colorado delivery record for at least 400 days after the
-- attended handoff, even when delivery occurs long after the order was placed.
UPDATE `deliveries`
SET `retention_delete_at` = MAX(`retention_delete_at`, `delivered_at` + 34560000000)
WHERE `status` = 'delivered' AND `delivered_at` IS NOT NULL;
--> statement-breakpoint
UPDATE `orders`
SET `retention_delete_at` = MAX(
  `retention_delete_at`,
  COALESCE((
    SELECT delivery.`delivered_at` + 34560000000
    FROM `deliveries` delivery
    WHERE delivery.`order_id` = `orders`.`id`
      AND delivery.`status` = 'delivered' AND delivery.`delivered_at` IS NOT NULL
  ), `retention_delete_at`)
)
WHERE EXISTS (
  SELECT 1 FROM `deliveries` delivery
  WHERE delivery.`order_id` = `orders`.`id`
    AND delivery.`status` = 'delivered' AND delivery.`delivered_at` IS NOT NULL
);
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_handoff_retention_guard_insert`
BEFORE INSERT ON `deliveries`
WHEN NEW.`status` = 'delivered' AND (
  NEW.`delivered_at` IS NULL
  OR NEW.`retention_delete_at` < NEW.`delivered_at` + 34560000000
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_handoff_retention_too_short');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_handoff_retention_guard_update`
BEFORE UPDATE OF `status`, `delivered_at`, `retention_delete_at` ON `deliveries`
WHEN NEW.`status` = 'delivered' AND (
  NEW.`delivered_at` IS NULL
  OR NEW.`retention_delete_at` < NEW.`delivered_at` + 34560000000
)
BEGIN
  SELECT RAISE(ABORT, 'delivery_handoff_retention_too_short');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_handoff_extend_order_retention`
AFTER UPDATE OF `status`, `delivered_at`, `retention_delete_at` ON `deliveries`
WHEN NEW.`status` = 'delivered' AND NEW.`delivered_at` IS NOT NULL
BEGIN
  UPDATE `orders`
  SET `retention_delete_at` = MAX(`retention_delete_at`, NEW.`delivered_at` + 34560000000),
      `updated_at` = MAX(`updated_at`, NEW.`updated_at`)
  WHERE `id` = NEW.`order_id`;
END;
--> statement-breakpoint
PRAGMA optimize;
