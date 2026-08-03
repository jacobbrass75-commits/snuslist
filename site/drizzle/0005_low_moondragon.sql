ALTER TABLE `deliveries` ADD `recipient_age_checked_at` integer;--> statement-breakpoint
ALTER TABLE `deliveries` ADD `address_verified_at` integer;--> statement-breakpoint
ALTER TABLE `orders` ADD `recipient_name_cipher` text;--> statement-breakpoint
ALTER TABLE `orders` ADD `recipient_name_iv` text;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_transition`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status` AND NOT (
	(OLD.`status` = 'pending' AND NEW.`status` IN ('scheduled', 'cancelled')) OR
	(OLD.`status` = 'scheduled' AND NEW.`status` IN ('out_for_delivery', 'cancelled')) OR
	(OLD.`status` = 'out_for_delivery' AND NEW.`status` IN ('delivered', 'failed')) OR
	(OLD.`status` = 'failed' AND NEW.`status` = 'scheduled')
)
BEGIN
	SELECT RAISE(ABORT, 'delivery_status_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_fields`
BEFORE UPDATE OF `status` ON `deliveries`
WHEN (
	NEW.`status` = 'scheduled' AND (NEW.`assigned_employee_ref` IS NULL OR NEW.`scheduled_at` IS NULL)
) OR (
	NEW.`status` = 'out_for_delivery' AND NEW.`assigned_employee_ref` IS NULL
) OR (
	NEW.`status` = 'delivered' AND (
		NEW.`assigned_employee_ref` IS NULL OR NEW.`delivered_at` IS NULL OR NEW.`id_type_checked` IS NULL OR
		NEW.`recipient_age_checked_at` IS NULL OR NEW.`address_verified_at` IS NULL
	)
) OR (
	NEW.`status` = 'failed' AND (NEW.`assigned_employee_ref` IS NULL OR NEW.`failed_reason` IS NULL)
)
BEGIN
	SELECT RAISE(ABORT, 'delivery_status_fields_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_sync`
AFTER UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status`
BEGIN
	UPDATE `orders`
	SET `status` = CASE NEW.`status`
		WHEN 'scheduled' THEN 'scheduled'
		WHEN 'out_for_delivery' THEN 'out_for_delivery'
		WHEN 'delivered' THEN 'delivered'
		WHEN 'failed' THEN 'failed_delivery'
		WHEN 'cancelled' THEN CASE WHEN `status` IN ('refunded', 'disputed') THEN `status` ELSE 'cancelled' END
		ELSE `status`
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
PRAGMA optimize;
