DROP TRIGGER `trg_delivery_status_sync`;
--> statement-breakpoint
CREATE TRIGGER `trg_delivery_status_sync`
AFTER UPDATE OF `status` ON `deliveries`
WHEN OLD.`status` != NEW.`status`
BEGIN
	UPDATE `orders`
	SET `status` = CASE
		WHEN `status` IN ('refunded', 'disputed') THEN `status`
		ELSE CASE NEW.`status`
			WHEN 'scheduled' THEN 'scheduled'
			WHEN 'out_for_delivery' THEN 'out_for_delivery'
			WHEN 'delivered' THEN 'delivered'
			WHEN 'failed' THEN 'failed_delivery'
			WHEN 'cancelled' THEN 'cancelled'
			ELSE `status`
		END
	END,
	`updated_at` = NEW.`updated_at`
	WHERE `id` = NEW.`order_id`;

	INSERT INTO `audit_events` (`id`, `actor_ref`, `action`, `object_type`, `object_ref`, `metadata_json`, `occurred_at`)
	VALUES (
		lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' ||
			substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
		CASE
			WHEN NEW.`status` = 'cancelled' AND EXISTS (
				SELECT 1 FROM `orders` WHERE `id` = NEW.`order_id` AND `status` IN ('refunded', 'disputed')
			) THEN 'system:financial-control'
			WHEN NEW.`status` = 'cancelled' THEN 'system:delivery-control'
			ELSE 'operator:route-desk'
		END,
		'delivery.' || NEW.`status`,
		'order',
		NEW.`order_id`,
		json_object(
			'deliveryId', NEW.`id`, 'from', OLD.`status`, 'to', NEW.`status`,
			'assignedEmployeeRef', NEW.`assigned_employee_ref`
		),
		NEW.`updated_at`
	);
END;
--> statement-breakpoint
INSERT INTO `audit_events` (`id`, `actor_ref`, `action`, `object_type`, `object_ref`, `metadata_json`, `occurred_at`)
SELECT
	lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)), 2) || '-' ||
		substr('89ab', abs(random()) % 4 + 1, 1) || substr(hex(randomblob(2)), 2) || '-' || hex(randomblob(6))),
	'system:migration',
	'audit.delivery_attribution_corrected',
	'order',
	legacy.`object_ref`,
	json_object(
		'originalEventId', legacy.`id`,
		'originalAction', legacy.`action`,
		'originalActorRef', legacy.`actor_ref`,
		'correctedActorRef', CASE
			WHEN legacy.`action` = 'delivery.cancelled' AND EXISTS (
				SELECT 1 FROM `audit_events` financial
				WHERE financial.`object_type` = 'order' AND financial.`object_ref` = legacy.`object_ref`
					AND financial.`occurred_at` = legacy.`occurred_at`
					AND financial.`action` IN ('order.refunded', 'order.disputed')
			) THEN 'system:financial-control'
			WHEN legacy.`action` = 'delivery.cancelled' THEN 'system:delivery-control'
			ELSE 'operator:route-desk'
		END,
		'assignedEmployeeRef', CASE
			WHEN legacy.`actor_ref` LIKE 'operator:%' AND legacy.`actor_ref` != 'operator:system'
			THEN substr(legacy.`actor_ref`, length('operator:') + 1)
			ELSE NULL
		END
	),
	legacy.`occurred_at`
FROM `audit_events` legacy
WHERE legacy.`object_type` = 'order'
	AND legacy.`action` IN ('delivery.scheduled', 'delivery.out_for_delivery', 'delivery.delivered', 'delivery.failed', 'delivery.cancelled')
	AND legacy.`actor_ref` LIKE 'operator:%'
	AND legacy.`actor_ref` != 'operator:route-desk';
--> statement-breakpoint
PRAGMA optimize;
