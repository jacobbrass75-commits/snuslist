ALTER TABLE `waitlist_members` ADD `lookup_key_version` integer DEFAULT 1 NOT NULL;
--> statement-breakpoint
UPDATE `waitlist_members` SET `lookup_key_version` = `pii_key_version`;
--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `pii_aad_version` integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
DROP TRIGGER `trg_inventory_reservation_before_insert`;
--> statement-breakpoint
CREATE TRIGGER `trg_inventory_reservation_before_insert`
BEFORE INSERT ON `inventory_reservations`
WHEN NEW.`status` = 'reserved'
BEGIN
	SELECT RAISE(ABORT, 'inventory_unavailable') WHERE NOT EXISTS (
		SELECT 1
		FROM `inventory_lots` lot
		JOIN `checkout_attempts` checkout ON checkout.`id` = NEW.`checkout_id`
		JOIN `checkout_lines` line ON line.`checkout_id` = checkout.`id` AND line.`sku` = lot.`sku`
		JOIN `catalog_skus` sku ON sku.`sku` = line.`sku`
		JOIN `catalog_prices` price ON price.`sku` = sku.`sku`
		JOIN `retail_locations` location ON location.`id` = checkout.`retail_location_id`
		JOIN `delivery_zones` zone ON zone.`id` = checkout.`delivery_zone_id`
		WHERE lot.`id` = NEW.`lot_id`
			AND lot.`quantity_available` >= NEW.`quantity`
			AND length(trim(lot.`supplier_invoice_ref`)) > 0
			AND length(trim(lot.`lot_code`)) > 0
			AND (lot.`expires_at` IS NULL OR lot.`expires_at` > NEW.`created_at` + 1210500000)
			AND sku.`active` = 1
			AND sku.`authority_review_expires_at` > NEW.`created_at` + 1209600000
			AND length(trim(sku.`marketing_authority_ref`)) > 0
			AND length(trim(sku.`distributor_sku`)) > 0
			AND price.`provider` = checkout.`payment_provider`
			AND price.`mode` = checkout.`mode`
			AND price.`price_ref` = line.`price_ref`
			AND price.`active` = 1
			AND price.`currency` = 'usd'
			AND price.`unit_amount` = line.`unit_amount`
			AND location.`status` = 'active'
			AND location.`license_expires_at` > NEW.`created_at` + 1209600000
			AND location.`delivery_permit_expires_at` > NEW.`created_at` + 1209600000
			AND zone.`retail_location_id` = location.`id`
			AND zone.`status` = 'active'
			AND zone.`effective_at` <= NEW.`created_at`
			AND (zone.`expires_at` IS NULL OR zone.`expires_at` > NEW.`created_at` + 1209600000)
	);
	SELECT RAISE(ABORT, 'commerce_controls_unavailable') WHERE (
		SELECT COUNT(DISTINCT `control`) FROM `compliance_controls`
		WHERE `control` IN (
			'processor_approval', 'state_retail_license', 'delivery_permit', 'exact_sku_catalog',
			'tax_configuration', 'age_verification', 'service_zone'
		)
			AND `approved` = 1
			AND `approved_at` <= NEW.`created_at`
			AND length(trim(`evidence_ref`)) > 0
			AND (`expires_at` IS NULL OR `expires_at` > NEW.`created_at` + 1209600000)
	) != 7;
	SELECT RAISE(ABORT, 'subscription_control_unavailable')
	WHERE (SELECT `mode` FROM `checkout_attempts` WHERE `id` = NEW.`checkout_id`) = 'subscription'
		AND NOT EXISTS (
			SELECT 1 FROM `compliance_controls`
			WHERE `control` = 'subscription_approval' AND `approved` = 1
				AND `approved_at` <= NEW.`created_at`
				AND length(trim(`evidence_ref`)) > 0
				AND (`expires_at` IS NULL OR `expires_at` > NEW.`created_at` + 1209600000)
		);
END;
--> statement-breakpoint
PRAGMA optimize;
