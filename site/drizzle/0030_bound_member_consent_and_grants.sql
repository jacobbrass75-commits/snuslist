CREATE TABLE `_0030_anonymous_payable_guard` (`ok` integer NOT NULL CHECK (`ok` = 1));
--> statement-breakpoint
INSERT INTO `_0030_anonymous_payable_guard` (`ok`)
SELECT CASE WHEN EXISTS (
  SELECT 1 FROM `checkout_attempts`
  WHERE `member_id` IS NULL AND `status` IN ('creating', 'created')
) THEN 0 ELSE 1 END;
--> statement-breakpoint
DROP TABLE `_0030_anonymous_payable_guard`;
--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `pending_consent_version` text;
--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `pending_consent_at` integer;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `delivery_grant_id` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `subject_binding_digest` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `input_digest` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `delivery_locality` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `delivery_day` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `order_cutoff` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `delivery_fee_amount` integer;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `subscription_delivery_price_ref` text;
--> statement-breakpoint
ALTER TABLE `verification_grants` ADD `retail_location_id` text REFERENCES `retail_locations`(`id`);
--> statement-breakpoint
CREATE INDEX `idx_verification_delivery_input` ON `verification_grants` (`flow_id`,`kind`,`input_digest`,`status`,`expires_at`);
--> statement-breakpoint
ALTER TABLE `checkout_flows` ADD `delivery_provider_attempts` integer NOT NULL DEFAULT 0
CHECK (`delivery_provider_attempts` BETWEEN 0 AND 6);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_member_active` ON `checkout_flows` (`member_id`)
WHERE `member_id` IS NOT NULL AND `status` = 'active';
