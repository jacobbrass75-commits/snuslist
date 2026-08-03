ALTER TABLE `checkout_attempts` ADD `promotion_id` text;--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD `promotion_code` text;--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD `promotion_coupon_ref` text;--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD `promotion_config_digest` text;
--> statement-breakpoint
PRAGMA optimize;
