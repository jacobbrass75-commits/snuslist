ALTER TABLE `checkout_attempts` ADD `subscription_terms_version` text;
--> statement-breakpoint
PRAGMA optimize;
