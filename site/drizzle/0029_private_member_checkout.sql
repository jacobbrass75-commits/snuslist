ALTER TABLE `waitlist_members` ADD `invite_campaign_id` text;
--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `invite_issued_at` integer;
--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `invite_expires_at` integer;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_waitlist_invite_code_hmac` ON `waitlist_members` (`invite_code_hmac`);
--> statement-breakpoint
ALTER TABLE `checkout_flows` ADD `member_id` text REFERENCES `waitlist_members`(`id`);
--> statement-breakpoint
CREATE INDEX `idx_checkout_flows_member_status_expiry` ON `checkout_flows` (`member_id`,`status`,`expires_at`);
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD `member_id` text REFERENCES `waitlist_members`(`id`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_checkout_member_payable` ON `checkout_attempts` (`member_id`)
WHERE `member_id` IS NOT NULL AND `status` IN ('creating', 'created');
