PRAGMA defer_foreign_keys=ON;--> statement-breakpoint
CREATE TABLE `__new_waitlist_outbox` (
	`id` text PRIMARY KEY NOT NULL,
	`member_id` text NOT NULL,
	`kind` text NOT NULL,
	`campaign_id` text,
	`payload_cipher` text NOT NULL,
	`payload_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer NOT NULL,
	`last_error_code` text,
	`created_at` integer NOT NULL,
	`sent_at` integer,
	FOREIGN KEY (`member_id`) REFERENCES `waitlist_members`(`id`) ON UPDATE no action ON DELETE cascade,
	CONSTRAINT "ck_waitlist_outbox_kind" CHECK("__new_waitlist_outbox"."kind" IN ('confirmation', 'drop_invite')),
	CONSTRAINT "ck_waitlist_outbox_status" CHECK("__new_waitlist_outbox"."status" IN ('pending', 'sending', 'sent', 'failed')),
	CONSTRAINT "ck_waitlist_outbox_attempts" CHECK("__new_waitlist_outbox"."attempts" BETWEEN 0 AND 12)
);
--> statement-breakpoint
INSERT INTO `__new_waitlist_outbox`("id", "member_id", "kind", "campaign_id", "payload_cipher", "payload_iv", "pii_key_version", "status", "attempts", "next_attempt_at", "last_error_code", "created_at", "sent_at") SELECT "id", "member_id", "kind", NULL, "payload_cipher", "payload_iv", "pii_key_version", "status", "attempts", "next_attempt_at", "last_error_code", "created_at", "sent_at" FROM `waitlist_outbox`;--> statement-breakpoint
DROP TABLE `waitlist_outbox`;--> statement-breakpoint
ALTER TABLE `__new_waitlist_outbox` RENAME TO `waitlist_outbox`;--> statement-breakpoint
PRAGMA defer_foreign_keys=OFF;--> statement-breakpoint
CREATE INDEX `idx_waitlist_outbox_status_attempt` ON `waitlist_outbox` (`status`,`next_attempt_at`);--> statement-breakpoint
CREATE UNIQUE INDEX `uq_waitlist_outbox_campaign_member` ON `waitlist_outbox` (`campaign_id`,`member_id`);--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `unsubscribe_token_cipher` text;--> statement-breakpoint
ALTER TABLE `waitlist_members` ADD `unsubscribe_token_iv` text;
--> statement-breakpoint
PRAGMA optimize;
