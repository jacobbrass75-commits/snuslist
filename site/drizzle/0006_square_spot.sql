CREATE TABLE `commerce_outbox` (
	`id` text PRIMARY KEY NOT NULL,
	`subject_ref` text NOT NULL,
	`kind` text NOT NULL,
	`payload_cipher` text NOT NULL,
	`payload_iv` text NOT NULL,
	`pii_key_version` integer NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer NOT NULL,
	`last_error_code` text,
	`created_at` integer NOT NULL,
	`sent_at` integer,
	CONSTRAINT "ck_commerce_outbox_kind" CHECK("commerce_outbox"."kind" IN ('order_confirmation', 'operator_new_order', 'operator_paid_exception')),
	CONSTRAINT "ck_commerce_outbox_status" CHECK("commerce_outbox"."status" IN ('pending', 'sending', 'sent', 'failed')),
	CONSTRAINT "ck_commerce_outbox_attempts" CHECK("commerce_outbox"."attempts" BETWEEN 0 AND 12)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_subject_kind` ON `commerce_outbox` (`subject_ref`,`kind`);--> statement-breakpoint
CREATE INDEX `idx_commerce_outbox_status_attempt` ON `commerce_outbox` (`status`,`next_attempt_at`);
--> statement-breakpoint
PRAGMA optimize;
