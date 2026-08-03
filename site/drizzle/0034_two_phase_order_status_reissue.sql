ALTER TABLE `order_status_tokens` ADD COLUMN `delivery_pending` integer NOT NULL DEFAULT 0
	CHECK (`delivery_pending` IN (0, 1));
--> statement-breakpoint
ALTER TABLE `commerce_outbox` ADD COLUMN `capability_token_id` text;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_capability_token`
	ON `commerce_outbox` (`capability_token_id`)
	WHERE `capability_token_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_order_status_token_pending_email`
	ON `order_status_tokens` (`order_id`)
	WHERE `purpose` = 'email' AND `delivery_pending` = 1 AND `revoked_at` IS NULL;
--> statement-breakpoint
CREATE TRIGGER `trg_order_status_pending_email_insert`
BEFORE INSERT ON `order_status_tokens`
WHEN NEW.`delivery_pending` = 1 AND NEW.`purpose` <> 'email'
BEGIN
	SELECT RAISE(ABORT, 'order_status_pending_delivery_requires_email');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_order_status_pending_email_update`
BEFORE UPDATE OF `delivery_pending`, `purpose` ON `order_status_tokens`
WHEN NEW.`delivery_pending` = 1 AND NEW.`purpose` <> 'email'
BEGIN
	SELECT RAISE(ABORT, 'order_status_pending_delivery_requires_email');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_order_status_delivery_pending_no_reopen`
BEFORE UPDATE OF `delivery_pending` ON `order_status_tokens`
WHEN OLD.`delivery_pending` = 0 AND NEW.`delivery_pending` = 1
BEGIN
	SELECT RAISE(ABORT, 'order_status_delivery_pending_reopen_forbidden');
END;
