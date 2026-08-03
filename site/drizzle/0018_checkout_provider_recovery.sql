ALTER TABLE `checkout_attempts` ADD COLUMN `provider_session_request` text;
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `provider_session_idempotency_key` text;
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `provider_session_phase` text NOT NULL DEFAULT 'not_prepared'
	CHECK (`provider_session_phase` IN ('not_prepared', 'session_preparing', 'session_ready', 'session_dispatching', 'session_ambiguous', 'session_created'));
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `provider_session_attempts` integer NOT NULL DEFAULT 0
	CHECK (`provider_session_attempts` BETWEEN 0 AND 100);
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `provider_session_ambiguous` integer NOT NULL DEFAULT 0
	CHECK (`provider_session_ambiguous` IN (0, 1));
--> statement-breakpoint
ALTER TABLE `checkout_attempts` ADD COLUMN `provider_last_error_code` text;
--> statement-breakpoint
UPDATE `checkout_attempts`
SET `provider_session_phase` = 'session_ambiguous',
	`provider_session_attempts` = 1,
	`provider_session_ambiguous` = 1,
	`provider_last_error_code` = 'legacy_provider_outcome_unknown'
WHERE `status` = 'creating' AND `provider_session_id` IS NULL;
--> statement-breakpoint
UPDATE `checkout_attempts`
SET `provider_session_phase` = 'session_created',
	`status` = CASE WHEN `status` = 'creating' THEN 'created' ELSE `status` END
WHERE `provider_session_id` IS NOT NULL;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_provider_state_before_insert`
BEFORE INSERT ON `checkout_attempts`
WHEN NOT (
	((NEW.`provider_session_request` IS NULL AND NEW.`provider_session_idempotency_key` IS NULL)
		OR (NEW.`provider_session_request` IS NOT NULL AND NEW.`provider_session_idempotency_key` IS NOT NULL))
	AND (
		(NEW.`provider_session_phase` IN ('not_prepared', 'session_preparing')
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NULL
			AND NEW.`provider_session_attempts` = 0 AND NEW.`provider_session_ambiguous` = 0)
		OR (NEW.`provider_session_phase` = 'session_ready'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NOT NULL
			AND NEW.`provider_customer_ref` IS NOT NULL AND NEW.`provider_session_ambiguous` = 0)
		OR (NEW.`provider_session_phase` = 'session_dispatching'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NOT NULL
			AND NEW.`provider_customer_ref` IS NOT NULL AND NEW.`provider_session_attempts` > 0)
		OR (NEW.`provider_session_phase` = 'session_ambiguous'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_attempts` > 0
			AND NEW.`provider_session_ambiguous` = 1
			AND ((NEW.`provider_session_request` IS NOT NULL AND NEW.`provider_customer_ref` IS NOT NULL)
				OR NEW.`provider_last_error_code` = 'legacy_provider_outcome_unknown'))
		OR (NEW.`provider_session_phase` = 'session_created' AND NEW.`provider_session_id` IS NOT NULL)
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_provider_state_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_provider_state_before_update`
BEFORE UPDATE ON `checkout_attempts`
WHEN NOT (
	((NEW.`provider_session_request` IS NULL AND NEW.`provider_session_idempotency_key` IS NULL)
		OR (NEW.`provider_session_request` IS NOT NULL AND NEW.`provider_session_idempotency_key` IS NOT NULL))
	AND (
		(NEW.`provider_session_phase` IN ('not_prepared', 'session_preparing')
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NULL
			AND NEW.`provider_session_attempts` = 0 AND NEW.`provider_session_ambiguous` = 0)
		OR (NEW.`provider_session_phase` = 'session_ready'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NOT NULL
			AND NEW.`provider_customer_ref` IS NOT NULL AND NEW.`provider_session_ambiguous` = 0)
		OR (NEW.`provider_session_phase` = 'session_dispatching'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_request` IS NOT NULL
			AND NEW.`provider_customer_ref` IS NOT NULL AND NEW.`provider_session_attempts` > 0)
		OR (NEW.`provider_session_phase` = 'session_ambiguous'
			AND NEW.`provider_session_id` IS NULL AND NEW.`provider_session_attempts` > 0
			AND NEW.`provider_session_ambiguous` = 1
			AND ((NEW.`provider_session_request` IS NOT NULL AND NEW.`provider_customer_ref` IS NOT NULL)
				OR NEW.`provider_last_error_code` = 'legacy_provider_outcome_unknown'))
		OR (NEW.`provider_session_phase` = 'session_created' AND NEW.`provider_session_id` IS NOT NULL)
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_provider_state_invalid');
END;
--> statement-breakpoint
PRAGMA optimize;
