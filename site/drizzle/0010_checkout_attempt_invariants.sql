CREATE TABLE `__migration_guard_0010` (
	`checkout_invariant_violations` integer NOT NULL,
	CONSTRAINT `ck_0010_checkout_invariants_clean` CHECK (`checkout_invariant_violations` = 0)
);
--> statement-breakpoint
INSERT INTO `__migration_guard_0010` (`checkout_invariant_violations`)
SELECT COUNT(*)
FROM `checkout_attempts`
WHERE NOT (
	(
		`mode` = 'one_time'
		AND `recurring_consent_at` IS NULL
		AND `subscription_terms_version` IS NULL
	)
	OR
	(
		`mode` = 'subscription'
		AND `recurring_consent_at` IS NOT NULL
		AND `recurring_consent_at` > 0
		AND `subscription_terms_version` IS NOT NULL
		AND length(trim(`subscription_terms_version`)) BETWEEN 8 AND 100
	)
)
OR NOT (
	(
		`promotion_id` IS NULL
		AND `promotion_code` IS NULL
		AND `promotion_coupon_ref` IS NULL
		AND `promotion_config_digest` IS NULL
		AND `discount_amount` = 0
	)
	OR
	(
		`mode` = 'one_time'
		AND `promotion_id` IS NOT NULL
		AND `promotion_code` IS NOT NULL
		AND `promotion_coupon_ref` IS NOT NULL
		AND `promotion_config_digest` IS NOT NULL
		AND length(trim(`promotion_id`)) > 0
		AND length(trim(`promotion_code`)) > 0
		AND length(trim(`promotion_coupon_ref`)) > 0
		AND length(trim(`promotion_config_digest`)) > 0
		AND `discount_amount` > 0
	)
);
--> statement-breakpoint
DROP TABLE `__migration_guard_0010`;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_subscription_consent_insert`
BEFORE INSERT ON `checkout_attempts`
WHEN NOT (
	(
		NEW.`mode` = 'one_time'
		AND NEW.`recurring_consent_at` IS NULL
		AND NEW.`subscription_terms_version` IS NULL
	)
	OR
	(
		NEW.`mode` = 'subscription'
		AND NEW.`recurring_consent_at` IS NOT NULL
		AND NEW.`recurring_consent_at` > 0
		AND NEW.`subscription_terms_version` IS NOT NULL
		AND length(trim(NEW.`subscription_terms_version`)) BETWEEN 8 AND 100
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_subscription_consent_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_subscription_consent_update`
BEFORE UPDATE OF `mode`, `recurring_consent_at`, `subscription_terms_version` ON `checkout_attempts`
WHEN NOT (
	(
		NEW.`mode` = 'one_time'
		AND NEW.`recurring_consent_at` IS NULL
		AND NEW.`subscription_terms_version` IS NULL
	)
	OR
	(
		NEW.`mode` = 'subscription'
		AND NEW.`recurring_consent_at` IS NOT NULL
		AND NEW.`recurring_consent_at` > 0
		AND NEW.`subscription_terms_version` IS NOT NULL
		AND length(trim(NEW.`subscription_terms_version`)) BETWEEN 8 AND 100
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_subscription_consent_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_promotion_snapshot_insert`
BEFORE INSERT ON `checkout_attempts`
WHEN NOT (
	(
		NEW.`promotion_id` IS NULL
		AND NEW.`promotion_code` IS NULL
		AND NEW.`promotion_coupon_ref` IS NULL
		AND NEW.`promotion_config_digest` IS NULL
		AND NEW.`discount_amount` = 0
	)
	OR
	(
		NEW.`mode` = 'one_time'
		AND NEW.`promotion_id` IS NOT NULL
		AND NEW.`promotion_code` IS NOT NULL
		AND NEW.`promotion_coupon_ref` IS NOT NULL
		AND NEW.`promotion_config_digest` IS NOT NULL
		AND length(trim(NEW.`promotion_id`)) > 0
		AND length(trim(NEW.`promotion_code`)) > 0
		AND length(trim(NEW.`promotion_coupon_ref`)) > 0
		AND length(trim(NEW.`promotion_config_digest`)) > 0
		AND NEW.`discount_amount` > 0
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_promotion_snapshot_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_checkout_promotion_snapshot_update`
BEFORE UPDATE OF
	`mode`, `promotion_id`, `promotion_code`, `promotion_coupon_ref`, `promotion_config_digest`, `discount_amount`
ON `checkout_attempts`
WHEN NOT (
	(
		NEW.`promotion_id` IS NULL
		AND NEW.`promotion_code` IS NULL
		AND NEW.`promotion_coupon_ref` IS NULL
		AND NEW.`promotion_config_digest` IS NULL
		AND NEW.`discount_amount` = 0
	)
	OR
	(
		NEW.`mode` = 'one_time'
		AND NEW.`promotion_id` IS NOT NULL
		AND NEW.`promotion_code` IS NOT NULL
		AND NEW.`promotion_coupon_ref` IS NOT NULL
		AND NEW.`promotion_config_digest` IS NOT NULL
		AND length(trim(NEW.`promotion_id`)) > 0
		AND length(trim(NEW.`promotion_code`)) > 0
		AND length(trim(NEW.`promotion_coupon_ref`)) > 0
		AND length(trim(NEW.`promotion_config_digest`)) > 0
		AND NEW.`discount_amount` > 0
	)
)
BEGIN
	SELECT RAISE(ABORT, 'checkout_promotion_snapshot_invalid');
END;
--> statement-breakpoint
PRAGMA optimize;
