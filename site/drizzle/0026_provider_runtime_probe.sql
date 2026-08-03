CREATE TABLE `provider_probe_results` (
  `id` text PRIMARY KEY NOT NULL,
  `probe_name` text NOT NULL,
  `config_digest` text NOT NULL,
  `status` text NOT NULL,
  `details_json` text NOT NULL,
  `actor_ref` text NOT NULL,
  `checked_at` integer NOT NULL,
  `valid_until` integer NOT NULL,
  CONSTRAINT `ck_provider_probe_name` CHECK (length(trim(`probe_name`)) BETWEEN 3 AND 100),
  CONSTRAINT `ck_provider_probe_digest` CHECK (typeof(`config_digest`) = 'text' AND length(`config_digest`) = 64),
  CONSTRAINT `ck_provider_probe_status` CHECK (`status` IN ('passed', 'failed')),
  CONSTRAINT `ck_provider_probe_details` CHECK (json_valid(`details_json`)),
  CONSTRAINT `ck_provider_probe_actor` CHECK (length(trim(`actor_ref`)) BETWEEN 3 AND 100),
  CONSTRAINT `ck_provider_probe_window` CHECK (
    typeof(`checked_at`) = 'integer' AND typeof(`valid_until`) = 'integer'
    AND `checked_at` BETWEEN 0 AND 9007199254740991
    AND `valid_until` BETWEEN 1 AND 9007199254740991
    AND `valid_until` > `checked_at`
  )
);
--> statement-breakpoint
CREATE INDEX `idx_provider_probe_config_time`
ON `provider_probe_results` (`probe_name`, `config_digest`, `checked_at` DESC);
--> statement-breakpoint
CREATE TRIGGER `trg_provider_probe_immutable_update`
BEFORE UPDATE ON `provider_probe_results`
BEGIN
  SELECT RAISE(ABORT, 'provider_probe_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_provider_probe_immutable_delete`
BEFORE DELETE ON `provider_probe_results`
BEGIN
  SELECT RAISE(ABORT, 'provider_probe_delete_forbidden');
END;
--> statement-breakpoint
CREATE TABLE `provider_webhook_signature_verifications` (
  `id` text PRIMARY KEY NOT NULL,
  `provider` text NOT NULL,
  `event_id` text NOT NULL,
  `event_type` text NOT NULL,
  `config_digest` text NOT NULL,
  `signature_source` text NOT NULL,
  `verified_at` integer NOT NULL,
  CONSTRAINT `ck_provider_webhook_verification_provider` CHECK (`provider` = 'stripe'),
  CONSTRAINT `ck_provider_webhook_verification_event_id` CHECK (length(trim(`event_id`)) BETWEEN 7 AND 100),
  CONSTRAINT `ck_provider_webhook_verification_event_type` CHECK (length(trim(`event_type`)) BETWEEN 3 AND 100),
  CONSTRAINT `ck_provider_webhook_verification_digest` CHECK (typeof(`config_digest`) = 'text' AND length(`config_digest`) = 64),
  CONSTRAINT `ck_provider_webhook_verification_source` CHECK (`signature_source` = 'current'),
  CONSTRAINT `ck_provider_webhook_verification_time` CHECK (
    typeof(`verified_at`) = 'integer' AND `verified_at` BETWEEN 0 AND 9007199254740991
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_provider_webhook_verification_event_config`
ON `provider_webhook_signature_verifications` (`provider`, `event_id`, `config_digest`);
--> statement-breakpoint
CREATE INDEX `idx_provider_webhook_verification_config_time`
ON `provider_webhook_signature_verifications` (`provider`, `config_digest`, `verified_at` DESC);
--> statement-breakpoint
CREATE TRIGGER `trg_provider_webhook_verification_immutable_update`
BEFORE UPDATE ON `provider_webhook_signature_verifications`
BEGIN
  SELECT RAISE(ABORT, 'provider_webhook_verification_update_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_provider_webhook_verification_immutable_delete`
BEFORE DELETE ON `provider_webhook_signature_verifications`
BEGIN
  SELECT RAISE(ABORT, 'provider_webhook_verification_delete_forbidden');
END;
