ALTER TABLE `commerce_outbox` ADD COLUMN `capability_kind` text;
--> statement-breakpoint
UPDATE `commerce_outbox`
SET `capability_kind` = 'order_status'
WHERE `capability_token_id` IS NOT NULL;
--> statement-breakpoint
CREATE TABLE `__new_commerce_outbox` (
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
  `capability_token_id` text,
  `capability_kind` text,
  CONSTRAINT `ck_commerce_outbox_kind` CHECK (`kind` IN (
    'order_confirmation', 'operator_new_order', 'operator_paid_exception', 'delivery_update',
    'subscription_payment_failure', 'operator_subscription_payment_failure', 'subscription_manage_link'
  )),
  CONSTRAINT `ck_commerce_outbox_status` CHECK (`status` IN ('pending', 'sending', 'sent', 'failed', 'cancelled')),
  CONSTRAINT `ck_commerce_outbox_attempts` CHECK (`attempts` BETWEEN 0 AND 12)
);
--> statement-breakpoint
INSERT INTO `__new_commerce_outbox` (
  `id`, `subject_ref`, `kind`, `payload_cipher`, `payload_iv`, `pii_key_version`,
  `status`, `attempts`, `next_attempt_at`, `last_error_code`, `created_at`, `sent_at`,
  `capability_token_id`, `capability_kind`
)
SELECT
  `id`, `subject_ref`, `kind`, `payload_cipher`, `payload_iv`, `pii_key_version`,
  `status`, `attempts`, `next_attempt_at`, `last_error_code`, `created_at`, `sent_at`,
  `capability_token_id`, `capability_kind`
FROM `commerce_outbox`;
--> statement-breakpoint
DROP TABLE `commerce_outbox`;
--> statement-breakpoint
ALTER TABLE `__new_commerce_outbox` RENAME TO `commerce_outbox`;
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_subject_kind` ON `commerce_outbox` (`subject_ref`, `kind`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_commerce_outbox_capability_token`
  ON `commerce_outbox` (`capability_token_id`)
  WHERE `capability_token_id` IS NOT NULL;
--> statement-breakpoint
CREATE INDEX `idx_commerce_outbox_status_attempt` ON `commerce_outbox` (`status`, `next_attempt_at`);
--> statement-breakpoint
CREATE TABLE `subscription_manage_token_reissues` (
  `id` text PRIMARY KEY NOT NULL,
  `subscription_id` text NOT NULL REFERENCES `subscriptions`(`id`),
  `prior_token_hash` text NOT NULL,
  `prior_issued_at` integer NOT NULL,
  `prior_expires_at` integer NOT NULL,
  `prior_revoked_at` integer,
  `candidate_token_hash` text NOT NULL,
  `candidate_issued_at` integer NOT NULL,
  `candidate_expires_at` integer NOT NULL,
  `status` text DEFAULT 'pending' NOT NULL,
  `activated_at` integer,
  `revoked_at` integer,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL,
  CONSTRAINT `ck_subscription_manage_reissue_hashes` CHECK (
    length(`prior_token_hash`) = 64 AND length(`candidate_token_hash`) = 64
      AND `prior_token_hash` != `candidate_token_hash`
  ),
  CONSTRAINT `ck_subscription_manage_reissue_windows` CHECK (
    `prior_issued_at` > 0 AND `prior_expires_at` > `prior_issued_at`
      AND (`prior_revoked_at` IS NULL OR `prior_revoked_at` >= `prior_issued_at`)
      AND `candidate_issued_at` > 0 AND `candidate_expires_at` > `candidate_issued_at`
  ),
  CONSTRAINT `ck_subscription_manage_reissue_status` CHECK (
    (`status` = 'pending' AND `activated_at` IS NULL AND `revoked_at` IS NULL)
    OR (`status` = 'activated' AND `activated_at` IS NOT NULL AND `revoked_at` IS NULL)
    OR (`status` IN ('revoked', 'expired') AND `activated_at` IS NULL AND `revoked_at` IS NOT NULL)
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_manage_reissue_candidate_hash`
  ON `subscription_manage_token_reissues` (`candidate_token_hash`);
--> statement-breakpoint
CREATE UNIQUE INDEX `uq_subscription_manage_reissue_pending`
  ON `subscription_manage_token_reissues` (`subscription_id`)
  WHERE `status` = 'pending';
--> statement-breakpoint
CREATE INDEX `idx_subscription_manage_reissue_retention`
  ON `subscription_manage_token_reissues` (`status`, `updated_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_reissue_insert_valid`
BEFORE INSERT ON `subscription_manage_token_reissues`
WHEN NOT (
  NEW.`status` = 'pending' AND NEW.`activated_at` IS NULL AND NEW.`revoked_at` IS NULL
  AND EXISTS (
    SELECT 1 FROM `subscriptions` subscription
    WHERE subscription.`id` = NEW.`subscription_id`
      AND subscription.`status` IN ('active', 'paused', 'past_due')
      AND subscription.`manage_token_hash` = NEW.`prior_token_hash`
      AND subscription.`manage_token_issued_at` = NEW.`prior_issued_at`
      AND subscription.`manage_token_expires_at` = NEW.`prior_expires_at`
      AND subscription.`manage_token_revoked_at` IS NEW.`prior_revoked_at`
  )
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_reissue_insert_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_reissue_identity_immutable`
BEFORE UPDATE ON `subscription_manage_token_reissues`
WHEN NEW.`id` != OLD.`id`
  OR NEW.`subscription_id` != OLD.`subscription_id`
  OR NEW.`prior_token_hash` != OLD.`prior_token_hash`
  OR NEW.`prior_issued_at` != OLD.`prior_issued_at`
  OR NEW.`prior_expires_at` != OLD.`prior_expires_at`
  OR NEW.`prior_revoked_at` IS NOT OLD.`prior_revoked_at`
  OR NEW.`candidate_token_hash` != OLD.`candidate_token_hash`
  OR NEW.`candidate_issued_at` != OLD.`candidate_issued_at`
  OR NEW.`candidate_expires_at` != OLD.`candidate_expires_at`
  OR NEW.`created_at` != OLD.`created_at`
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_reissue_identity_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_reissue_transition_valid`
BEFORE UPDATE OF `status`, `activated_at`, `revoked_at` ON `subscription_manage_token_reissues`
WHEN NOT (
  OLD.`status` = 'pending'
  AND (
    (NEW.`status` = 'activated' AND NEW.`activated_at` IS NOT NULL AND NEW.`revoked_at` IS NULL)
    OR (NEW.`status` IN ('revoked', 'expired') AND NEW.`activated_at` IS NULL AND NEW.`revoked_at` IS NOT NULL)
  )
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_reissue_transition_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_token_swap_evidenced`
BEFORE UPDATE OF `manage_token_hash`, `manage_token_issued_at`, `manage_token_expires_at`, `manage_token_revoked_at` ON `subscriptions`
WHEN (
  NEW.`manage_token_hash` != OLD.`manage_token_hash`
  OR NEW.`manage_token_issued_at` != OLD.`manage_token_issued_at`
  OR NEW.`manage_token_expires_at` != OLD.`manage_token_expires_at`
  OR (OLD.`manage_token_revoked_at` IS NOT NULL AND NEW.`manage_token_revoked_at` IS NULL)
) AND NOT EXISTS (
  SELECT 1 FROM `subscription_manage_token_reissues` reissue
  JOIN `commerce_outbox` outbox ON outbox.`capability_token_id` = reissue.`id`
    AND outbox.`capability_kind` = 'subscription_manage'
  WHERE reissue.`subscription_id` = OLD.`id` AND reissue.`status` = 'pending'
    AND reissue.`prior_token_hash` = OLD.`manage_token_hash`
    AND reissue.`prior_issued_at` = OLD.`manage_token_issued_at`
    AND reissue.`prior_expires_at` = OLD.`manage_token_expires_at`
    AND reissue.`prior_revoked_at` IS OLD.`manage_token_revoked_at`
    AND reissue.`candidate_token_hash` = NEW.`manage_token_hash`
    AND reissue.`candidate_issued_at` = NEW.`manage_token_issued_at`
    AND reissue.`candidate_expires_at` = NEW.`manage_token_expires_at`
    AND NEW.`manage_token_revoked_at` IS NULL
    AND outbox.`status` = 'sending'
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_token_swap_unevidenced');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_reissue_activation_evidenced`
BEFORE UPDATE OF `status` ON `subscription_manage_token_reissues`
WHEN NEW.`status` = 'activated' AND NOT (
  EXISTS (
    SELECT 1 FROM `subscriptions` subscription
    WHERE subscription.`id` = OLD.`subscription_id`
      AND subscription.`status` IN ('active', 'paused', 'past_due')
      AND subscription.`manage_token_hash` = OLD.`candidate_token_hash`
      AND subscription.`manage_token_issued_at` = OLD.`candidate_issued_at`
      AND subscription.`manage_token_expires_at` = OLD.`candidate_expires_at`
      AND subscription.`manage_token_revoked_at` IS NULL
  )
  AND EXISTS (
    SELECT 1 FROM `commerce_outbox` outbox
    WHERE outbox.`capability_token_id` = OLD.`id`
      AND outbox.`capability_kind` = 'subscription_manage' AND outbox.`status` = 'sending'
  )
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_reissue_activation_unevidenced');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_subscription_manage_reissue_delete_linked`
BEFORE DELETE ON `subscription_manage_token_reissues`
WHEN EXISTS (
  SELECT 1 FROM `commerce_outbox` outbox
  WHERE outbox.`capability_kind` = 'subscription_manage'
    AND outbox.`capability_token_id` = OLD.`id`
)
BEGIN
  SELECT RAISE(ABORT, 'subscription_manage_reissue_delete_linked');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_commerce_outbox_capability_insert_valid`
BEFORE INSERT ON `commerce_outbox`
WHEN NOT (
  (NEW.`capability_token_id` IS NULL AND NEW.`capability_kind` IS NULL)
  OR (
    NEW.`capability_token_id` IS NOT NULL
    AND (
      (NEW.`capability_kind` = 'order_status' AND EXISTS (
        SELECT 1 FROM `order_status_tokens` token WHERE token.`id` = NEW.`capability_token_id`
      ))
      OR (NEW.`capability_kind` = 'subscription_manage' AND EXISTS (
        SELECT 1 FROM `subscription_manage_token_reissues` reissue WHERE reissue.`id` = NEW.`capability_token_id`
      ))
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'commerce_outbox_capability_invalid');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_commerce_outbox_capability_update_valid`
BEFORE UPDATE OF `capability_token_id`, `capability_kind` ON `commerce_outbox`
WHEN NOT (
  (NEW.`capability_token_id` IS NULL AND NEW.`capability_kind` IS NULL)
  OR (
    NEW.`capability_token_id` IS NOT NULL
    AND (
      (NEW.`capability_kind` = 'order_status' AND EXISTS (
        SELECT 1 FROM `order_status_tokens` token WHERE token.`id` = NEW.`capability_token_id`
      ))
      OR (NEW.`capability_kind` = 'subscription_manage' AND EXISTS (
        SELECT 1 FROM `subscription_manage_token_reissues` reissue WHERE reissue.`id` = NEW.`capability_token_id`
      ))
    )
  )
)
BEGIN
  SELECT RAISE(ABORT, 'commerce_outbox_capability_invalid');
END;
--> statement-breakpoint
PRAGMA optimize;
