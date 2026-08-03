-- Exact-product federal authority is represented by an immutable review record.
-- Existing catalog rows are not grandfathered: activation requires a genuine,
-- separately inserted review that matches the exact product identity.
CREATE TABLE `catalog_authority_reviews` (
  `id` text PRIMARY KEY NOT NULL,
  `sku` text NOT NULL,
  `status` text NOT NULL,
  `pathway` text NOT NULL,
  `product_class` text NOT NULL,
  `brand` text NOT NULL,
  `exact_product_identity` text NOT NULL,
  `flavor` text NOT NULL,
  `format` text NOT NULL,
  `strength_mg` integer NOT NULL,
  `pouches_per_can` integer NOT NULL,
  `official_record_url` text NOT NULL,
  `official_record_ref` text NOT NULL,
  `evidence_digest` text NOT NULL,
  `evidence_ref` text NOT NULL,
  `reviewer_ref` text NOT NULL,
  `checked_at` integer NOT NULL,
  `next_review_at` integer NOT NULL,
  `supersedes_review_id` text,
  `created_at` integer NOT NULL,
  FOREIGN KEY (`sku`) REFERENCES `catalog_skus`(`sku`) ON UPDATE no action ON DELETE restrict,
  FOREIGN KEY (`supersedes_review_id`) REFERENCES `catalog_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict,
  CONSTRAINT `ck_catalog_authority_status` CHECK(`status` IN ('confirmed', 'not_confirmed', 'withdrawn', 'superseded')),
  CONSTRAINT `ck_catalog_authority_pathway` CHECK(`pathway` IN ('pmta_marketing_granted_order', 'substantial_equivalence_order', 'exemption_order', 'preexisting_status', 'other_counsel_reviewed')),
  CONSTRAINT `ck_catalog_authority_product_class` CHECK(`product_class` IN ('nicotine_pouch', 'snus')),
  CONSTRAINT `ck_catalog_authority_identity` CHECK(length(trim(`exact_product_identity`)) BETWEEN 8 AND 300),
  CONSTRAINT `ck_catalog_authority_strength` CHECK(`strength_mg` > 0),
  CONSTRAINT `ck_catalog_authority_pouch_count` CHECK(`pouches_per_can` > 0),
  CONSTRAINT `ck_catalog_authority_official_url` CHECK(`official_record_url` LIKE 'https://%' AND length(`official_record_url`) <= 500),
  CONSTRAINT `ck_catalog_authority_official_ref` CHECK(length(trim(`official_record_ref`)) BETWEEN 4 AND 200),
  CONSTRAINT `ck_catalog_authority_digest` CHECK(length(`evidence_digest`) = 64 AND `evidence_digest` NOT GLOB '*[^a-f0-9]*'),
  CONSTRAINT `ck_catalog_authority_evidence_ref` CHECK(length(trim(`evidence_ref`)) BETWEEN 8 AND 200),
  CONSTRAINT `ck_catalog_authority_reviewer_ref` CHECK(length(trim(`reviewer_ref`)) BETWEEN 4 AND 100),
  CONSTRAINT `ck_catalog_authority_review_window` CHECK(`checked_at` > 0 AND `next_review_at` > `checked_at`)
);
--> statement-breakpoint
CREATE INDEX `idx_catalog_authority_sku_review`
  ON `catalog_authority_reviews` (`sku`, `status`, `next_review_at`);
--> statement-breakpoint
ALTER TABLE `catalog_skus` ADD COLUMN `authority_review_id` text
  REFERENCES `catalog_authority_reviews`(`id`) ON UPDATE no action ON DELETE restrict;
--> statement-breakpoint
UPDATE `catalog_skus` SET `active` = 0 WHERE `authority_review_id` IS NULL;
--> statement-breakpoint
CREATE INDEX `idx_catalog_active_authority_review`
  ON `catalog_skus` (`active`, `authority_review_id`, `authority_review_expires_at`);
--> statement-breakpoint
CREATE TRIGGER `trg_catalog_authority_review_update_forbidden`
BEFORE UPDATE ON `catalog_authority_reviews`
BEGIN
  SELECT RAISE(ABORT, 'catalog_authority_review_immutable');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_catalog_authority_review_delete_forbidden`
BEFORE DELETE ON `catalog_authority_reviews`
BEGIN
  SELECT RAISE(ABORT, 'catalog_authority_review_delete_forbidden');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_catalog_active_authority_insert`
BEFORE INSERT ON `catalog_skus`
WHEN NEW.`active` = 1 AND NOT EXISTS (
  SELECT 1 FROM `catalog_authority_reviews` review
  WHERE review.`id` = NEW.`authority_review_id`
    AND review.`sku` = NEW.`sku`
    AND review.`status` = 'confirmed'
    AND review.`product_class` = NEW.`product_class`
    AND review.`brand` = NEW.`brand`
    AND review.`flavor` = NEW.`flavor`
    AND review.`format` = NEW.`format`
    AND review.`strength_mg` = NEW.`strength_mg`
    AND review.`pouches_per_can` = NEW.`pouches_per_can`
    AND review.`evidence_ref` = NEW.`marketing_authority_ref`
    AND review.`checked_at` = NEW.`authority_checked_at`
    AND review.`next_review_at` = NEW.`authority_review_expires_at`
    AND review.`checked_at` <= CAST(strftime('%s', 'now') AS INTEGER) * 1000 + 300000
)
BEGIN
  SELECT RAISE(ABORT, 'catalog_exact_authority_review_required');
END;
--> statement-breakpoint
CREATE TRIGGER `trg_catalog_active_authority_update`
BEFORE UPDATE OF `active`, `authority_review_id`, `product_class`, `brand`, `flavor`, `format`,
  `strength_mg`, `pouches_per_can`, `marketing_authority_ref`, `authority_checked_at`, `authority_review_expires_at`
ON `catalog_skus`
WHEN NEW.`active` = 1 AND NOT EXISTS (
  SELECT 1 FROM `catalog_authority_reviews` review
  WHERE review.`id` = NEW.`authority_review_id`
    AND review.`sku` = NEW.`sku`
    AND review.`status` = 'confirmed'
    AND review.`product_class` = NEW.`product_class`
    AND review.`brand` = NEW.`brand`
    AND review.`flavor` = NEW.`flavor`
    AND review.`format` = NEW.`format`
    AND review.`strength_mg` = NEW.`strength_mg`
    AND review.`pouches_per_can` = NEW.`pouches_per_can`
    AND review.`evidence_ref` = NEW.`marketing_authority_ref`
    AND review.`checked_at` = NEW.`authority_checked_at`
    AND review.`next_review_at` = NEW.`authority_review_expires_at`
    AND review.`checked_at` <= CAST(strftime('%s', 'now') AS INTEGER) * 1000 + 300000
)
BEGIN
  SELECT RAISE(ABORT, 'catalog_exact_authority_review_required');
END;
--> statement-breakpoint
CREATE VIEW `current_catalog_authority` AS
SELECT
  sku.`sku`,
  review.`id` AS `review_id`,
  review.`official_record_ref`,
  review.`official_record_url`,
  review.`evidence_digest`,
  review.`checked_at`,
  review.`next_review_at`
FROM `catalog_skus` sku
JOIN `catalog_authority_reviews` review
  ON review.`id` = sku.`authority_review_id`
  AND review.`sku` = sku.`sku`
  AND review.`status` = 'confirmed'
  AND review.`product_class` = sku.`product_class`
  AND review.`brand` = sku.`brand`
  AND review.`flavor` = sku.`flavor`
  AND review.`format` = sku.`format`
  AND review.`strength_mg` = sku.`strength_mg`
  AND review.`pouches_per_can` = sku.`pouches_per_can`
  AND review.`evidence_ref` = sku.`marketing_authority_ref`
  AND review.`checked_at` = sku.`authority_checked_at`
  AND review.`next_review_at` = sku.`authority_review_expires_at`;
--> statement-breakpoint
PRAGMA optimize;
