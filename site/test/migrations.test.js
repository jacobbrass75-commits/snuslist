import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { applyD1Migrations, createMigratedD1 } from "./helpers/d1.js";

test("trigger migration chunks have one unambiguous terminator for hosted D1", () => {
  const directory = join(import.meta.dirname, "..", "drizzle");
  const migrations = readdirSync(directory).filter((name) => /^\d{4}_.+\.sql$/.test(name));
  for (const migration of migrations) {
    const chunks = readFileSync(join(directory, migration), "utf8").split("--> statement-breakpoint");
    for (const chunk of chunks.filter((value) => /CREATE\s+TRIGGER/i.test(value))) {
      assert.equal((chunk.match(/\bEND;/gi) || []).length, 1, `${migration} has an ambiguous trigger terminator`);
    }
  }
});

test("table rebuild migrations use D1-supported deferred foreign keys", () => {
  const directory = join(import.meta.dirname, "..", "drizzle");
  const migrations = readdirSync(directory).filter((name) => /^\d{4}_.+\.sql$/.test(name));
  for (const migration of migrations) {
    const sql = readFileSync(join(directory, migration), "utf8");
    assert.doesNotMatch(sql, /PRAGMA\s+foreign_keys\s*=/i, `${migration} attempts to change D1's enforced foreign_keys setting`);
  }
});

test("the hosted Drizzle journal covers every checked-in migration in order", () => {
  const directory = join(import.meta.dirname, "..", "drizzle");
  const migrations = readdirSync(directory)
    .filter((name) => /^\d{4}_.+\.sql$/.test(name))
    .sort()
    .map((name) => name.replace(/\.sql$/, ""));
  const journal = JSON.parse(readFileSync(join(directory, "meta", "_journal.json"), "utf8"));
  assert.deepEqual(journal.entries.map((entry) => entry.tag), migrations);
  assert.deepEqual(journal.entries.map((entry) => entry.idx), migrations.map((_, index) => index));
  assert.ok(journal.entries.every((entry, index, entries) => index === 0 || entry.when > entries[index - 1].when));
});

test("all D1 migrations apply cleanly with integrity and foreign keys intact", () => {
  const { native: database, migrations } = createMigratedD1();
  assert.equal(migrations.length, 40);
  assert.equal(database.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").get().count, 52);
  assert.equal(database.prepare("SELECT waitlist_open FROM site_settings WHERE id = 1").get().waitlist_open, 0);
  assert.equal(database.prepare("SELECT commerce_paused FROM site_settings WHERE id = 1").get().commerce_paused, 1);
  assert.ok(database.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'uq_checkout_flow'").get());
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_waitlist_outbox_campaign_member' AND sql LIKE 'CREATE UNIQUE INDEX%'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_order_status_token_hash' AND sql LIKE 'CREATE UNIQUE INDEX%'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_order_status_token_pending_email' AND sql LIKE 'CREATE UNIQUE INDEX%'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_commerce_outbox_capability_token' AND sql LIKE 'CREATE UNIQUE INDEX%'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'idx_payment_events_due'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'idx_subscriptions_manage_token_expiry'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_waitlist_invite_code_hmac'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_checkout_member_payable'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_checkout_member_active'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_delivery_zone_boulder_insert'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_waitlist_boulder_insert'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_delivery_handoff_retention_guard_update'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_delivery_operating_controls_before_transition'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_delivery_snapshot_required_before_handoff'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'view' AND name = 'current_catalog_authority'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'catalog_authority_reviews'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'delivery_employee_eligibility_reviews'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'retail_location_authority_reviews'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'delivery_non_event_reviews'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'delivery_compliance_snapshots'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'inventory_lot_receipts'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'delivery_route_slot_transitions'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'delivery_route_reassignments'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'provider_probe_results'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'provider_webhook_signature_verifications'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'subscription_renewal_attempts'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'subscription_renewal_inventory_reservations'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'checkout_exception_financials'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'checkout_exception_financial_events'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_checkout_exception_financial_update_evidenced'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'subscription_manage_token_reissues'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'index' AND name = 'uq_subscription_manage_reissue_pending'").get()?.ok, 1);
  assert.equal(database.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_commerce_outbox_capability_insert_valid'").get()?.ok, 1);
  database.close();
});

test("Boulder boundary migration refuses active out-of-area state and guards future writes", () => {
  const legacy = createMigratedD1({ through: "0030_bound_member_consent_and_grants.sql" }).native;
  legacy.exec(`
    INSERT INTO retail_locations VALUES (
      'location_boundary', 'Snus Supply', 'active', 'license_ref', 9999999999999,
      'permit_ref', 9999999999999, 1, 1
    );
    INSERT INTO delivery_zones VALUES (
      'zone_denver', 'location_boundary', '80202', 'Denver', 'zone-v1', 'active',
      'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1, NULL
    );
  `);
  assert.throws(
    () => applyD1Migrations(legacy, { after: "0030_bound_member_consent_and_grants.sql" }),
    /_0031_boulder_zone_guard|CHECK constraint failed/
  );
  assert.equal(legacy.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'trg_%_boulder_%'").get().count, 0);
  legacy.close();

  const { native: guarded } = createMigratedD1();
  guarded.exec(`
    INSERT INTO retail_locations VALUES (
      'location_guarded', 'Snus Supply', 'active', 'license_ref', 9999999999999,
      'permit_ref', 9999999999999, 1, 1
    );
  `);
  assert.throws(
    () => guarded.exec(`
      INSERT INTO delivery_zones VALUES (
        'zone_vail', 'location_guarded', '81657', 'Vail', 'zone-v1', 'active',
        'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1, NULL
      )
    `),
    /delivery_zone_not_boulder/
  );
  guarded.close();
});

test("precharge migration refuses legacy subscriptions that could still collect automatically", () => {
  const { native: database } = createMigratedD1({ through: "0027_emergency_commerce_pause.sql" });
  database.exec("PRAGMA foreign_keys=OFF");
  database.exec(`
    INSERT INTO subscriptions (
      id, order_id, payment_provider, provider_subscription_ref, provider_customer_ref,
      status, cadence_days, terms_version, manage_token_hash, manage_token_issued_at,
      manage_token_expires_at, recipient_name_cipher, recipient_name_iv,
      customer_email_cipher, customer_email_iv, customer_phone_cipher, customer_phone_iv,
      delivery_address_cipher, delivery_address_iv, pii_key_version, service_zip,
      delivery_zone_id, source_retail_location_id, age_verification_ref, created_at, updated_at
    ) VALUES (
      'legacy_collectible', 'missing_order', 'stripe', 'sub_legacy123', 'cus_legacy123',
      'active', 30, 'legacy-terms', 'legacy-manage-token-hash', 1, 9999999999999,
      'cipher', 'iv', 'cipher', 'iv', 'cipher', 'iv', 'cipher', 'iv', 1, '80302',
      'missing_zone', 'missing_location', 'age_legacy', 1, 1
    )
  `);
  database.exec("PRAGMA foreign_keys=ON");
  assert.throws(
    () => applyD1Migrations(database, { after: "0027_emergency_commerce_pause.sql" }),
    /ck_0028_no_collectible_legacy_subscriptions/
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM subscriptions").get().count, 1);
  database.close();
});

test("waitlist settings and active membership cannot exceed the configured 100-person club cap", () => {
  const { native: database } = createMigratedD1();
  assert.throws(
    () => database.prepare("UPDATE site_settings SET waitlist_capacity = 101 WHERE id = 1").run(),
    /waitlist_capacity_exceeds_club_cap/
  );
  database.prepare("UPDATE site_settings SET waitlist_capacity = 1 WHERE id = 1").run();
  const insertMember = database.prepare(`
    INSERT INTO waitlist_members (
      id, email_lookup_hmac, lookup_key_version, pii_aad_version, pii_key_version,
      email_cipher, email_iv, postal_code, lanes_json, cadence, age_attested_at,
      consent_version, consent_at, unsubscribe_token_hash, status, created_at, updated_at
    ) VALUES (?, ?, 1, 1, 1, 'cipher', 'iv', '80302', '[]', 'drops', 1, 'consent-v1', 1, ?, ?, 1, 1)
  `);
  insertMember.run("member_active", "lookup_active", "unsubscribe_active", "active");
  assert.throws(
    () => insertMember.run("member_blocked", "lookup_blocked", "unsubscribe_blocked", "active"),
    /waitlist_active_capacity_exceeded/
  );
  insertMember.run("member_pending", "lookup_pending", "unsubscribe_pending", "pending");
  assert.throws(
    () => database.prepare("UPDATE waitlist_members SET status = 'active' WHERE id = 'member_pending'").run(),
    /waitlist_active_capacity_exceeded/
  );
  database.prepare("UPDATE waitlist_members SET status = 'unsubscribed' WHERE id = 'member_active'").run();
  database.prepare("UPDATE waitlist_members SET status = 'active' WHERE id = 'member_pending'").run();
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM waitlist_members WHERE status = 'active'").get().count, 1);
  database.close();
});

test("provider recovery migration quarantines every unresolved legacy creating checkout", () => {
  const { native: database } = createMigratedD1({ through: "0017_delivery_audit_attribution.sql" });
  seedCheckoutInvariantBase(database);
  seedCheckoutFlow(database, "legacy_provider");
  insertCheckoutAttempt(database, {
    id: "checkout_legacy_provider",
    suffix: "legacy_provider",
    mode: "one_time",
    subtotalAmount: 1000,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 0,
    totalAmount: 1500
  });
  seedCheckoutFlow(database, "legacy_known_session");
  insertCheckoutAttempt(database, {
    id: "checkout_legacy_known_session",
    suffix: "legacy_known_session",
    mode: "one_time",
    subtotalAmount: 1000,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 0,
    totalAmount: 1500
  });
  database.exec(`
    UPDATE checkout_attempts
    SET provider_session_id = 'cs_test_legacyKnown123',
      provider_session_url = 'https://checkout.stripe.com/c/pay/cs_test_legacyKnown123',
      provider_customer_ref = 'cus_legacyKnown123'
    WHERE id = 'checkout_legacy_known_session'
  `);
  assert.deepEqual(applyD1Migrations(database, {
    after: "0017_delivery_audit_attribution.sql",
    through: "0029_private_member_checkout.sql"
  }), [
    "0018_checkout_provider_recovery.sql", "0019_catalog_product_media_authorization.sql",
    "0020_waitlist_club_hard_cap.sql", "0021_payment_recovery_and_order_access.sql",
    "0022_subscription_manage_token_lifecycle.sql", "0023_delivery_route_capacity.sql",
    "0024_inventory_custody_ledger.sql", "0025_inventory_receipts_and_route_lifecycle.sql",
    "0026_provider_runtime_probe.sql", "0027_emergency_commerce_pause.sql",
    "0028_subscription_precharge_capacity.sql", "0029_private_member_checkout.sql"
  ]);
  const legacy = database.prepare(`
    SELECT provider_session_phase, provider_session_attempts, provider_session_ambiguous,
      provider_last_error_code, provider_session_request
    FROM checkout_attempts WHERE id = 'checkout_legacy_provider'
  `).get();
  assert.deepEqual({ ...legacy }, {
    provider_session_phase: "session_ambiguous",
    provider_session_attempts: 1,
    provider_session_ambiguous: 1,
    provider_last_error_code: "legacy_provider_outcome_unknown",
    provider_session_request: null
  });
  assert.throws(
    () => database.exec("UPDATE checkout_attempts SET provider_session_phase = 'session_ready' WHERE id = 'checkout_legacy_provider'"),
    /checkout_provider_state_invalid/
  );
  assert.deepEqual({ ...database.prepare(`
    SELECT status, provider_session_phase FROM checkout_attempts
    WHERE id = 'checkout_legacy_known_session'
  `).get() }, { status: "created", provider_session_phase: "session_created" });
  database.close();
});

test("catalog product-media authorization is paired and legacy rows fail closed", () => {
  const { native: database } = createMigratedD1();
  database.exec(`
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class, created_at, updated_at
    ) VALUES (
      'SKU-MEDIA', 'Media Test', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim',
      6, 20, 12, 0, 'authority_ref', 1, 9999999999999, 'media-distributor-sku', 'txcd_123', 1, 1
    );
  `);
  assert.deepEqual({ ...database.prepare(`
    SELECT product_media_ref, product_media_review_expires_at FROM catalog_skus WHERE sku = 'SKU-MEDIA'
  `).get() }, { product_media_ref: null, product_media_review_expires_at: null });
  assert.throws(
    () => database.exec("UPDATE catalog_skus SET product_media_ref = 'evidence_ref' WHERE sku = 'SKU-MEDIA'"),
    /CHECK constraint failed/
  );
  assert.throws(
    () => database.exec("UPDATE catalog_skus SET product_media_review_expires_at = 9999999999999 WHERE sku = 'SKU-MEDIA'"),
    /CHECK constraint failed/
  );
  database.exec(`
    UPDATE catalog_skus
    SET product_media_ref = 'evidence_ref', product_media_review_expires_at = 9999999999999
    WHERE sku = 'SKU-MEDIA'
  `);
  assert.equal(database.prepare(`
    SELECT product_media_ref FROM catalog_skus WHERE sku = 'SKU-MEDIA'
  `).get().product_media_ref, "evidence_ref");
  database.close();
});

test("subscription migration preserves a historical order, item, and delivery with foreign keys enforced", () => {
  const { native: database } = createMigratedD1({ through: "0007_sharp_post.sql" });
  database.exec(`
    INSERT INTO retail_locations VALUES ('loc_history', 'Snus Supply', 'active', 'license_ref', 9999999999999, 'permit_ref', 9999999999999, 1, 1);
    INSERT INTO delivery_zones (
      id, retail_location_id, postal_code, locality, zone_version, status, delivery_day, order_cutoff,
      delivery_fee_amount, effective_at, expires_at, created_at, updated_at
    ) VALUES ('zone_history', 'loc_history', '80302', 'Boulder', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1);
    INSERT INTO catalog_skus VALUES (
      'SKU-HISTORY', 'Historic Mint', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim', 6, 20, 12, 1,
      'authority_ref', 1, 9999999999999, 'distributor_sku', 'txcd_123', 1, 1
    );
    INSERT INTO catalog_prices VALUES ('SKU-HISTORY', 'stripe', 'one_time', 'price_historyABC', 1000, 'usd', NULL, 1, 1, 1);
    INSERT INTO inventory_lots VALUES ('lot_history', 'SKU-HISTORY', 'LOT-H', 'invoice_ref', 10, 9, 1, 9999999999999, 1, 1);
    INSERT INTO checkout_flows VALUES ('11111111-1111-4111-8111-222222222222', 'cookie_hash_history', 'closed', 1, 1, 9999999999999);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at, consumed_at)
      VALUES ('age_history', '11111111-1111-4111-8111-222222222222', 'age', 'age-provider', 'age_ref_history', 'consumed', 1, 9999999999999, 2);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, zone_id, verified_at, expires_at, consumed_at)
      VALUES ('delivery_history', '11111111-1111-4111-8111-222222222222', 'delivery', 'address-provider', 'delivery_ref_history', 'consumed', 'zone_history', 1, 9999999999999, 2);
    INSERT INTO checkout_attempts (
      id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
      idempotency_hash, request_fingerprint, payment_provider, provider_session_id, provider_payment_ref,
      status, mode, subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
      privacy_policy_version, terms_version, created_at, updated_at, expires_at
    ) VALUES (
      'checkout_history', '11111111-1111-4111-8111-222222222222', 'age_history', 'delivery_history', 'zone_history', 'loc_history',
      'idem_hash_history', 'fingerprint_history', 'stripe', 'cs_test_history123', 'pi_history123',
      'paid', 'one_time', 1000, 0, 500, 100, 1600, 'usd',
      'privacy-2026-08-02', 'terms-2026-08-02', 1, 2, 9999999999999
    );
    INSERT INTO orders (
      id, checkout_id, payment_provider, provider_payment_ref, recipient_name_cipher, recipient_name_iv,
      customer_email_cipher, customer_email_iv, customer_phone_cipher, customer_phone_iv,
      delivery_address_cipher, delivery_address_iv, pii_key_version, service_zip, age_verification_ref,
      source_retail_location_id, status, subtotal_amount, discount_amount, delivery_amount, tax_amount,
      total_amount, currency, privacy_policy_version, terms_version, created_at, updated_at, retention_delete_at
    ) VALUES (
      'order_history', 'checkout_history', 'stripe', 'pi_history123', 'name_cipher', 'name_iv',
      'email_cipher', 'email_iv', 'phone_cipher', 'phone_iv', 'address_cipher', 'address_iv', 1,
      '80302', 'age_ref_history', 'loc_history', 'paid_pending_review', 1000, 0, 500, 100, 1600,
      'usd', 'privacy-2026-08-02', 'terms-2026-08-02', 1, 2, 9999999999999
    );
    INSERT INTO order_items VALUES ('order_history', 'SKU-HISTORY', 'Historic Mint', 1, 1000, 'lot_history');
    INSERT INTO deliveries (
      id, order_id, invoice_number, order_received_at, status, delivery_address_cipher, delivery_address_iv,
      pii_key_version, created_at, updated_at, retention_delete_at
    ) VALUES ('delivery_record_history', 'order_history', 'SS-HISTORY', 1, 'pending', 'address_cipher', 'address_iv', 1, 1, 2, 9999999999999);
  `);
  database.exec(`
    UPDATE deliveries
    SET status = 'scheduled', assigned_employee_ref = 'driver-history', scheduled_at = 1000, updated_at = 3
    WHERE id = 'delivery_record_history'
  `);
  assert.equal(database.prepare(`
    SELECT actor_ref FROM audit_events
    WHERE object_ref = 'order_history' AND action = 'delivery.scheduled'
  `).get().actor_ref, "operator:driver-history");

  assert.deepEqual(applyD1Migrations(database, { after: "0007_sharp_post.sql" }), [
    "0008_glossy_electro.sql", "0009_uneven_grandmaster.sql", "0010_checkout_attempt_invariants.sql",
    "0011_brainy_madame_hydra.sql", "0012_conscious_mandroid.sql", "0013_worried_strong_guy.sql",
    "0014_dear_champions.sql", "0015_lazy_deathbird.sql", "0016_adorable_inertia.sql",
    "0017_delivery_audit_attribution.sql", "0018_checkout_provider_recovery.sql",
    "0019_catalog_product_media_authorization.sql", "0020_waitlist_club_hard_cap.sql",
    "0021_payment_recovery_and_order_access.sql", "0022_subscription_manage_token_lifecycle.sql",
    "0023_delivery_route_capacity.sql", "0024_inventory_custody_ledger.sql",
    "0025_inventory_receipts_and_route_lifecycle.sql", "0026_provider_runtime_probe.sql",
    "0027_emergency_commerce_pause.sql", "0028_subscription_precharge_capacity.sql",
    "0029_private_member_checkout.sql", "0030_bound_member_consent_and_grants.sql",
    "0031_boulder_service_boundary.sql", "0032_evidenced_route_reassignment.sql",
    "0033_unmaterialized_exception_financials.sql", "0034_two_phase_order_status_reissue.sql",
    "0035_two_phase_subscription_manage_reissue.sql", "0036_delivery_handoff_retention.sql",
    "0037_exact_product_authority_reviews.sql", "0038_delivery_operating_controls.sql",
    "0039_delivery_compliance_evidence.sql"
  ]);
  assert.deepEqual({ ...database.prepare(`
    SELECT product_media_ref, product_media_review_expires_at, active, authority_review_id
    FROM catalog_skus WHERE sku = 'SKU-HISTORY'
  `).get() }, { product_media_ref: null, product_media_review_expires_at: null, active: 0, authority_review_id: null });
  assert.deepEqual({ ...database.prepare(`
    SELECT checkout_id, subscription_id, provider_invoice_ref, status, total_amount FROM orders WHERE id = 'order_history'
  `).get() }, {
    checkout_id: "checkout_history", subscription_id: null, provider_invoice_ref: null,
    status: "scheduled", total_amount: 1600
  });
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM order_items WHERE order_id = 'order_history'").get().count, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM deliveries WHERE order_id = 'order_history'").get().count, 1);
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  assert.equal(database.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  const attributionCorrection = database.prepare(`
    SELECT actor_ref, metadata_json FROM audit_events
    WHERE object_ref = 'order_history' AND action = 'audit.delivery_attribution_corrected'
  `).get();
  assert.equal(attributionCorrection.actor_ref, "system:migration");
  assert.deepEqual(JSON.parse(attributionCorrection.metadata_json), {
    originalEventId: JSON.parse(attributionCorrection.metadata_json).originalEventId,
    originalAction: "delivery.scheduled",
    originalActorRef: "operator:driver-history",
    correctedActorRef: "operator:route-desk",
    assignedEmployeeRef: "driver-history"
  });
  database.exec(`
    INSERT INTO compliance_controls VALUES ('delivery_employee_eligibility', 1, 'CO', 'evidence_employee_eligibility', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('non_event_delivery', 1, 'CO', 'evidence_non_event_delivery', 1, 9999999999999, 1, 1);
  `);
  assert.deepEqual({ ...database.prepare(`
    SELECT route_slot_id, non_event_review_id FROM deliveries WHERE id = 'delivery_record_history'
  `).get() }, { route_slot_id: null, non_event_review_id: null });
  assert.throws(
    () => database.exec("UPDATE deliveries SET status = 'out_for_delivery', updated_at = 4 WHERE id = 'delivery_record_history'"),
    /delivery_compliance_evidence_unavailable/
  );
  database.exec(`
    UPDATE orders SET status = 'refunded', refunded_amount = total_amount, updated_at = 5 WHERE id = 'order_history';
    UPDATE deliveries SET status = 'cancelled', updated_at = 6 WHERE id = 'delivery_record_history';
  `);
  assert.equal(database.prepare("SELECT status FROM orders WHERE id = 'order_history'").get().status, "refunded");
  assert.equal(database.prepare("SELECT status FROM deliveries WHERE id = 'delivery_record_history'").get().status, "cancelled");
  assert.equal(database.prepare(`
    SELECT COUNT(*) AS count FROM audit_events
    WHERE object_ref = 'order_history' AND action = 'delivery.out_for_delivery'
  `).get().count, 0);
  assert.equal(database.prepare(`
    SELECT actor_ref FROM audit_events
    WHERE object_ref = 'order_history' AND action = 'delivery.cancelled'
  `).get().actor_ref, "system:financial-control");
  database.prepare(`
    INSERT INTO order_status_tokens (id, order_id, token_hash, issued_at, expires_at)
    VALUES ('status_token_history', 'order_history', 'status_hash_history', 10, 20)
  `).run();
  assert.equal(database.prepare("SELECT purpose FROM order_status_tokens WHERE id = 'status_token_history'").get().purpose, "email");
  assert.equal(database.prepare("SELECT delivery_pending FROM order_status_tokens WHERE id = 'status_token_history'").get().delivery_pending, 0);
  assert.throws(
    () => database.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, issued_at, expires_at)
      VALUES ('status_token_duplicate', 'order_history', 'status_hash_history', 10, 20)
    `).run(),
    /UNIQUE constraint failed/
  );
  database.prepare(`
    INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at, delivery_pending)
    VALUES ('status_email_pending', 'order_history', 'status_pending_hash', 'email', 10, 20, 1)
  `).run();
  assert.throws(
    () => database.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at, delivery_pending)
      VALUES ('status_email_pending_duplicate', 'order_history', 'status_pending_hash_2', 'email', 10, 20, 1)
    `).run(),
    /UNIQUE constraint failed/
  );
  assert.throws(
    () => database.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at, delivery_pending)
      VALUES ('status_browser_pending', 'order_history', 'status_browser_pending_hash', 'browser', 10, 20, 1)
    `).run(),
    /order_status_pending_delivery_requires_email/
  );
  assert.throws(
    () => database.prepare("UPDATE order_status_tokens SET delivery_pending = 1 WHERE id = 'status_token_history'").run(),
    /order_status_delivery_pending_reopen_forbidden/
  );
  assert.throws(
    () => database.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, issued_at, expires_at)
      VALUES ('status_token_invalid', 'order_history', 'status_hash_invalid', 20, 20)
    `).run(),
    /CHECK constraint failed/
  );
  database.prepare(`
    INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
    VALUES ('status_browser_history', 'order_history', 'status_browser_hash', 'browser', 10, 20)
  `).run();
  assert.throws(
    () => database.prepare(`
      INSERT INTO order_status_tokens (id, order_id, token_hash, purpose, issued_at, expires_at)
      VALUES ('status_browser_duplicate', 'order_history', 'status_browser_hash_2', 'browser', 10, 20)
    `).run(),
    /UNIQUE constraint failed/
  );
  assert.throws(
    () => database.prepare("UPDATE orders SET payment_amount_authority = 'browser_claimed' WHERE id = 'order_history'").run(),
    /CHECK constraint failed/
  );
  database.exec(`
    DELETE FROM deliveries WHERE order_id = 'order_history';
    DELETE FROM order_items WHERE order_id = 'order_history';
    DELETE FROM orders WHERE id = 'order_history';
  `);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM order_status_tokens WHERE order_id = 'order_history'").get().count, 0);
  database.close();
});

test("checkout invariant migration preserves valid populated attempts and rejects invalid direct SQL", () => {
  const { native: database } = createMigratedD1({ through: "0009_uneven_grandmaster.sql" });
  seedCheckoutInvariantBase(database);
  seedCheckoutFlow(database, "promo");
  seedCheckoutFlow(database, "monthly");
  insertCheckoutAttempt(database, {
    id: "checkout_promo",
    suffix: "promo",
    mode: "one_time",
    promotionId: "promotion_1",
    promotionCode: "WELCOME-10",
    promotionCouponRef: "coupon_welcome10",
    promotionConfigDigest: "digest_welcome10",
    subtotalAmount: 1000,
    discountAmount: 100,
    deliveryAmount: 500,
    taxAmount: 100,
    totalAmount: 1500
  });
  insertCheckoutAttempt(database, {
    id: "checkout_monthly",
    suffix: "monthly",
    mode: "subscription",
    recurringConsentAt: 10,
    subscriptionTermsVersion: "subscription-v1",
    subtotalAmount: 900,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 90,
    totalAmount: 1490
  });

  assert.deepEqual(applyD1Migrations(database, { after: "0009_uneven_grandmaster.sql", through: "0010_checkout_attempt_invariants.sql" }), [
    "0010_checkout_attempt_invariants.sql"
  ]);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkout_attempts").get().count, 2);
  assert.deepEqual({ ...database.prepare(`
    SELECT mode, promotion_id, promotion_code, promotion_coupon_ref, promotion_config_digest,
      recurring_consent_at, subscription_terms_version, discount_amount
    FROM checkout_attempts WHERE id = 'checkout_promo'
  `).get() }, {
    mode: "one_time",
    promotion_id: "promotion_1",
    promotion_code: "WELCOME-10",
    promotion_coupon_ref: "coupon_welcome10",
    promotion_config_digest: "digest_welcome10",
    recurring_consent_at: null,
    subscription_terms_version: null,
    discount_amount: 100
  });
  assert.deepEqual({ ...database.prepare(`
    SELECT mode, promotion_id, recurring_consent_at, subscription_terms_version, discount_amount
    FROM checkout_attempts WHERE id = 'checkout_monthly'
  `).get() }, {
    mode: "subscription",
    promotion_id: null,
    recurring_consent_at: 10,
    subscription_terms_version: "subscription-v1",
    discount_amount: 0
  });
  assert.equal(database.prepare(`
    SELECT COUNT(*) AS count FROM sqlite_master
    WHERE type = 'trigger' AND name LIKE 'trg_checkout_%'
  `).get().count, 4);

  assert.throws(
    () => database.exec("UPDATE checkout_attempts SET recurring_consent_at = NULL WHERE id = 'checkout_monthly'"),
    /checkout_subscription_consent_invalid/
  );
  assert.throws(
    () => database.exec("UPDATE checkout_attempts SET subscription_terms_version = '   ' WHERE id = 'checkout_monthly'"),
    /checkout_subscription_consent_invalid/
  );
  assert.throws(
    () => database.exec(`
      UPDATE checkout_attempts
      SET promotion_id = 'promotion_monthly', promotion_code = 'MONTHLY',
        promotion_coupon_ref = 'coupon_monthly', promotion_config_digest = 'digest_monthly',
        discount_amount = 100, total_amount = 1390
      WHERE id = 'checkout_monthly'
    `),
    /checkout_promotion_snapshot_invalid/
  );
  assert.throws(
    () => database.exec("UPDATE checkout_attempts SET promotion_coupon_ref = NULL WHERE id = 'checkout_promo'"),
    /checkout_promotion_snapshot_invalid/
  );
  assert.throws(
    () => database.exec(`
      UPDATE checkout_attempts
      SET promotion_id = NULL, promotion_code = NULL, promotion_coupon_ref = NULL, promotion_config_digest = NULL
      WHERE id = 'checkout_promo'
    `),
    /checkout_promotion_snapshot_invalid/
  );
  assert.throws(
    () => database.exec(`
      UPDATE checkout_attempts
      SET recurring_consent_at = 11, subscription_terms_version = 'subscription-v1'
      WHERE id = 'checkout_promo'
    `),
    /checkout_subscription_consent_invalid/
  );

  seedCheckoutFlow(database, "invalid");
  assert.throws(() => insertCheckoutAttempt(database, {
    id: "checkout_invalid",
    suffix: "invalid",
    mode: "subscription",
    subtotalAmount: 900,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 90,
    totalAmount: 1490
  }), /checkout_subscription_consent_invalid/);

  database.exec(`
    UPDATE checkout_attempts
    SET promotion_id = 'promotion_2', promotion_code = 'WELCOME-20',
      promotion_coupon_ref = 'coupon_welcome20', promotion_config_digest = 'digest_welcome20',
      discount_amount = 200, total_amount = 1400
    WHERE id = 'checkout_promo'
  `);
  database.exec(`
    UPDATE checkout_attempts SET subscription_terms_version = 'subscription-v2'
    WHERE id = 'checkout_monthly'
  `);
  assert.equal(database.prepare("SELECT promotion_code FROM checkout_attempts WHERE id = 'checkout_promo'").get().promotion_code, "WELCOME-20");
  assert.equal(database.prepare("SELECT subscription_terms_version FROM checkout_attempts WHERE id = 'checkout_monthly'").get().subscription_terms_version, "subscription-v2");
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  assert.equal(database.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  database.close();
});

test("checkout invariant migration refuses populated legacy rows that cannot be enforced safely", () => {
  const { native: database } = createMigratedD1({ through: "0009_uneven_grandmaster.sql" });
  seedCheckoutInvariantBase(database);
  seedCheckoutFlow(database, "legacy");
  insertCheckoutAttempt(database, {
    id: "checkout_legacy_partial_promotion",
    suffix: "legacy",
    mode: "one_time",
    promotionId: "promotion_incomplete",
    subtotalAmount: 1000,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 100,
    totalAmount: 1600
  });

  assert.throws(
    () => applyD1Migrations(database, { after: "0009_uneven_grandmaster.sql", through: "0010_checkout_attempt_invariants.sql" }),
    /ck_0010_checkout_invariants_clean/
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkout_attempts").get().count, 1);
  assert.equal(database.prepare(`
    SELECT COUNT(*) AS count FROM sqlite_master
    WHERE type = 'trigger' AND name LIKE 'trg_checkout_%'
  `).get().count, 0);
  database.close();
});

test("active catalog SKUs require one immutable exact-product authority review", () => {
  const { native: database } = createMigratedD1();
  const insertSku = database.prepare(`
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class,
      created_at, updated_at, product_media_ref, product_media_review_expires_at
    ) VALUES (
      'SKU-AUTH', 'Exact Mint', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim',
      6, 20, 12, ?, 'authority:exact-mint', 1, 9999999999999, 'DIST-AUTH', 'txcd_123',
      1, 1, 'media:exact-mint', 9999999999999
    )
  `);
  assert.throws(() => insertSku.run(1), /catalog_exact_authority_review_required/);
  insertSku.run(0);
  database.exec(`
    INSERT INTO catalog_authority_reviews (
      id, sku, status, pathway, product_class, brand, exact_product_identity, flavor, format,
      strength_mg, pouches_per_can, official_record_url, official_record_ref, evidence_digest,
      evidence_ref, reviewer_ref, checked_at, next_review_at, supersedes_review_id, created_at
    ) VALUES (
      'review_exact_mint', 'SKU-AUTH', 'confirmed', 'pmta_marketing_granted_order',
      'nicotine_pouch', 'Verified Brand', 'Exact Mint 6 mg 20-count', 'Mint', 'Slim', 6, 20,
      'https://www.fda.gov/official-record', 'FDA-TEST-RECORD',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'authority:exact-mint', 'role:test-reviewer', 1, 9999999999999, NULL, 1
    );
    UPDATE catalog_skus SET authority_review_id = 'review_exact_mint', active = 1 WHERE sku = 'SKU-AUTH';
  `);
  assert.equal(database.prepare("SELECT active FROM catalog_skus WHERE sku = 'SKU-AUTH'").get().active, 1);
  assert.throws(() => database.prepare("UPDATE catalog_skus SET flavor = 'Other' WHERE sku = 'SKU-AUTH'").run(), /catalog_exact_authority_review_required/);
  assert.throws(() => database.prepare("UPDATE catalog_authority_reviews SET status = 'withdrawn' WHERE id = 'review_exact_mint'").run(), /catalog_authority_review_immutable/);
  assert.throws(() => database.prepare("DELETE FROM catalog_authority_reviews WHERE id = 'review_exact_mint'").run(), /catalog_authority_review_delete_forbidden/);
  database.close();
});

test("inventory reservations are atomic, reversible, and fulfillment-guarded", () => {
  const { native: database } = createMigratedD1();
  database.exec(`
    INSERT INTO retail_locations VALUES ('loc_1', 'Snus Supply', 'active', 'license_ref', 9999999999999, 'permit_ref', 9999999999999, 1, 1);
    INSERT INTO delivery_zones VALUES ('zone_1', 'loc_1', '80302', 'Boulder', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1, NULL);
    INSERT INTO catalog_skus (
      sku, display_name, brand, country_of_manufacture, product_class, flavor, format,
      strength_mg, pouches_per_can, max_quantity, active, marketing_authority_ref,
      authority_checked_at, authority_review_expires_at, distributor_sku, tax_class,
      created_at, updated_at, product_media_ref, product_media_review_expires_at
    ) VALUES (
      'SKU-1', 'Rare Mint', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim', 6, 20, 12, 0,
      'authority_ref', 1, 9999999999999, 'distributor_sku', 'txcd_123', 1, 1,
      'media_ref_verified', 9999999999999
    );
    INSERT INTO catalog_authority_reviews (
      id, sku, status, pathway, product_class, brand, exact_product_identity, flavor, format,
      strength_mg, pouches_per_can, official_record_url, official_record_ref, evidence_digest,
      evidence_ref, reviewer_ref, checked_at, next_review_at, supersedes_review_id, created_at
    ) VALUES (
      'authority_review_1', 'SKU-1', 'confirmed', 'other_counsel_reviewed', 'nicotine_pouch', 'Verified Brand',
      'Rare Mint exact test identity', 'Mint', 'Slim', 6, 20, 'https://www.fda.gov/test-fixture',
      'TEST-ONLY-SKU-1', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'authority_ref', 'role:test-reviewer', 1, 9999999999999, NULL, 1
    );
    UPDATE catalog_skus SET authority_review_id = 'authority_review_1', active = 1 WHERE sku = 'SKU-1';
    INSERT INTO catalog_prices VALUES ('SKU-1', 'stripe', 'one_time', 'price_123ABC', 1000, 'usd', NULL, 1, 1, 1);
    INSERT INTO compliance_controls VALUES ('processor_approval', 1, 'CO', 'evidence_processor', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('state_retail_license', 1, 'CO', 'evidence_license', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('delivery_permit', 1, 'CO', 'evidence_delivery', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('exact_sku_catalog', 1, 'CO', 'evidence_catalog', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('tax_configuration', 1, 'CO', 'evidence_tax', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('age_verification', 1, 'CO', 'evidence_age', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('service_zone', 1, 'CO', 'evidence_zone', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('delivery_employee_eligibility', 1, 'CO', 'evidence_employee_eligibility', 1, 9999999999999, 1, 1);
    INSERT INTO compliance_controls VALUES ('non_event_delivery', 1, 'CO', 'evidence_non_event_delivery', 1, 9999999999999, 1, 1);
    INSERT INTO checkout_flows (id, member_id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
    VALUES ('11111111-1111-4111-8111-111111111111', NULL, 'cookie_hash_1', 'active', 1, 1, 9999999999999);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at)
      VALUES ('age_1', '11111111-1111-4111-8111-111111111111', 'age', 'age-provider', 'age_ref_1', 'verified', 1, 9999999999999);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, zone_id, verified_at, expires_at)
      VALUES ('delivery_1', '11111111-1111-4111-8111-111111111111', 'delivery', 'address-provider', 'delivery_ref_1', 'verified', 'zone_1', 1, 9999999999999);
    INSERT INTO checkout_attempts (
      id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
      idempotency_hash, request_fingerprint, payment_provider, provider_session_id, provider_payment_ref,
      provider_session_phase, status, mode, subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
      privacy_policy_version, terms_version, created_at, updated_at, expires_at
    ) VALUES (
      'checkout_1', '11111111-1111-4111-8111-111111111111', 'age_1', 'delivery_1', 'zone_1', 'loc_1',
      'idem_hash_1', 'fingerprint_1', 'stripe', 'cs_test_abc123', 'pi_abc123', 'session_created',
      'created', 'one_time', 1000, 0, 0, 0, 1000, 'usd',
      'privacy-2026-08-02', 'terms-2026-08-02', 1, 1, 9999999999999
    );
    INSERT INTO checkout_lines VALUES ('checkout_1', 'SKU-1', 3, 1000, 'price_123ABC');
    INSERT INTO inventory_lots VALUES ('lot_1', 'SKU-1', 'LOT-1', 'invoice_ref', 10, 10, 1, 9999999999999, 1, 1);
    INSERT INTO inventory_lot_receipts (
      id, idempotency_key, payload_digest, lot_id, supplier_invoice_ref, evidence_ref,
      quantity_invoiced, quantity_counted, quantity_accepted, quantity_rejected, variance_reason,
      actor_ref, occurred_at, recorded_at
    ) VALUES (
      'receipt_1', 'inventory-receipt-test-0001',
      'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
      'lot_1', 'invoice_ref', 'receiving-record-0001', 10, 10, 10, 0, NULL,
      'operator:route-desk', 1, 2
    );
    INSERT INTO inventory_reservations VALUES ('reservation_1', 'checkout_1', 'lot_1', 3, 'reserved', 1, 9999999999999, NULL, NULL);
  `);
  database.exec("INSERT INTO inventory_lots VALUES ('lot_unreceipted', 'SKU-1', 'LOT-U', 'invoice_unreceipted', 2, 2, 1, 9999999999999, 1, 1)");
  assert.throws(
    () => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_unreceipted', 'checkout_1', 'lot_unreceipted', 1, 'reserved', 1, 9999999999999, NULL, NULL)"),
    /inventory_receipt_required/
  );
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 7);
  assert.throws(() => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_2', 'checkout_1', 'lot_1', 8, 'reserved', 1, 9999999999999, NULL, NULL)"), /inventory_unavailable|UNIQUE/);
  assert.throws(
    () => database.exec("UPDATE checkout_attempts SET discount_amount = 2000, total_amount = -1000 WHERE id = 'checkout_1'"),
    /CHECK constraint|checkout_promotion_snapshot_invalid/
  );
  database.exec("UPDATE inventory_reservations SET status = 'released', released_at = 3 WHERE id = 'reservation_1'");
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);
  assert.throws(() => database.exec("UPDATE inventory_reservations SET status = 'reserved' WHERE id = 'reservation_1'"), /inventory_reservation_transition_invalid/);
  database.exec("DELETE FROM inventory_reservations WHERE id = 'reservation_1'");
  database.exec(`
    UPDATE catalog_skus
    SET product_media_ref = NULL, product_media_review_expires_at = NULL
    WHERE sku = 'SKU-1'
  `);
  assert.throws(
    () => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_media_blocked', 'checkout_1', 'lot_1', 1, 'reserved', 1, 9999999999999, NULL, NULL)"),
    /inventory_unavailable/
  );
  database.exec(`
    UPDATE catalog_skus
    SET product_media_ref = 'media_ref_verified', product_media_review_expires_at = 9999999999999
    WHERE sku = 'SKU-1'
  `);
  database.exec("INSERT INTO inventory_reservations VALUES ('reservation_3', 'checkout_1', 'lot_1', 3, 'reserved', 1, 9999999999999, NULL, NULL)");
  database.exec("INSERT INTO fulfillment_claims VALUES ('checkout_1', 'evt_abc123', 'pi_abc123', 2)");
  assert.throws(() => database.exec("UPDATE inventory_reservations SET status = 'released' WHERE id = 'reservation_3'"), /inventory_fulfillment_locked/);
  database.exec("UPDATE inventory_reservations SET status = 'consumed', consumed_at = 3 WHERE id = 'reservation_3'");
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 7);
  assert.throws(() => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_4', 'checkout_1', 'lot_1', 1, 'reserved', 1, 9999999999999, NULL, NULL)"), /inventory_fulfillment_locked/);
  database.exec(`
    INSERT INTO inventory_lot_adjustments (
      id, idempotency_key, payload_digest, lot_id, kind, quantity, reason_code,
      evidence_ref, actor_ref, occurred_at, recorded_at
    ) VALUES (
      'adjustment_damage_1', 'inventory-adjustment-test-0001',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      'lot_1', 'damage', 2, 'damaged-seal', 'damage-photo-0001',
      'operator:route-desk', 10, 10
    )
  `);
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 5);
  assert.throws(() => database.exec(`
    INSERT INTO inventory_lot_adjustments VALUES (
      'adjustment_excess', 'inventory-adjustment-test-0002',
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      'lot_1', 'destroy', 6, 'destroyed-test', 'destruction-record-0002',
      'operator:route-desk', 11, 11
    )
  `), /inventory_adjustment_unavailable/);
  assert.throws(() => database.exec(`
    INSERT INTO inventory_lot_adjustments VALUES (
      'adjustment_early_expiry', 'inventory-adjustment-test-0003',
      'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
      'lot_1', 'expire', 1, 'expiry-test', 'expiry-record-0003',
      'operator:route-desk', 12, 12
    )
  `), /inventory_adjustment_unavailable/);
  database.exec(`
    INSERT INTO inventory_lot_adjustments VALUES (
      'adjustment_count_1', 'inventory-adjustment-test-0004',
      'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
      'lot_1', 'count_increase', 2, 'witnessed-count', 'count-sheet-0004',
      'operator:route-desk', 13, 13
    )
  `);
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 7);
  assert.throws(() => database.exec("UPDATE inventory_lot_adjustments SET quantity = 1 WHERE id = 'adjustment_damage_1'"), /inventory_adjustment_update_forbidden/);
  assert.throws(() => database.exec("DELETE FROM inventory_lot_adjustments WHERE id = 'adjustment_damage_1'"), /inventory_adjustment_delete_forbidden/);
  assert.throws(() => database.exec("UPDATE inventory_lot_receipts SET evidence_ref = 'changed-evidence' WHERE id = 'receipt_1'"), /inventory_receipt_update_forbidden/);
  assert.throws(() => database.exec("UPDATE inventory_lots SET supplier_invoice_ref = 'changed-invoice' WHERE id = 'lot_1'"), /inventory_received_fields_immutable/);
  database.close();
});

test("attended route slots enforce capacity, driver separation, and immutable holds", () => {
  const { native: database } = createMigratedD1();
  database.exec(`
    INSERT INTO retail_locations VALUES ('loc_route', 'Snus Supply', 'active', 'license_ref', 9999999999999, 'permit_ref', 9999999999999, 1, 1);
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref, reviewer_ref,
      reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES ('route_license_v1', 'loc_route', 'retail_license', 'license_ref', 'test-license-evidence-v1', 'role:test-reviewer', 1, 1, 9999999999999, 1);
    INSERT INTO retail_location_authority_reviews (
      id, retail_location_id, authority_kind, authority_ref, evidence_ref, reviewer_ref,
      reviewed_at, valid_from, valid_through, recorded_at
    ) VALUES ('route_permit_v1', 'loc_route', 'delivery_permit', 'permit_ref', 'test-permit-evidence-v1', 'role:test-reviewer', 1, 1, 9999999999999, 1);
    INSERT INTO delivery_employee_eligibility_reviews (
      id, employee_ref, role, age_21_verified_at, evidence_ref, reviewer_ref,
      valid_from, valid_through, recorded_at
    ) VALUES ('route_employee_v1', 'driver_route_1', 'employee', 1, 'test-employee-evidence-v1', 'role:test-reviewer', 1, 9999999999999, 1);
    INSERT INTO delivery_zones VALUES ('zone_route', 'loc_route', '80302', 'Boulder', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1, NULL);
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('slot_route_1', 'zone_route', 1000, 2000, 500, 1, 'open', 'driver_route_1', 'evidence_route_1', 'route-slot-test-0001', 1, 1,
      'route_employee_v1', 'route_license_v1', 'route_permit_v1');
  `);
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at
    ) VALUES ('slot_missing_evidence', 'zone_route', 4000, 5000, 3500, 1, 'open', 'driver_route_1', 'evidence_missing', 'route-slot-missing-evidence', 1, 1)
  `), /route_compliance_evidence_unavailable/);
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('slot_mismatched_evidence', 'zone_route', 4000, 5000, 3500, 1, 'open', 'driver_route_1',
      'evidence_mismatched', 'route-slot-mismatched-evidence', 1, 1,
      'route_employee_v1', 'route_permit_v1', 'route_license_v1')
  `), /route_compliance_evidence_unavailable/);
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('slot_overlap', 'zone_route', 1500, 2500, 600, 1, 'open', 'driver_route_1', 'evidence_route_2', 'route-slot-test-0002', 1, 1,
      'route_employee_v1', 'route_license_v1', 'route_permit_v1')
  `), /route_driver_overlap/);
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('slot_closed_overlap', 'zone_route', 1500, 2500, 600, 1, 'closed', 'driver_route_1', 'evidence_route_closed', 'route-slot-test-closed', 1, 1,
      'route_employee_v1', 'route_license_v1', 'route_permit_v1')
  `), /route_driver_overlap/);
  database.exec(`
    INSERT INTO delivery_route_slots (
      id, zone_id, starts_at, ends_at, cutoff_at, stop_capacity, status,
      assigned_employee_ref, evidence_ref, idempotency_key, created_at, updated_at,
      employee_eligibility_id, retail_license_evidence_id, delivery_permit_evidence_id
    ) VALUES ('slot_adjacent', 'zone_route', 2000, 3000, 1500, 1, 'open', 'driver_route_1', 'evidence_route_3', 'route-slot-test-0003', 1, 1,
      'route_employee_v1', 'route_license_v1', 'route_permit_v1');
  `);

  for (const suffix of ["one", "two"]) {
    database.exec(`
      INSERT INTO checkout_flows (id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
      VALUES ('flow_route_${suffix}', 'cookie_route_${suffix}', 'active', 1, 1, 9999999999999);
      INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at)
      VALUES ('age_route_${suffix}', 'flow_route_${suffix}', 'age', 'age-provider', 'age-ref-${suffix}', 'verified', 1, 9999999999999);
      INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, zone_id, route_slot_id, verified_at, expires_at)
      VALUES ('delivery_route_${suffix}', 'flow_route_${suffix}', 'delivery', 'address-provider', 'delivery-ref-${suffix}', 'verified', 'zone_route', 'slot_route_1', 1, 9999999999999);
      INSERT INTO checkout_attempts (
        id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, route_slot_id, retail_location_id,
        idempotency_hash, request_fingerprint, payment_provider, status, mode,
        subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
        privacy_policy_version, terms_version, created_at, updated_at, expires_at
      ) VALUES (
        'checkout_route_${suffix}', 'flow_route_${suffix}', 'age_route_${suffix}', 'delivery_route_${suffix}', 'zone_route', 'slot_route_1', 'loc_route',
        'idem_route_${suffix}', 'fingerprint_route_${suffix}', 'stripe', 'creating', 'one_time',
        0, 0, 0, 0, 0, 'usd', 'privacy-final', 'terms-final', 10, 10, 400
      );
    `);
  }
  database.exec(`
    INSERT INTO delivery_route_reservations (id, slot_id, checkout_id, status, hold_expires_at, created_at, updated_at)
    VALUES ('route_hold_one', 'slot_route_1', 'checkout_route_one', 'held', 400, 10, 10)
  `);
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_reservations (id, slot_id, checkout_id, status, hold_expires_at, created_at, updated_at)
    VALUES ('route_hold_two', 'slot_route_1', 'checkout_route_two', 'held', 400, 10, 10)
  `), /route_capacity_unavailable/);
  assert.throws(() => database.exec("DELETE FROM delivery_route_reservations WHERE id = 'route_hold_one'"), /route_reservation_delete_forbidden/);
  database.exec("UPDATE delivery_route_reservations SET status = 'released', updated_at = 11 WHERE id = 'route_hold_one'");
  database.exec(`
    INSERT INTO delivery_route_reservations (id, slot_id, checkout_id, status, hold_expires_at, created_at, updated_at)
    VALUES ('route_hold_two', 'slot_route_1', 'checkout_route_two', 'held', 400, 10, 10)
  `);
  assert.throws(
    () => database.exec("UPDATE delivery_route_slots SET status = 'closed', updated_at = 19 WHERE id = 'slot_route_1'"),
    /route_slot_transition_ledger_required/
  );
  assert.throws(
    () => database.exec("UPDATE delivery_route_reservations SET status = 'cancelled', order_id = 'wrong_order', delivery_id = 'wrong_delivery', updated_at = 19 WHERE id = 'route_hold_two'"),
    /route_cancellation_invalid/
  );
  database.exec(`
    INSERT INTO delivery_route_slot_transitions (
      id, idempotency_key, payload_digest, slot_id, from_status, to_status,
      reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
    ) VALUES (
      'route_transition_close', 'route-transition-test-0001',
      'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      'slot_route_1', 'open', 'closed', 'booking-closed', 'route-close-record-0001',
      'operator:route-desk', 20, 20
    )
  `);
  assert.equal(database.prepare("SELECT status FROM delivery_route_slots WHERE id = 'slot_route_1'").get().status, "closed");
  assert.throws(() => database.exec(`
    INSERT INTO delivery_route_slot_transitions (
      id, idempotency_key, payload_digest, slot_id, from_status, to_status,
      reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
    ) VALUES (
      'route_transition_cancel_blocked', 'route-transition-test-0002',
      'abababababababababababababababababababababababababababababababab',
      'slot_route_1', 'closed', 'cancelled', 'weather-cancel', 'route-cancel-record-0002',
      'operator:route-desk', 21, 21
    )
  `), /route_slot_transition_unavailable|route_slot_has_active_bookings/);
  database.exec("UPDATE delivery_route_reservations SET status = 'released', updated_at = 22 WHERE id = 'route_hold_two'");
  database.exec(`
    INSERT INTO delivery_route_slot_transitions (
      id, idempotency_key, payload_digest, slot_id, from_status, to_status,
      reason_code, evidence_ref, actor_ref, occurred_at, recorded_at
    ) VALUES (
      'route_transition_cancel', 'route-transition-test-0003',
      'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd',
      'slot_route_1', 'closed', 'cancelled', 'weather-cancel', 'route-cancel-record-0003',
      'operator:route-desk', 23, 23
    )
  `);
  assert.equal(database.prepare("SELECT status FROM delivery_route_slots WHERE id = 'slot_route_1'").get().status, "cancelled");
  assert.throws(() => database.exec("UPDATE delivery_route_slot_transitions SET reason_code = 'changed' WHERE id = 'route_transition_cancel'"), /route_slot_transition_update_forbidden/);
  assert.throws(
    () => database.exec("UPDATE delivery_route_slots SET status = 'in_progress', updated_at = 2000 WHERE id = 'slot_adjacent'"),
    /route_slot_dispatch_not_ready/
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM delivery_route_reservations WHERE status = 'held'").get().count, 0);
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  assert.equal(database.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  database.close();
});

test("member-binding migration refuses unresolved anonymous payable checkout", () => {
  const { native: database } = createMigratedD1({ through: "0029_private_member_checkout.sql" });
  seedCheckoutInvariantBase(database);
  seedCheckoutFlow(database, "anonymous_payable");
  insertCheckoutAttempt(database, {
    id: "checkout_anonymous_payable",
    suffix: "anonymous_payable",
    mode: "one_time",
    subtotalAmount: 1000,
    discountAmount: 0,
    deliveryAmount: 500,
    taxAmount: 0,
    totalAmount: 1500
  });
  assert.throws(
    () => applyD1Migrations(database, { after: "0029_private_member_checkout.sql" }),
    /CHECK constraint failed|_0030_anonymous_payable_guard/
  );
  assert.equal(database.prepare("SELECT status FROM checkout_attempts WHERE id = 'checkout_anonymous_payable'").get().status, "creating");
  database.close();
});

function seedCheckoutInvariantBase(database) {
  database.exec(`
    INSERT INTO retail_locations VALUES (
      'loc_invariants', 'Snus Supply', 'active', 'license_ref', 9999999999999,
      'permit_ref', 9999999999999, 1, 1
    );
    INSERT INTO delivery_zones VALUES (
      'zone_invariants', 'loc_invariants', '80302', 'Boulder', 'zone-v1', 'active',
      'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1, 'price_deliveryMonthly'
    );
  `);
}

function seedCheckoutFlow(database, suffix) {
  const flowId = `flow_${suffix}`;
  database.prepare(`
    INSERT INTO checkout_flows (id, cookie_secret_hash, status, created_at, last_seen_at, expires_at)
    VALUES (?, ?, 'active', 1, 1, 9999999999999)
  `).run(flowId, `cookie_${suffix}`);
  database.prepare(`
    INSERT INTO verification_grants (
      id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at
    ) VALUES (?, ?, 'age', 'age-provider', ?, 'verified', 1, 9999999999999)
  `).run(`age_${suffix}`, flowId, `age_ref_${suffix}`);
  database.prepare(`
    INSERT INTO verification_grants (
      id, flow_id, kind, provider, provider_ref, status, zone_id, verified_at, expires_at
    ) VALUES (?, ?, 'delivery', 'address-provider', ?, 'verified', 'zone_invariants', 1, 9999999999999)
  `).run(`delivery_${suffix}`, flowId, `delivery_ref_${suffix}`);
}

function insertCheckoutAttempt(database, input) {
  database.prepare(`
    INSERT INTO checkout_attempts (
      id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
      idempotency_hash, request_fingerprint, promotion_id, promotion_code, promotion_coupon_ref,
      promotion_config_digest, recurring_consent_at, subscription_terms_version,
      payment_provider, status, mode, subtotal_amount, discount_amount, delivery_amount,
      tax_amount, total_amount, currency, privacy_policy_version, terms_version,
      created_at, updated_at, expires_at
    ) VALUES (
      ?, ?, ?, ?, 'zone_invariants', 'loc_invariants', ?, ?, ?, ?, ?, ?, ?, ?,
      'stripe', 'creating', ?, ?, ?, ?, ?, ?, 'usd', 'privacy-2026-08-02', 'terms-2026-08-02',
      1, 1, 9999999999999
    )
  `).run(
    input.id,
    `flow_${input.suffix}`,
    `age_${input.suffix}`,
    `delivery_${input.suffix}`,
    `idem_${input.suffix}`,
    `fingerprint_${input.suffix}`,
    input.promotionId ?? null,
    input.promotionCode ?? null,
    input.promotionCouponRef ?? null,
    input.promotionConfigDigest ?? null,
    input.recurringConsentAt ?? null,
    input.subscriptionTermsVersion ?? null,
    input.mode,
    input.subtotalAmount,
    input.discountAmount,
    input.deliveryAmount,
    input.taxAmount,
    input.totalAmount
  );
}
