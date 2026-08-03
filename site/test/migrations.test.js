import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

function migratedDatabase() {
  const database = new DatabaseSync(":memory:");
  const directory = join(import.meta.dirname, "..", "drizzle");
  const migrations = readdirSync(directory).filter((name) => /^\d{4}_.+\.sql$/.test(name)).sort();
  for (const migration of migrations) {
    const sql = readFileSync(join(directory, migration), "utf8").replaceAll("--> statement-breakpoint", "");
    database.exec(sql);
  }
  return { database, migrations };
}

test("all D1 migrations apply cleanly with integrity and foreign keys intact", () => {
  const { database, migrations } = migratedDatabase();
  assert.equal(migrations.length, 5);
  assert.equal(database.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").get().count, 25);
  assert.equal(database.prepare("SELECT waitlist_open FROM site_settings WHERE id = 1").get().waitlist_open, 0);
  assert.ok(database.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'uq_checkout_flow'").get());
  database.close();
});

test("inventory reservations are atomic, reversible, and fulfillment-guarded", () => {
  const { database } = migratedDatabase();
  database.exec(`
    INSERT INTO retail_locations VALUES ('loc_1', 'Snooze Supply', 'active', 'license_ref', 9999999999999, 'permit_ref', 9999999999999, 1, 1);
    INSERT INTO delivery_zones VALUES ('zone_1', 'loc_1', '80202', 'Denver', 'zone-v1', 'active', 'Friday', 'Thursday 5 PM', 500, 1, 9999999999999, 1, 1);
    INSERT INTO catalog_skus VALUES (
      'SKU-1', 'Rare Mint', 'Verified Brand', 'Sweden', 'nicotine_pouch', 'Mint', 'Slim', 6, 20, 12, 1,
      'authority_ref', 1, 9999999999999, 'distributor_sku', 'txcd_123', 1, 1
    );
    INSERT INTO catalog_prices VALUES ('SKU-1', 'stripe', 'one_time', 'price_123ABC', 1000, 'usd', NULL, 1, 1, 1);
    INSERT INTO checkout_flows VALUES ('11111111-1111-4111-8111-111111111111', 'cookie_hash_1', 'active', 1, 1, 9999999999999);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, verified_at, expires_at)
      VALUES ('age_1', '11111111-1111-4111-8111-111111111111', 'age', 'age-provider', 'age_ref_1', 'verified', 1, 9999999999999);
    INSERT INTO verification_grants (id, flow_id, kind, provider, provider_ref, status, zone_id, verified_at, expires_at)
      VALUES ('delivery_1', '11111111-1111-4111-8111-111111111111', 'delivery', 'address-provider', 'delivery_ref_1', 'verified', 'zone_1', 1, 9999999999999);
    INSERT INTO checkout_attempts (
      id, flow_id, age_grant_id, delivery_grant_id, delivery_zone_id, retail_location_id,
      idempotency_hash, request_fingerprint, payment_provider, provider_session_id, provider_payment_ref,
      status, mode, subtotal_amount, discount_amount, delivery_amount, tax_amount, total_amount, currency,
      privacy_policy_version, terms_version, created_at, updated_at, expires_at
    ) VALUES (
      'checkout_1', '11111111-1111-4111-8111-111111111111', 'age_1', 'delivery_1', 'zone_1', 'loc_1',
      'idem_hash_1', 'fingerprint_1', 'stripe', 'cs_test_abc123', 'pi_abc123',
      'created', 'one_time', 1000, 0, 0, 0, 1000, 'usd',
      'privacy-2026-08-02', 'terms-2026-08-02', 1, 1, 9999999999999
    );
    INSERT INTO checkout_lines VALUES ('checkout_1', 'SKU-1', 3, 1000, 'price_123ABC');
    INSERT INTO inventory_lots VALUES ('lot_1', 'SKU-1', 'LOT-1', 'invoice_ref', 10, 10, 1, 9999999999999, 1, 1);
    INSERT INTO inventory_reservations VALUES ('reservation_1', 'checkout_1', 'lot_1', 3, 'reserved', 1, 9999999999999, NULL, NULL);
  `);
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 7);
  assert.throws(() => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_2', 'checkout_1', 'lot_1', 8, 'reserved', 1, 9999999999999, NULL, NULL)"), /inventory_unavailable|UNIQUE/);
  assert.throws(() => database.exec("UPDATE checkout_attempts SET discount_amount = 2000, total_amount = -1000 WHERE id = 'checkout_1'"), /CHECK constraint/);
  database.exec("UPDATE inventory_reservations SET status = 'released', released_at = 3 WHERE id = 'reservation_1'");
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 10);
  assert.throws(() => database.exec("UPDATE inventory_reservations SET status = 'reserved' WHERE id = 'reservation_1'"), /inventory_reservation_transition_invalid/);
  database.exec("DELETE FROM inventory_reservations WHERE id = 'reservation_1'");
  database.exec("INSERT INTO inventory_reservations VALUES ('reservation_3', 'checkout_1', 'lot_1', 3, 'reserved', 1, 9999999999999, NULL, NULL)");
  database.exec("INSERT INTO fulfillment_claims VALUES ('checkout_1', 'evt_abc123', 'pi_abc123', 2)");
  assert.throws(() => database.exec("UPDATE inventory_reservations SET status = 'released' WHERE id = 'reservation_3'"), /inventory_fulfillment_locked/);
  database.exec("UPDATE inventory_reservations SET status = 'consumed', consumed_at = 3 WHERE id = 'reservation_3'");
  assert.equal(database.prepare("SELECT quantity_available FROM inventory_lots WHERE id = 'lot_1'").get().quantity_available, 7);
  assert.throws(() => database.exec("INSERT INTO inventory_reservations VALUES ('reservation_4', 'checkout_1', 'lot_1', 1, 'reserved', 1, 9999999999999, NULL, NULL)"), /inventory_fulfillment_locked/);
  database.close();
});
