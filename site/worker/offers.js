import { sha256 } from "./lib.js";

const PROMOTION_CONTROL = "promotion_approval";
const MAX_ACTIVE_PROMOTIONS = 20;

export async function listPublicOffers(env, now = Date.now(), validThrough = now) {
  const offers = await loadActiveOffers(env, now, validThrough);
  return offers.map(({ id, code, label, eligibleSku, requiredQuantity, priority }) => ({
    id,
    code,
    label,
    eligibleSku,
    requiredQuantity,
    priority,
    kind: "bogo"
  }));
}

export async function resolveAutomaticOffer(lines, env, now = Date.now(), validThrough = now) {
  const offers = await loadActiveOffers(env, now, validThrough);
  for (const offer of offers) {
    const eligible = lines.find((line) => line.sku === offer.eligibleSku);
    if (!eligible || Number(eligible.quantity) !== offer.requiredQuantity) continue;
    return {
      ...offer,
      discountAmount: Number(eligible.unitAmount) * offer.freeQuantity
    };
  }
  return null;
}

async function loadActiveOffers(env, now, validThrough) {
  if (env.PROMOTIONS_ENABLED !== "true" || env.PAYMENT_PROVIDER !== "stripe") return [];
  const control = await env.DB.prepare(`
    SELECT control FROM compliance_controls
    WHERE control = ? AND approved = 1 AND approved_at <= ?
      AND (expires_at IS NULL OR expires_at > ?)
  `).bind(PROMOTION_CONTROL, now, validThrough).first();
  if (!control) return [];

  const rows = await env.DB.prepare(`
    SELECT id, code, kind, configuration_json
    FROM promotions
    WHERE status = 'active' AND kind = 'fixed_bundle'
      AND (starts_at IS NULL OR starts_at <= ?)
      AND (ends_at IS NULL OR ends_at > ?)
    ORDER BY updated_at DESC, id
    LIMIT ?
  `).bind(now, validThrough, MAX_ACTIVE_PROMOTIONS).all();

  const offers = [];
  for (const row of rows.results || []) {
    try {
      offers.push(await parseBogo(row));
    } catch (error) {
      console.error("promotion_configuration_invalid", row.id, error?.message || "invalid");
    }
  }
  return offers.sort((left, right) => right.priority - left.priority || left.id.localeCompare(right.id));
}

async function parseBogo(row) {
  const configuration = JSON.parse(row.configuration_json);
  const label = String(configuration.label || "").trim();
  const eligibleSku = String(configuration.eligibleSku || "").trim();
  const stripeCouponRef = String(configuration.stripeCouponRef || "").trim();
  const buyQuantity = Number(configuration.buyQuantity);
  const freeQuantity = Number(configuration.freeQuantity);
  const priority = Number(configuration.priority || 0);
  if (
    label.length < 3 || label.length > 80 ||
    !/^[A-Za-z0-9._-]{1,80}$/.test(eligibleSku) ||
    !/^[A-Za-z0-9_-]{1,100}$/.test(stripeCouponRef) ||
    buyQuantity !== 1 || freeQuantity !== 1 ||
    !Number.isInteger(priority) || priority < 0 || priority > 1000
  ) throw new Error("unsupported_bogo_configuration");
  return {
    id: row.id,
    code: row.code,
    label,
    eligibleSku,
    buyQuantity,
    freeQuantity,
    requiredQuantity: buyQuantity + freeQuantity,
    stripeCouponRef,
    priority,
    configurationDigest: await sha256(row.configuration_json)
  };
}
