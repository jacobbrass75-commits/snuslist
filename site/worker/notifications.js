import { decryptText, piiKeyForVersion } from "./lib.js";

export async function processCommerceOutbox(env, outboxId) {
  const now = Date.now();
  const row = await env.DB.prepare(`
    UPDATE commerce_outbox
    SET status = 'sending', attempts = attempts + 1
    WHERE id = ? AND status = 'pending' AND next_attempt_at <= ? AND attempts < 12
    RETURNING id, payload_cipher, payload_iv, pii_key_version, attempts
  `).bind(outboxId, now).first();
  if (!row) return;
  try {
    const payload = JSON.parse(await decryptText(
      row.payload_cipher,
      row.payload_iv,
      piiKeyForVersion(env, row.pii_key_version),
      `commerce-outbox:${row.id}`
    ));
    const response = await fetch(env.EMAIL_PROVIDER_ENDPOINT, {
      method: "POST",
      headers: { Authorization: `Bearer ${env.EMAIL_PROVIDER_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!response.ok) throw codedError(`email_http_${response.status}`);
    await env.DB.prepare("UPDATE commerce_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL WHERE id = ? AND status = 'sending'")
      .bind(Date.now(), row.id).run();
  } catch (error) {
    const terminal = Number(row.attempts) >= 12;
    const delay = Math.min(24 * 60 * 60 * 1000, 60 * 1000 * (2 ** Math.max(0, Number(row.attempts) - 1)));
    await env.DB.prepare(`
      UPDATE commerce_outbox SET status = ?, next_attempt_at = ?, last_error_code = ?
      WHERE id = ? AND status = 'sending'
    `).bind(terminal ? "failed" : "pending", Date.now() + delay, boundedCode(error?.code || error?.message), row.id).run();
    console.error("commerce_email_failed", boundedCode(error?.code || error?.message));
  }
}

export async function processDueCommerceOutbox(env, limit = 25) {
  const due = await env.DB.prepare(`
    SELECT id FROM commerce_outbox
    WHERE status = 'pending' AND next_attempt_at <= ? AND attempts < 12
    ORDER BY next_attempt_at LIMIT ?
  `).bind(Date.now(), limit).all();
  for (const row of due.results || []) await processCommerceOutbox(env, row.id);
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function boundedCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}
