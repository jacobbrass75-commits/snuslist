import { configuredPolicyEvidenceRef, decryptText, hasConfiguredBusinessContact, hmac, piiKeyForVersion, policyReleaseVersionsMatch } from "./lib.js";

const MEMBER_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export async function processWaitlistOutbox(env, outboxId) {
  const now = Date.now();
  const queued = await env.DB.prepare("SELECT kind FROM waitlist_outbox WHERE id = ? AND status = 'pending'").bind(outboxId).first();
  if (queued?.kind === "drop_invite" && !await campaignDeliveryAllowed(env, now)) return;
  const row = await env.DB.prepare(`
    UPDATE waitlist_outbox
    SET status = 'sending', attempts = attempts + 1
    WHERE id = ? AND status = 'pending' AND next_attempt_at <= ? AND attempts < 12
      AND EXISTS (
        SELECT 1 FROM waitlist_members member
        WHERE member.id = waitlist_outbox.member_id
          AND ((waitlist_outbox.kind = 'confirmation' AND (member.status = 'pending'
              OR (member.status = 'active' AND member.pending_consent_version IS NOT NULL AND member.confirmation_token_hash IS NOT NULL)))
            OR (waitlist_outbox.kind = 'drop_invite' AND member.status = 'active'))
      )
    RETURNING id, member_id, kind, campaign_id, payload_cipher, payload_iv, pii_key_version, attempts, created_at
  `).bind(outboxId, now).first();
  if (!row) {
    await env.DB.prepare(`
      DELETE FROM waitlist_outbox
      WHERE id = ? AND status = 'pending'
        AND NOT EXISTS (
          SELECT 1 FROM waitlist_members member
          WHERE member.id = waitlist_outbox.member_id
            AND ((waitlist_outbox.kind = 'confirmation' AND (member.status = 'pending'
                OR (member.status = 'active' AND member.pending_consent_version IS NOT NULL AND member.confirmation_token_hash IS NOT NULL)))
              OR (waitlist_outbox.kind = 'drop_invite' AND member.status = 'active'))
        )
    `).bind(outboxId).run();
    return;
  }
  try {
    const payload = JSON.parse(await decryptText(
      row.payload_cipher,
      row.payload_iv,
      piiKeyForVersion(env, row.pii_key_version),
      row.kind === "drop_invite" ? `waitlist-campaign:${row.campaign_id}` : `waitlist-outbox:${row.id}`
    ));
    const eligible = await env.DB.prepare(`
      SELECT email_cipher, email_iv, first_name_cipher, first_name_iv,
        unsubscribe_token_cipher, unsubscribe_token_iv, pii_key_version, pii_aad_version
      FROM waitlist_members
      WHERE id = ? AND (
        (? = 'confirmation' AND (status = 'pending'
          OR (status = 'active' AND pending_consent_version IS NOT NULL AND confirmation_token_hash IS NOT NULL)))
        OR (? = 'drop_invite' AND status = 'active' AND pii_aad_version = 1 AND cadence = ?
          AND consent_version = (SELECT marketing_consent_version FROM site_settings WHERE id = 1)
          AND (? = 'all' OR EXISTS (SELECT 1 FROM json_each(waitlist_members.lanes_json) WHERE value = ?)))
      )
    `).bind(row.member_id, row.kind, row.kind, payload.cadence || "", payload.lane || "", payload.lane || "").first();
    if (!eligible) {
      await env.DB.prepare("DELETE FROM waitlist_outbox WHERE id = ? AND status = 'sending'").bind(row.id).run();
      return;
    }
    let message = payload;
    if (row.kind === "drop_invite") {
      const inviteIssuedAt = Number(row.created_at);
      const inviteExpiresAt = inviteIssuedAt + MEMBER_INVITE_TTL_MS;
      if (!Number.isFinite(inviteIssuedAt) || inviteExpiresAt <= Date.now()) {
        await env.DB.prepare("DELETE FROM waitlist_outbox WHERE id = ? AND status = 'sending'").bind(row.id).run();
        return;
      }
      const memberInvite = await hmac(`drop-invite:${row.member_id}:${row.campaign_id}`, env.CHECKOUT_HMAC_KEY);
      const inviteCodeHmac = await hmac(`member-invite:${memberInvite}`, env.CHECKOUT_HMAC_KEY);
      const inviteWrite = await env.DB.prepare(`
        UPDATE waitlist_members
        SET invite_code_hmac = ?, invite_campaign_id = ?, invite_issued_at = ?, invite_expires_at = ?, updated_at = ?
        WHERE id = ? AND status = 'active'
          AND (invite_issued_at IS NULL OR invite_issued_at <= ?)
        RETURNING invite_campaign_id
      `).bind(
        inviteCodeHmac, row.campaign_id, inviteIssuedAt, inviteExpiresAt, Date.now(),
        row.member_id, inviteIssuedAt
      ).first();
      if (!inviteWrite) {
        await env.DB.prepare("DELETE FROM waitlist_outbox WHERE id = ? AND status = 'sending'").bind(row.id).run();
        return;
      }
      const memberKey = piiKeyForVersion(env, eligible.pii_key_version);
      const memberAad = `waitlist-member:${row.member_id}`;
      const [email, firstName, unsubscribeToken] = await Promise.all([
        decryptText(eligible.email_cipher, eligible.email_iv, memberKey, `${memberAad}:email`),
        decryptOptional(eligible.first_name_cipher, eligible.first_name_iv, memberKey, `${memberAad}:first-name`),
        decryptText(eligible.unsubscribe_token_cipher, eligible.unsubscribe_token_iv, memberKey, `${memberAad}:unsubscribe-token`)
      ]);
      const publicOrigin = new URL(env.PUBLIC_ORIGIN).origin;
      const launchUrl = new URL(payload.launchUrl);
      launchUrl.hash = `invite=${memberInvite}`;
      message = {
        ...payload,
        email,
        firstName,
        launchUrl: launchUrl.toString(),
        memberInviteExpiresAt: inviteExpiresAt,
        unsubscribeUrl: `${publicOrigin}/api/v1/waitlist/unsubscribe?token=${encodeURIComponent(unsubscribeToken)}`
      };
    }
    const template = row.kind === "drop_invite" ? "snus-drop-invite" : "snus-waitlist-confirmation";
    if (row.kind === "drop_invite" && !await campaignDeliveryAllowed(env, Date.now())) {
      await env.DB.prepare("UPDATE waitlist_outbox SET status = 'pending', next_attempt_at = ? WHERE id = ? AND status = 'sending'")
        .bind(Date.now() + 60_000, row.id).run();
      return;
    }
    const compliance = emailComplianceContext(env, true);
    const response = await fetch(env.EMAIL_PROVIDER_ENDPOINT, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.EMAIL_PROVIDER_TOKEN}`,
        "Content-Type": "application/json",
        "Idempotency-Key": row.id
      },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        ...message,
        template,
        ...compliance
      })
    });
    if (!response.ok) throw codedError(`email_http_${response.status}`);
    await env.DB.prepare("UPDATE waitlist_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL WHERE id = ? AND status = 'sending'")
      .bind(Date.now(), row.id).run();
  } catch (error) {
    const terminal = Number(row.attempts) >= 12;
    const delay = Math.min(24 * 60 * 60 * 1000, 60 * 1000 * (2 ** Math.max(0, Number(row.attempts) - 1)));
    await env.DB.prepare(`
      UPDATE waitlist_outbox SET status = ?, next_attempt_at = ?, last_error_code = ?
      WHERE id = ? AND status = 'sending'
    `).bind(terminal ? "failed" : "pending", Date.now() + delay, boundedCode(error?.code || error?.message), row.id).run();
    console.error("waitlist_email_failed", boundedCode(error?.code || error?.message));
  }
}

async function campaignDeliveryAllowed(env, now) {
  if (env.WAITLIST_ENABLED !== "true") return false;
  const evidenceRef = configuredPolicyEvidenceRef(env);
  if (!evidenceRef) return false;
  const approval = await env.DB.prepare(`
    SELECT control.evidence_ref, settings.privacy_policy_version, settings.terms_version
    FROM compliance_controls control, site_settings settings
    WHERE control.control = 'final_policies' AND control.approved = 1
      AND control.evidence_ref = ? AND control.approved_at <= ?
      AND (control.expires_at IS NULL OR control.expires_at > ?)
      AND settings.id = 1
      AND EXISTS (
        SELECT 1 FROM compliance_controls delivery
        WHERE delivery.control = 'notification_delivery' AND delivery.approved = 1
          AND length(trim(delivery.evidence_ref)) > 0 AND delivery.approved_at <= ?
          AND (delivery.expires_at IS NULL OR delivery.expires_at > ?)
      )
  `).bind(evidenceRef, now, now, now, now).first();
  return Boolean(approval) && policyReleaseVersionsMatch(approval.privacy_policy_version, approval.terms_version);
}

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
    const compliance = emailComplianceContext(env, !String(payload.template || "").startsWith("snus-operator"));
    const response = await fetch(env.EMAIL_PROVIDER_ENDPOINT, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.EMAIL_PROVIDER_TOKEN}`,
        "Content-Type": "application/json",
        "Idempotency-Key": row.id
      },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({
        ...payload,
        ...compliance
      })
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
    ORDER BY CASE kind WHEN 'operator_paid_exception' THEN 0 WHEN 'operator_new_order' THEN 1 ELSE 2 END,
      next_attempt_at LIMIT ?
  `).bind(Date.now(), limit).all();
  await runWithConcurrency(due.results || [], 4, (row) => processCommerceOutbox(env, row.id));
}

async function runWithConcurrency(rows, limit, task) {
  let index = 0;
  await Promise.all(Array.from({ length: Math.min(limit, rows.length) }, async () => {
    while (index < rows.length) {
      const row = rows[index];
      index += 1;
      await task(row);
    }
  }));
}

function emailComplianceContext(env, required) {
  const context = {
    businessName: String(env.BUSINESS_NAME || "").trim(),
    businessPostalAddress: String(env.BUSINESS_POSTAL_ADDRESS || "").trim(),
    supportEmail: String(env.SUPPORT_EMAIL || "").trim(),
    nicotineWarning: "WARNING: This product contains nicotine. Nicotine is an addictive chemical."
  };
  if (required && !hasConfiguredBusinessContact(env)) throw codedError("email_compliance_unconfigured");
  return context;
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function boundedCode(value) {
  return String(value || "unknown").replace(/[^A-Za-z0-9._:-]/g, "_").slice(0, 100);
}

async function decryptOptional(cipher, iv, key, aad) {
  return cipher && iv ? decryptText(cipher, iv, key, aad) : null;
}
