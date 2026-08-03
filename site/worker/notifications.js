import { configuredPolicyEvidenceRef, decryptText, hasConfiguredBusinessContact, hmac, piiKeyForVersion, policyReleaseVersionsMatch } from "./lib.js";
import { providerAcceptedResolutionStatement, terminalNotificationIncidentStatement } from "./notification-incidents.js";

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
    let message = row.kind === "confirmation"
      ? normalizeWaitlistConfirmationMessage(payload, env.PUBLIC_ORIGIN)
      : payload;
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
        unsubscribeUrl: `${publicOrigin}/waitlist-action.html#unsubscribe=${encodeURIComponent(unsubscribeToken)}`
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
    const acceptedAt = Date.now();
    await env.DB.batch([
      env.DB.prepare("UPDATE waitlist_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL WHERE id = ? AND status = 'sending'")
        .bind(acceptedAt, row.id),
      providerAcceptedResolutionStatement(env.DB, {
        queue: "waitlist", outboxId: row.id, kind: row.kind, resolvedAt: acceptedAt
      })
    ]);
  } catch (error) {
    const terminal = Number(row.attempts) >= 12;
    const delay = Math.min(24 * 60 * 60 * 1000, 60 * 1000 * (2 ** Math.max(0, Number(row.attempts) - 1)));
    const failedAt = Date.now();
    const errorCode = notificationErrorCode(error);
    const update = env.DB.prepare(`
        UPDATE waitlist_outbox SET status = ?, next_attempt_at = ?, last_error_code = ?
        WHERE id = ? AND status = 'sending'
      `).bind(terminal ? "failed" : "pending", failedAt + delay, errorCode, row.id);
    if (terminal) {
      await env.DB.batch([
        update,
        terminalNotificationIncidentStatement(env.DB, {
          queue: "waitlist", outboxId: row.id, kind: row.kind, attempts: row.attempts,
          errorCode, queuedAt: row.created_at, terminalAt: failedAt
        })
      ]);
    } else {
      await update.run();
    }
    console.error("waitlist_email_failed", errorCode);
  }
}

function normalizeWaitlistConfirmationMessage(payload, configuredOrigin) {
  const publicOrigin = new URL(configuredOrigin).origin;
  return {
    ...payload,
    confirmationUrl: normalizeWaitlistActionUrl(payload.confirmationUrl, "confirm", publicOrigin),
    unsubscribeUrl: payload.unsubscribeUrl
      ? normalizeWaitlistActionUrl(payload.unsubscribeUrl, "unsubscribe", publicOrigin)
      : null
  };
}

function normalizeWaitlistActionUrl(value, action, publicOrigin) {
  let candidate;
  try {
    candidate = new URL(String(value || ""));
  } catch {
    throw codedError("waitlist_action_url_invalid");
  }
  if (candidate.origin !== publicOrigin) throw codedError("waitlist_action_origin_invalid");
  const legacyPath = `/api/v1/waitlist/${action}`;
  const isActionPage = candidate.pathname === "/waitlist-action.html";
  const isLegacyAction = candidate.pathname === legacyPath;
  if (!isActionPage && !isLegacyAction) throw codedError("waitlist_action_path_invalid");
  const fragment = new URLSearchParams(candidate.hash.replace(/^#/, ""));
  const token = isActionPage ? fragment.get(action) : candidate.searchParams.get("token");
  if (!token || token.length > 2048) throw codedError("waitlist_action_token_invalid");
  return `${publicOrigin}/waitlist-action.html#${action}=${encodeURIComponent(token)}`;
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
    RETURNING id, kind, payload_cipher, payload_iv, pii_key_version, attempts, created_at,
      capability_token_id, capability_kind
  `).bind(outboxId, now).first();
  if (!row) return;
  try {
    let orderCapability = null;
    let subscriptionCapability = null;
    if (row.capability_token_id) {
      if (row.capability_kind === "order_status") {
        orderCapability = await env.DB.prepare(`
          SELECT id, order_id, expires_at, revoked_at, delivery_pending
          FROM order_status_tokens WHERE id = ?
        `).bind(row.capability_token_id).first();
        if (!orderCapability || orderCapability.revoked_at || Number(orderCapability.expires_at) <= now) {
          await env.DB.batch([
            env.DB.prepare("DELETE FROM commerce_outbox WHERE id = ? AND status = 'sending'").bind(row.id),
            env.DB.prepare("DELETE FROM order_status_tokens WHERE id = ? AND delivery_pending = 1").bind(row.capability_token_id)
          ]);
          return;
        }
        if (Number(orderCapability.delivery_pending) === 0) {
          const acceptedAt = Date.now();
          await env.DB.batch([
            env.DB.prepare(`
              UPDATE commerce_outbox SET status = 'sent', sent_at = COALESCE(sent_at, ?), last_error_code = NULL
              WHERE id = ? AND status = 'sending'
            `).bind(acceptedAt, row.id),
            providerAcceptedResolutionStatement(env.DB, {
              queue: "commerce", outboxId: row.id, kind: row.kind, resolvedAt: acceptedAt
            })
          ]);
          return;
        }
      } else if (row.capability_kind === "subscription_manage") {
        subscriptionCapability = await env.DB.prepare(`
          SELECT reissue.*, subscription.status AS subscription_status
          FROM subscription_manage_token_reissues reissue
          JOIN subscriptions subscription ON subscription.id = reissue.subscription_id
          WHERE reissue.id = ?
        `).bind(row.capability_token_id).first();
        if (
          !subscriptionCapability || subscriptionCapability.status !== "pending" ||
          Number(subscriptionCapability.candidate_expires_at) <= now ||
          !["active", "paused", "past_due"].includes(subscriptionCapability.subscription_status)
        ) {
          const terminalStatus = subscriptionCapability && Number(subscriptionCapability.candidate_expires_at) <= now ? "expired" : "revoked";
          await env.DB.batch([
            env.DB.prepare(`
              UPDATE commerce_outbox SET status = 'cancelled', last_error_code = ?
              WHERE id = ? AND status = 'sending'
            `).bind(`subscription_manage_reissue_${terminalStatus}`, row.id),
            env.DB.prepare(`
              UPDATE subscription_manage_token_reissues
              SET status = ?, revoked_at = ?, updated_at = ?
              WHERE id = ? AND status = 'pending'
            `).bind(terminalStatus, now, now, row.capability_token_id)
          ]);
          return;
        }
      } else {
        throw new Error("commerce_outbox_capability_kind_invalid");
      }
    }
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
    const acceptedAt = Date.now();
    if (orderCapability) {
      const activation = await env.DB.batch([
        env.DB.prepare(`
          UPDATE order_status_tokens SET delivery_pending = 0
          WHERE id = ? AND order_id = ? AND purpose = 'email' AND delivery_pending = 1
            AND revoked_at IS NULL AND expires_at > ?
        `).bind(orderCapability.id, orderCapability.order_id, acceptedAt),
        env.DB.prepare(`
          UPDATE order_status_tokens SET revoked_at = ?
          WHERE order_id = ? AND purpose = 'email' AND id <> ?
            AND delivery_pending = 0 AND revoked_at IS NULL
            AND EXISTS (
              SELECT 1 FROM order_status_tokens replacement
              WHERE replacement.id = ? AND replacement.delivery_pending = 0
                AND replacement.revoked_at IS NULL AND replacement.expires_at > ?
            )
        `).bind(acceptedAt, orderCapability.order_id, orderCapability.id, orderCapability.id, acceptedAt),
        env.DB.prepare(`
          UPDATE commerce_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL
          WHERE id = ? AND status = 'sending' AND capability_token_id = ?
            AND EXISTS (
              SELECT 1 FROM order_status_tokens token
              WHERE token.id = ? AND token.delivery_pending = 0
                AND token.revoked_at IS NULL AND token.expires_at > ?
            )
        `).bind(acceptedAt, row.id, orderCapability.id, orderCapability.id, acceptedAt),
        env.DB.prepare(`
          INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
          SELECT ?, 'system:notification-delivery', 'order.status_access_reissued', 'order', token.order_id, ?, ?
          FROM order_status_tokens token
          WHERE token.id = ? AND token.delivery_pending = 0
            AND token.revoked_at IS NULL AND token.expires_at > ?
        `).bind(
          crypto.randomUUID(),
          JSON.stringify({ purpose: "email", outboxId: row.id, tokenId: orderCapability.id, providerAccepted: true }),
          acceptedAt, orderCapability.id, acceptedAt
        ),
        providerAcceptedResolutionStatement(env.DB, {
          queue: "commerce", outboxId: row.id, kind: row.kind, resolvedAt: acceptedAt
        })
      ]);
      if (Number(activation[0]?.meta?.changes || 0) !== 1 || Number(activation[2]?.meta?.changes || 0) !== 1) {
        const stillPresent = await env.DB.prepare(`
          SELECT delivery_pending, revoked_at, expires_at FROM order_status_tokens WHERE id = ?
        `).bind(orderCapability.id).first();
        if (!stillPresent || stillPresent.revoked_at) return;
        if (Number(stillPresent.expires_at) <= acceptedAt) {
          await env.DB.batch([
            env.DB.prepare(`
              UPDATE order_status_tokens SET revoked_at = ?
              WHERE id = ? AND delivery_pending = 1 AND revoked_at IS NULL
            `).bind(acceptedAt, orderCapability.id),
            env.DB.prepare(`
              UPDATE commerce_outbox SET status = 'failed', last_error_code = 'status_access_reissue_expired_after_acceptance'
              WHERE id = ? AND status = 'sending'
            `).bind(row.id),
            terminalNotificationIncidentStatement(env.DB, {
              queue: "commerce", outboxId: row.id, kind: row.kind, attempts: row.attempts,
              errorCode: "status_access_reissue_expired_after_acceptance", queuedAt: row.created_at,
              terminalAt: acceptedAt
            })
          ]);
          return;
        }
        throw codedError("status_access_reissue_activation_failed");
      }
    } else if (subscriptionCapability) {
      await activateSubscriptionManageReissue(env, row, subscriptionCapability, acceptedAt);
    } else {
      await env.DB.batch([
        env.DB.prepare("UPDATE commerce_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL WHERE id = ? AND status = 'sending'")
          .bind(acceptedAt, row.id),
        providerAcceptedResolutionStatement(env.DB, {
          queue: "commerce", outboxId: row.id, kind: row.kind, resolvedAt: acceptedAt
        })
      ]);
    }
  } catch (error) {
    const terminal = Number(row.attempts) >= 12;
    const delay = Math.min(24 * 60 * 60 * 1000, 60 * 1000 * (2 ** Math.max(0, Number(row.attempts) - 1)));
    const failedAt = Date.now();
    const errorCode = notificationErrorCode(error);
    const update = env.DB.prepare(`
        UPDATE commerce_outbox SET status = ?, next_attempt_at = ?, last_error_code = ?
        WHERE id = ? AND status = 'sending'
      `).bind(terminal ? "failed" : "pending", failedAt + delay, errorCode, row.id);
    if (terminal) {
      await env.DB.batch([
        update,
        terminalNotificationIncidentStatement(env.DB, {
          queue: "commerce", outboxId: row.id, kind: row.kind, attempts: row.attempts,
          errorCode, queuedAt: row.created_at, terminalAt: failedAt
        })
      ]);
    } else {
      await update.run();
    }
    console.error("commerce_email_failed", errorCode);
  }
}

async function activateSubscriptionManageReissue(env, row, capability, acceptedAt) {
  const activation = await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscriptions
      SET manage_token_hash = ?, manage_token_issued_at = ?, manage_token_expires_at = ?,
        manage_token_revoked_at = NULL, manage_token_last_used_at = NULL, updated_at = ?
      WHERE id = ? AND status IN ('active', 'paused', 'past_due')
        AND manage_token_hash = ? AND manage_token_issued_at = ? AND manage_token_expires_at = ?
        AND manage_token_revoked_at IS ?
    `).bind(
      capability.candidate_token_hash, capability.candidate_issued_at, capability.candidate_expires_at,
      acceptedAt, capability.subscription_id, capability.prior_token_hash,
      capability.prior_issued_at, capability.prior_expires_at, capability.prior_revoked_at
    ),
    env.DB.prepare(`
      UPDATE subscription_manage_token_reissues
      SET status = 'activated', activated_at = ?, updated_at = ?
      WHERE id = ? AND subscription_id = ? AND status = 'pending'
        AND EXISTS (
          SELECT 1 FROM subscriptions subscription
          WHERE subscription.id = subscription_manage_token_reissues.subscription_id
            AND subscription.status IN ('active', 'paused', 'past_due')
            AND subscription.manage_token_hash = subscription_manage_token_reissues.candidate_token_hash
            AND subscription.manage_token_issued_at = subscription_manage_token_reissues.candidate_issued_at
            AND subscription.manage_token_expires_at = subscription_manage_token_reissues.candidate_expires_at
            AND subscription.manage_token_revoked_at IS NULL
        )
    `).bind(acceptedAt, acceptedAt, capability.id, capability.subscription_id),
    env.DB.prepare(`
      UPDATE commerce_outbox SET status = 'sent', sent_at = ?, last_error_code = NULL
      WHERE id = ? AND status = 'sending' AND capability_token_id = ?
        AND capability_kind = 'subscription_manage'
        AND EXISTS (
          SELECT 1 FROM subscription_manage_token_reissues reissue
          WHERE reissue.id = commerce_outbox.capability_token_id AND reissue.status = 'activated'
        )
    `).bind(acceptedAt, row.id, capability.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      SELECT ?, 'system:notification-delivery', 'subscription.manage_access_reissued',
        'subscription', reissue.subscription_id, ?, ?
      FROM subscription_manage_token_reissues reissue
      JOIN commerce_outbox outbox ON outbox.capability_token_id = reissue.id
        AND outbox.capability_kind = 'subscription_manage'
      WHERE reissue.id = ? AND reissue.status = 'activated'
        AND outbox.id = ? AND outbox.status = 'sent'
    `).bind(
      crypto.randomUUID(),
      JSON.stringify({ outboxId: row.id, candidateId: capability.id, providerAccepted: true, secretExposed: false }),
      acceptedAt, capability.id, row.id
    ),
    providerAcceptedResolutionStatement(env.DB, {
      queue: "commerce", outboxId: row.id, kind: row.kind, resolvedAt: acceptedAt
    })
  ]);
  if (
    Number(activation[0]?.meta?.changes || 0) === 1 &&
    Number(activation[1]?.meta?.changes || 0) === 1 &&
    Number(activation[2]?.meta?.changes || 0) === 1 &&
    Number(activation[3]?.meta?.changes || 0) === 1
  ) return;

  await env.DB.batch([
    env.DB.prepare(`
      UPDATE subscription_manage_token_reissues
      SET status = 'revoked', revoked_at = ?, updated_at = ?
      WHERE id = ? AND status = 'pending'
    `).bind(acceptedAt, acceptedAt, capability.id),
    env.DB.prepare(`
      UPDATE commerce_outbox
      SET status = 'cancelled', last_error_code = 'subscription_manage_reissue_state_changed'
      WHERE id = ? AND status = 'sending' AND capability_token_id = ?
        AND capability_kind = 'subscription_manage'
    `).bind(row.id, capability.id),
    env.DB.prepare(`
      INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
      VALUES (?, 'system:notification-delivery', 'subscription.manage_access_reissue_cancelled', 'subscription', ?, ?, ?)
    `).bind(
      crypto.randomUUID(), capability.subscription_id,
      JSON.stringify({ outboxId: row.id, candidateId: capability.id, providerAccepted: true, reason: "subscription_state_changed", secretExposed: false }),
      acceptedAt
    )
  ]);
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

function notificationErrorCode(error) {
  const explicit = String(error?.code || error?.message || "");
  return /^(?:email|notification|provider|delivery|commerce|status|subscription|fetch|network|timeout)[A-Za-z0-9._:-]{0,87}$/.test(explicit)
    ? explicit.slice(0, 100)
    : "notification_delivery_error";
}

async function decryptOptional(cipher, iv, key, aad) {
  return cipher && iv ? decryptText(cipher, iv, key, aad) : null;
}
