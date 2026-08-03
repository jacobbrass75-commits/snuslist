const config = window.SNOOZE_CONFIG || { apiBase: "/api/v1" };

const INACTIVITY_LIMIT_MS = 15 * 60 * 1000;
const state = { token: "", orders: [], selectedOrderId: null, readiness: null, nextCursor: null, busy: false, inactivityTimer: null };
const auth = document.getElementById("ops-auth");
const dashboard = document.getElementById("ops-dashboard");
const authForm = document.getElementById("ops-auth-form");
const authError = document.getElementById("ops-auth-error");
const orderList = document.getElementById("ops-order-list");
const detailPanel = document.getElementById("ops-detail");
const notificationStatus = document.getElementById("ops-notification-status");
const campaignForm = document.getElementById("ops-campaign-form");
const campaignStatus = document.getElementById("ops-campaign-status");

campaignForm.elements.campaignId.value = `drop-${new Date().toISOString().slice(0, 10)}-01`;

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = String(new FormData(authForm).get("token") || "");
  if (token.length < 32) {
    authError.textContent = "Enter the complete operations credential.";
    return;
  }
  state.token = token;
  authError.textContent = "";
  try {
    await loadOrders();
    await loadReadiness({ soft: true });
    if (!state.token) throw Object.assign(new Error("operator_unauthorized"), { userMessage: "The operations credential was not accepted." });
    authForm.reset();
    auth.hidden = true;
    dashboard.hidden = false;
    document.getElementById("ops-lock").hidden = false;
    setConnection(true);
    resetInactivityTimer();
  } catch (error) {
    state.token = "";
    authError.textContent = error.userMessage || "The route desk could not be unlocked.";
  }
});

document.getElementById("ops-lock").addEventListener("click", lockDesk);
document.getElementById("ops-refresh").addEventListener("click", refreshDesk);
document.getElementById("ops-filter").addEventListener("change", () => loadOrders());
document.getElementById("ops-load-more").addEventListener("click", () => loadOrders({ append: true }));
document.getElementById("ops-notification-failures").addEventListener("click", retryNotification);
document.getElementById("ops-payment-event-recoveries").addEventListener("click", retryPaymentEvent);
document.getElementById("ops-checkout-recoveries").addEventListener("click", retryCheckoutRecovery);
document.addEventListener("pointerdown", resetInactivityTimer, { passive: true });
document.addEventListener("keydown", resetInactivityTimer);
orderList.addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-order-id]");
  if (trigger) loadOrder(trigger.dataset.orderId);
});
detailPanel.addEventListener("submit", handleTransition);
detailPanel.addEventListener("click", handleStatusAccess);
campaignForm.addEventListener("submit", handleCampaign);
document.getElementById("ops-campaign-preview").addEventListener("click", () => submitCampaign(true));

async function refreshDesk() {
  if (!state.token || state.busy) return;
  try {
    await loadReadiness({ soft: true });
    await loadOrders();
  } catch (error) {
    if (error.status === 401) lockDesk("Credential expired or invalid.");
  }
}

async function loadReadiness({ soft = false } = {}) {
  if (!state.token) return;
  try {
    state.readiness = await opsFetch("/internal/readiness");
    renderReadiness();
  } catch (error) {
    if (!soft || error.status === 401) throw error;
    state.readiness = null;
    renderReadiness();
  }
}

async function loadOrders({ append = false } = {}) {
  if (state.busy || !state.token) return;
  setBusy(true);
  try {
    const query = statusQuery(document.getElementById("ops-filter").value, append ? state.nextCursor : null);
    const payload = await opsFetch(`/internal/orders${query}`);
    state.orders = append ? [...state.orders, ...(payload.orders || [])] : (payload.orders || []);
    state.nextCursor = payload.nextCursor || null;
    renderOrders();
    renderMetrics();
    document.getElementById("ops-updated").textContent = `Updated ${new Date().toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`;
    if (state.selectedOrderId && state.orders.some((order) => order.id === state.selectedOrderId)) await loadOrder(state.selectedOrderId);
  } catch (error) {
    if (error.status === 401) {
      lockDesk("Credential expired or invalid.");
      throw error;
    }
    orderList.innerHTML = `<p class="ops-empty">${escapeHtml(error.userMessage || "The order queue is temporarily unavailable.")}</p>`;
  } finally {
    setBusy(false);
  }
}

function renderReadiness() {
  const summary = state.readiness?.summary;
  const checks = state.readiness?.checks || [];
  const summaryElement = document.getElementById("ops-readiness-summary");
  if (!summary) {
    summaryElement.textContent = "Unavailable";
    document.getElementById("ops-readiness-checks").innerHTML = '<p class="ops-empty">Readiness data is unavailable.</p>';
    document.getElementById("ops-product-media").innerHTML = "";
    document.getElementById("ops-notification-failures").innerHTML = "";
    document.getElementById("ops-payment-event-recoveries").innerHTML = "";
    document.getElementById("ops-checkout-recoveries").innerHTML = "";
    return;
  }
  const unsafeLive = summary.checkoutAvailable && summary.blockerCount > 0;
  summaryElement.className = unsafeLive || (!summary.readyToEnable && !summary.sandboxReady) ? "is-blocked" : summary.checkoutAvailable ? "is-live" : "is-ready";
  summaryElement.textContent = unsafeLive
    ? `Checkout live — disable now · ${summary.blockerCount} blocker${summary.blockerCount === 1 ? "" : "s"}`
    : summary.checkoutAvailable
      ? summary.paymentMode === "live" ? "Live checkout active" : "Sandbox checkout active"
      : summary.readyToEnable
        ? "Ready for controlled live launch"
        : summary.sandboxReady
          ? "Sandbox preflight passes"
          : `${summary.blockerCount} blocker${summary.blockerCount === 1 ? "" : "s"}`;
  document.getElementById("ops-readiness-checks").innerHTML = checks.map((check) => `
    <article class="ops-check ops-check--${escapeAttribute(check.status)}">
      <div><i aria-hidden="true"></i><h3>${escapeHtml(check.label)}</h3><span>${escapeHtml(statusLabel(check.status))}</span></div>
      <p>${escapeHtml(check.detail)}</p><small>${escapeHtml(check.action)}</small>
    </article>
  `).join("");
  const mediaExceptions = state.readiness?.productMediaExceptions || [];
  document.getElementById("ops-product-media").innerHTML = mediaExceptions.length ? `
    <div class="ops-panel-heading"><h2>Product-photo authorization</h2><span>SKU-specific launch blockers</span></div>
    <div class="ops-failure-list">${mediaExceptions.map((item) => `
      <article class="is-blocking"><div><strong>${escapeHtml(item.displayName)}</strong><span>${escapeHtml(item.sku)} · ${escapeHtml(statusLabel(item.status))}</span><time>${item.reviewExpiresAt ? `Review expires ${escapeHtml(formatDateTime(item.reviewExpiresAt))}` : "No review expiration recorded"}</time><small>${item.evidenceRef ? `Evidence: ${escapeHtml(item.evidenceRef)}` : "Add a dated evidence reference that identifies the exact authorized asset."}</small></div><em class="ops-manual-review">Deactivate or renew</em></article>
    `).join("")}</div>
  ` : "";
  const failures = state.readiness?.notificationFailures || [];
  document.getElementById("ops-notification-failures").innerHTML = failures.length ? `
    <div class="ops-panel-heading"><h2>Failed notifications</h2><span>Manual review required</span></div>
    <div class="ops-failure-list">${failures.map((failure) => `
      <article><div><strong>${escapeHtml(statusLabel(failure.kind))}</strong><span>${escapeHtml(statusLabel(failure.queue))} · ${Number(failure.attempts)} attempts · ${escapeHtml(statusLabel(failure.errorCode))}</span><time>${escapeHtml(formatDateTime(failure.createdAt))}</time></div><button class="button button--cream" type="button" data-retry-notification="${escapeAttribute(failure.id)}" data-notification-queue="${escapeAttribute(failure.queue)}">Retry delivery</button></article>
    `).join("")}</div>
  ` : "";
  const paymentRecoveries = state.readiness?.paymentEventRecoveries || [];
  const paymentRecoveryTotal = Number(state.readiness?.paymentEventRecoveryTotal ?? paymentRecoveries.length);
  document.getElementById("ops-payment-event-recoveries").innerHTML = paymentRecoveries.length ? `
    <div class="ops-panel-heading"><h2>Payment-event recovery</h2><span>${paymentRecoveryTotal} unresolved${state.readiness?.paymentEventRecoveriesTruncated ? ` Â· showing first ${paymentRecoveries.length}` : ""}</span></div>
    <div class="ops-failure-list">${paymentRecoveries.map((recovery) => `
      <article class="${Number(recovery.attempts) >= 24 ? "is-blocking" : "is-retrying"}"><div><strong>${escapeHtml(recovery.eventType)}</strong><span>${escapeHtml(statusLabel(recovery.status))} Â· ${Number(recovery.attempts)} attempt${Number(recovery.attempts) === 1 ? "" : "s"}${recovery.errorCode ? ` Â· ${escapeHtml(statusLabel(recovery.errorCode))}` : ""}</span><time>Stripe event: <code>${escapeHtml(recovery.eventId)}</code> Â· object <code>${escapeHtml(recovery.objectRef)}</code></time><small>${recovery.replayAvailable ? "A signature-verified encrypted payload is available for audited replay." : "No durable payload is available; reconcile this legacy event in Stripe."}</small></div>${recovery.replayAvailable ? `<button class="button button--cream" type="button" data-retry-payment-event="${escapeAttribute(recovery.eventId)}">Replay verified event</button>` : '<em class="ops-manual-review">Manual lookup only</em>'}</article>
    `).join("")}</div>
  ` : "";
  const checkoutRecoveries = state.readiness?.checkoutRecoveries || [];
  const checkoutRecoveryTotal = Number(state.readiness?.checkoutRecoveryTotal ?? checkoutRecoveries.length);
  document.getElementById("ops-checkout-recoveries").innerHTML = checkoutRecoveries.length ? `
    <div class="ops-panel-heading"><h2>Unresolved checkout sessions</h2><span>${checkoutRecoveryTotal} reserved${state.readiness?.checkoutRecoveriesTruncated ? ` · showing first ${checkoutRecoveries.length}` : ""}</span></div>
    <div class="ops-failure-list">${checkoutRecoveries.map((recovery) => `
      <article class="${recovery.blocking ? "is-blocking" : "is-retrying"}"><div><strong>${escapeHtml(recovery.reference)}</strong><span>${recovery.blocking ? "Launch blocker" : "Retry window"} · ${escapeHtml(statusLabel(recovery.phase))} · ${Number(recovery.attempts)} provider attempt${Number(recovery.attempts) === 1 ? "" : "s"}${recovery.errorCode ? ` · ${escapeHtml(statusLabel(recovery.errorCode))}` : ""}</span><time>Stripe lookup: <code>${escapeHtml(recovery.lookupRef)}</code> · Updated ${escapeHtml(formatDateTime(recovery.updatedAt))}</time><small>${recovery.replayAvailable ? "Replay the exact saved request from this desk. Inventory remains reserved until Stripe returns an authoritative session." : "Legacy recovery has no saved request. Search Stripe by the full lookup value and preserve inventory until provider state is established."}</small></div>${recovery.replayAvailable ? `<button class="button button--cream" type="button" data-retry-checkout="${escapeAttribute(recovery.lookupRef)}">Replay saved request</button>` : '<em class="ops-manual-review">Manual lookup only</em>'}</article>
    `).join("")}</div>
  ` : "";
}

async function retryPaymentEvent(event) {
  const trigger = event.target.closest("[data-retry-payment-event]");
  if (!trigger || state.busy) return;
  setBusy(true);
  notificationStatus.className = "ops-inline-status";
  notificationStatus.textContent = "";
  try {
    const result = await opsFetch(`/internal/payment-events/${encodeURIComponent(trigger.dataset.retryPaymentEvent)}/retry`, { method: "POST" });
    notificationStatus.className = "ops-inline-status is-success";
    notificationStatus.textContent = result.recovered
      ? `${result.eventId} was reconciled from its verified encrypted payload.`
      : `${result.eventId} was replayed and remains under recovery; do not fulfill manually.`;
    await loadReadiness({ soft: true });
  } catch (error) {
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    notificationStatus.className = "ops-inline-status is-error";
    notificationStatus.textContent = error.userMessage || "The verified payment event could not be replayed.";
  } finally {
    setBusy(false);
  }
}

async function retryNotification(event) {
  const trigger = event.target.closest("[data-retry-notification]");
  if (!trigger || state.busy) return;
  setBusy(true);
  notificationStatus.className = "ops-inline-status";
  notificationStatus.textContent = "";
  try {
    await opsFetch(`/internal/notifications/${encodeURIComponent(trigger.dataset.notificationQueue)}/${encodeURIComponent(trigger.dataset.retryNotification)}/retry`, { method: "POST" });
    notificationStatus.className = "ops-inline-status is-success";
    notificationStatus.textContent = "Notification queued for another delivery attempt.";
    await loadReadiness({ soft: true });
  } catch (error) {
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    notificationStatus.className = "ops-inline-status is-error";
    notificationStatus.textContent = error.userMessage || "The notification could not be queued for retry.";
  } finally {
    setBusy(false);
  }
}

async function retryCheckoutRecovery(event) {
  const trigger = event.target.closest("[data-retry-checkout]");
  if (!trigger || state.busy) return;
  setBusy(true);
  notificationStatus.className = "ops-inline-status";
  notificationStatus.textContent = "";
  try {
    const result = await opsFetch(`/internal/checkout-recoveries/${encodeURIComponent(trigger.dataset.retryCheckout)}/retry`, { method: "POST" });
    notificationStatus.className = "ops-inline-status is-success";
    notificationStatus.textContent = `${result.reference} was reconciled to Stripe session ${result.providerSessionRef}. The customer can reopen the original checkout while it remains valid.`;
    await loadReadiness({ soft: true });
  } catch (error) {
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    notificationStatus.className = "ops-inline-status is-error";
    notificationStatus.textContent = error.userMessage || "The saved checkout request could not be reconciled. Inventory remains reserved.";
  } finally {
    setBusy(false);
  }
}

async function handleCampaign(event) {
  event.preventDefault();
  await submitCampaign(false);
}

async function submitCampaign(dryRun) {
  campaignStatus.className = "";
  campaignStatus.textContent = "";
  notificationStatus.className = "ops-inline-status";
  notificationStatus.textContent = "";
  if (!dryRun && !campaignForm.elements.confirmed.checked) {
    campaignForm.elements.confirmed.reportValidity();
    return;
  }
  const confirmationWasRequired = campaignForm.elements.confirmed.required;
  campaignForm.elements.confirmed.required = !dryRun;
  const valid = campaignForm.checkValidity();
  campaignForm.elements.confirmed.required = confirmationWasRequired;
  if (!valid) return campaignForm.reportValidity();
  if (!state.token || state.busy) return;
  const values = new FormData(campaignForm);
  setBusy(true);
  try {
    const result = await opsFetch("/internal/waitlist/campaigns", {
      method: "POST",
      body: JSON.stringify({
        campaignId: values.get("campaignId"),
        title: values.get("title"),
        message: values.get("message"),
        launchPath: values.get("launchPath"),
        cadence: values.get("cadence"),
        lane: values.get("lane"),
        dryRun
      })
    });
    campaignStatus.className = "is-success";
    campaignStatus.textContent = result.preview
      ? `${result.eligibleAudience} eligible confirmed member${result.eligibleAudience === 1 ? "" : "s"} match this audience${result.capped ? " (capped at 100)" : ""}.${result.legacyIneligible ? ` ${result.legacyIneligible} legacy member${result.legacyIneligible === 1 ? " needs" : "s need"} to rejoin.` : ""}${result.staleConsent ? ` ${result.staleConsent} member${result.staleConsent === 1 ? " has" : "s have"} stale consent and will not be sent.` : ""}`
      : result.duplicate
      ? `${result.campaignId} was already queued; nobody was sent a duplicate.`
      : `${result.queued} confirmed member${result.queued === 1 ? "" : "s"} queued for the next mail run${result.capped ? "; the audience was capped at 100" : ""}.${result.legacyIneligible ? ` ${result.legacyIneligible} legacy member${result.legacyIneligible === 1 ? " must" : "s must"} rejoin before receiving campaigns.` : ""}${result.staleConsent ? ` ${result.staleConsent} stale-consent member${result.staleConsent === 1 ? " was" : "s were"} excluded.` : ""}`;
    if (!dryRun && !result.duplicate) {
      campaignForm.elements.confirmed.checked = false;
      const currentId = String(campaignForm.elements.campaignId.value || "");
      campaignForm.elements.campaignId.value = currentId.replace(/-(\d+)$/, (_match, value) => `-${String(Number(value) + 1).padStart(value.length, "0")}`);
      await loadReadiness({ soft: true });
    }
  } catch (error) {
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    campaignStatus.className = "is-error";
    campaignStatus.textContent = error.userMessage || "The drop could not be queued.";
  } finally {
    setBusy(false);
  }
}

async function loadOrder(orderId) {
  state.selectedOrderId = orderId;
  renderOrders();
  detailPanel.innerHTML = '<div class="ops-loading">Decrypting the selected order...</div>';
  try {
    const order = await opsFetch(`/internal/orders/${encodeURIComponent(orderId)}`);
    renderDetail(order);
  } catch (error) {
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    detailPanel.innerHTML = `<p class="ops-empty">${escapeHtml(error.userMessage || "The order could not be loaded.")}</p>`;
  }
}

function renderOrders() {
  document.getElementById("ops-load-more").hidden = !state.nextCursor;
  if (!state.orders.length) {
    orderList.innerHTML = '<p class="ops-empty">No orders match this view.</p>';
    return;
  }
  orderList.innerHTML = state.orders.map((order) => `
    <button class="ops-order ${order.id === state.selectedOrderId ? "is-selected" : ""} ${order.orderStatus === "paid_exception" ? "is-urgent" : ""}" type="button" data-order-id="${escapeAttribute(order.id)}">
      <span class="ops-order__top"><strong>${escapeHtml(order.reference)}</strong><em class="ops-status ops-status--${escapeAttribute(order.orderStatus === "paid_exception" ? "paid_exception" : order.deliveryStatus)}">${escapeHtml(statusLabel(order.orderStatus === "paid_exception" ? "paid_exception" : order.deliveryStatus))}</em></span>
      <span class="ops-order__meta">${escapeHtml(order.serviceZip)} · ${Number(order.itemCount)} ${Number(order.itemCount) === 1 ? "item" : "items"} · ${formatMoney(order.totalAmount, order.currency)}</span>
      <span class="ops-order__time">${escapeHtml(statusLabel(order.orderSource))}</span>
      ${order.refundedAmount ? `<span class="ops-order__time">${formatMoney(order.refundedAmount, order.currency)} refunded</span>` : ""}
      <span class="ops-order__time">${order.scheduledAt ? `Scheduled ${formatDateTime(order.scheduledAt)}` : `Received ${formatDateTime(order.createdAt)}`}</span>
    </button>
  `).join("");
}

function renderMetrics() {
  const counts = Object.fromEntries(["pending", "scheduled", "out_for_delivery", "failed"].map((status) => [status, state.orders.filter((order) => order.deliveryStatus === status).length]));
  document.getElementById("ops-metrics").innerHTML = [
    ["Awaiting review", counts.pending], ["Scheduled", counts.scheduled], ["On route", counts.out_for_delivery], ["Route issues", counts.failed], ["Paid exceptions", Number(state.readiness?.summary?.paidExceptions || 0)], ["Checkout recoveries", Number(state.readiness?.summary?.staleCheckoutSessions || 0) + Number(state.readiness?.summary?.retryingCheckoutSessions || 0)]
  ].map(([label, value]) => `<div><span>${label}</span><strong>${value}</strong></div>`).join("");
}

function renderDetail(order) {
  const address = order.address || {};
  const breakdownAvailable = order.totals.breakdownAvailable !== false;
  detailPanel.innerHTML = `
    <div class="ops-detail__head">
      <div><p class="kicker">${escapeHtml(order.delivery.invoiceNumber)}</p><h2>${escapeHtml(order.reference)}</h2></div>
      <em class="ops-status ops-status--${escapeAttribute(order.delivery.status)}">${escapeHtml(statusLabel(order.delivery.status))}</em>
    </div>
    ${order.status === "paid_exception" ? '<div class="ops-urgent"><strong>Paid exception · stop and reconcile</strong><p>Confirm payment, inventory, address, and customer contact before assigning this order.</p></div>' : ""}
    <div class="ops-detail__grid">
      <section><h3>Recipient</h3><p><strong>${escapeHtml(order.recipient.name || "Not available")}</strong><br /><a href="mailto:${escapeAttribute(order.recipient.email || "")}">${escapeHtml(order.recipient.email || "")}</a><br /><a href="tel:${escapeAttribute(order.recipient.phone || "")}">${escapeHtml(formatPhone(order.recipient.phone))}</a></p></section>
      <section><h3>Verified address</h3><p>${escapeHtml(address.line1 || "")}${address.line2 ? `<br />${escapeHtml(address.line2)}` : ""}<br />${escapeHtml(address.city || "")}, CO ${escapeHtml(address.postalCode || "")}</p></section>
      <section><h3>Route</h3><p>${escapeHtml(order.route.locality || "")}${order.route.deliveryDay ? `<br />Typical route: ${escapeHtml(order.route.deliveryDay)}` : ""}${order.delivery.scheduledAt ? `<br /><strong>${escapeHtml(formatDateTime(order.delivery.scheduledAt))}</strong>` : ""}</p></section>
      <section><h3>Assignment</h3><p>${escapeHtml(order.delivery.assignedEmployeeRef || "Not assigned")}<br />${escapeHtml(statusLabel(order.orderSource))}${order.delivery.failedReason ? `<br />Reason: ${escapeHtml(statusLabel(order.delivery.failedReason))}` : ""}</p></section>
    </div>
    <div class="ops-items">
      <h3>Manifest</h3>
      ${order.items.map((item) => `<div><span>${escapeHtml(item.product_name)} × ${Number(item.quantity)}<small>Lot ${escapeHtml(item.lot_id)}</small></span><strong>${formatMoney(Number(item.unit_amount) * Number(item.quantity), order.totals.currency)}</strong></div>`).join("")}
      ${breakdownAvailable
        ? `<div><span>Delivery</span><strong>${formatMoney(order.totals.deliveryAmount, order.totals.currency)}</strong></div><div><span>Tax</span><strong>${formatMoney(order.totals.taxAmount, order.totals.currency)}</strong></div>`
        : '<p class="ops-note">Provider-reported total; item, delivery, and tax breakdown unavailable during reconciliation.</p>'}
      ${order.totals.refundedAmount ? `<div><span>Refunded</span><strong>−${formatMoney(order.totals.refundedAmount, order.totals.currency)}</strong></div>` : ""}
      <div class="ops-items__total"><span>${breakdownAvailable ? "Total paid" : "Provider-reported charge"}</span><strong>${formatMoney(order.totals.totalAmount, order.totals.currency)}</strong></div>
    </div>
    ${renderStatusAccessActions(order)}
    ${renderActions(order)}
    <div class="ops-history"><h3>Audit trail</h3>${order.events.map((event) => `<div><span>${escapeHtml(statusLabel(event.action))}<small>Actor: ${escapeHtml(statusLabel(event.actorRef))}${event.metadata?.assignedEmployeeRef ? ` · Assigned: ${escapeHtml(event.metadata.assignedEmployeeRef)}` : ""}</small></span><time>${escapeHtml(formatDateTime(event.occurredAt))}</time></div>`).join("") || "<p>No events recorded.</p>"}</div>
  `;
}

function renderStatusAccessActions(order) {
  return `<div class="ops-action" data-status-access-panel>
    <h3>Secure customer status link</h3>
    <p>Reissuing emails a fresh 90-day link and revokes earlier email links. Revoking all access also signs out any browser status link.</p>
    <div class="ops-row"><button class="button button--ink" type="button" data-status-access="reissue" data-order-id-value="${escapeAttribute(order.id)}">Reissue email link</button><button class="button button--ghost" type="button" data-status-access="revoke" data-order-id-value="${escapeAttribute(order.id)}">Revoke all links</button></div>
    <p class="form-error" role="status" aria-live="polite"></p>
  </div>`;
}

function renderActions(order) {
  const delivery = order.delivery;
  if (["pending", "failed"].includes(delivery.status)) {
    const defaultTime = new Date(Date.now() + 24 * 60 * 60 * 1000);
    defaultTime.setMinutes(0, 0, 0);
    return `<form class="ops-action" data-delivery-id="${escapeAttribute(delivery.id)}" data-action="schedule">
      <h3>${delivery.status === "failed" ? "Reschedule delivery" : "Schedule delivery"}</h3>
      <div class="ops-action__fields">
        <label class="field"><span>Employee reference</span><input name="employeeRef" value="${escapeAttribute(delivery.assignedEmployeeRef || "")}" maxlength="80" required /></label>
        <label class="field"><span>Delivery time (Mountain Time)</span><input name="scheduledAt" type="datetime-local" value="${toLocalInput(defaultTime)}" required /></label>
      </div><button class="button button--ink" type="submit">Confirm schedule</button><p class="form-error" role="alert"></p>
    </form>`;
  }
  if (delivery.status === "scheduled") {
    return `<form class="ops-action" data-delivery-id="${escapeAttribute(delivery.id)}" data-action="start">
      <h3>Begin attended route</h3><p>Confirm the assigned employee has the manifest and will check the recipient, address, and government ID.</p>
      <input name="employeeRef" type="hidden" value="${escapeAttribute(delivery.assignedEmployeeRef)}" />
      <button class="button button--ink" type="submit">Mark out for delivery</button><p class="form-error" role="alert"></p>
    </form>`;
  }
  if (delivery.status === "out_for_delivery") {
    return `<div class="ops-action-grid">
      <form class="ops-action" data-delivery-id="${escapeAttribute(delivery.id)}" data-action="delivered">
        <h3>Complete handoff</h3><input name="employeeRef" type="hidden" value="${escapeAttribute(delivery.assignedEmployeeRef)}" />
        <label class="field"><span>Accepted ID type</span><select name="idTypeChecked" required><option value="">Choose ID</option><option value="driver_license">Driver license</option><option value="state_id">State ID</option><option value="passport">Passport</option><option value="military_id">Military ID</option></select></label>
        <label class="check-row check-row--light"><input name="recipientAgeConfirmed" type="checkbox" required /><span>The verified recipient is 21+ and matches the ID.</span></label>
        <label class="check-row check-row--light"><input name="addressConfirmed" type="checkbox" required /><span>The handoff address matches the verified order.</span></label>
        <button class="button button--ink" type="submit">Record delivery</button><p class="form-error" role="alert"></p>
      </form>
      <form class="ops-action ops-action--warning" data-delivery-id="${escapeAttribute(delivery.id)}" data-action="failed">
        <h3>Refuse handoff</h3><input name="employeeRef" type="hidden" value="${escapeAttribute(delivery.assignedEmployeeRef)}" />
        <label class="field"><span>Reason</span><select name="failureReason" required><option value="">Choose reason</option><option value="recipient_unavailable">Recipient unavailable</option><option value="id_failed">ID check failed</option><option value="address_mismatch">Address mismatch</option><option value="safety_refusal">Safety refusal</option><option value="other">Other</option></select></label>
        <button class="button button--ink" type="submit">Record failed delivery</button><p class="form-error" role="alert"></p>
      </form>
    </div>`;
  }
  return `<div class="ops-action ops-action--complete"><h3>${delivery.status === "delivered" ? "Handoff complete" : "No route action available"}</h3><p>${delivery.deliveredAt ? `Delivered ${escapeHtml(formatDateTime(delivery.deliveredAt))}.` : "This record is closed or requires payment reconciliation."}</p></div>`;
}

async function handleTransition(event) {
  const form = event.target.closest("form[data-action]");
  if (!form) return;
  event.preventDefault();
  const error = form.querySelector(".form-error");
  error.textContent = "";
  if (!form.checkValidity()) {
    form.reportValidity();
    return;
  }
  if (state.busy) return;
  const values = new FormData(form);
  const action = form.dataset.action;
  const payload = { action, employeeRef: values.get("employeeRef") };
  if (action === "schedule") payload.scheduledAt = new Date(values.get("scheduledAt")).getTime();
  if (action === "delivered") {
    payload.idTypeChecked = values.get("idTypeChecked");
    payload.recipientAgeConfirmed = values.get("recipientAgeConfirmed") === "on";
    payload.addressConfirmed = values.get("addressConfirmed") === "on";
  }
  if (action === "failed") payload.failureReason = values.get("failureReason");
  setBusy(true);
  try {
    await opsFetch(`/internal/deliveries/${encodeURIComponent(form.dataset.deliveryId)}/transitions`, { method: "POST", body: JSON.stringify(payload) });
    await loadOrdersAfterMutation(state.selectedOrderId);
  } catch (requestError) {
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    error.textContent = requestError.userMessage || "The delivery record was not updated.";
  } finally {
    setBusy(false);
  }
}

async function handleStatusAccess(event) {
  const trigger = event.target.closest("[data-status-access]");
  if (!trigger || state.busy) return;
  const action = trigger.dataset.statusAccess;
  const orderId = trigger.dataset.orderIdValue;
  const panel = trigger.closest("[data-status-access-panel]");
  const message = panel.querySelector(".form-error");
  if (action === "revoke" && !window.confirm("Revoke every active email and browser order-status link for this order?")) return;
  message.textContent = "";
  setBusy(true);
  try {
    const result = await opsFetch(`/internal/orders/${encodeURIComponent(orderId)}/status-access`, {
      method: "POST",
      body: JSON.stringify({ action, purpose: action === "reissue" ? "email" : "all" })
    });
    message.textContent = action === "reissue"
      ? "A replacement link is queued for the retained customer email."
      : `${Number(result.revoked || 0)} active link${Number(result.revoked || 0) === 1 ? "" : "s"} revoked.`;
  } catch (requestError) {
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    message.textContent = requestError.userMessage || "Status access could not be changed.";
  } finally {
    setBusy(false);
  }
}

async function loadOrdersAfterMutation(orderId) {
  state.busy = false;
  await loadOrders();
  if (orderId) await loadOrder(orderId);
}

async function opsFetch(path, options = {}) {
  const response = await fetch(`${config.apiBase}${path}`, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
    headers: { Accept: "application/json", Authorization: `Bearer ${state.token}`, ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) }
  });
  let payload = {};
  try { payload = await response.json(); } catch { /* Use generic error. */ }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.userMessage = payload.message;
    throw error;
  }
  return payload;
}

function statusQuery(filter, cursor = null) {
  const query = new URLSearchParams();
  if (filter === "exceptions") {
    ["paid_exception", "failed_delivery", "refunded", "disputed"].forEach((status) => query.append("status", status));
    query.set("refunded", "partial");
  }
  const statuses = {
    delivered: ["delivered"],
    all: ["paid_pending_review", "paid_exception", "scheduled", "out_for_delivery", "delivered", "failed_delivery", "cancelled", "refunded", "disputed"]
  }[filter];
  if (statuses) statuses.forEach((status) => query.append("status", status));
  if (cursor?.before && cursor?.beforeId) {
    query.set("before", String(cursor.before));
    query.set("before_id", String(cursor.beforeId));
  }
  const value = query.toString();
  return value ? `?${value}` : "";
}

function setBusy(busy) {
  state.busy = busy;
  document.querySelectorAll(".ops-dashboard button, .ops-dashboard input, .ops-dashboard select, .ops-dashboard textarea").forEach((element) => { element.disabled = busy; });
}

function setConnection(connected) {
  const connection = document.getElementById("ops-connection");
  connection.classList.toggle("is-online", connected);
  connection.lastChild.textContent = connected ? " Desk unlocked" : " Locked";
}

function lockDesk(message = "") {
  clearTimeout(state.inactivityTimer);
  state.inactivityTimer = null;
  state.token = "";
  state.orders = [];
  state.readiness = null;
  state.nextCursor = null;
  state.selectedOrderId = null;
  campaignStatus.className = "";
  campaignStatus.textContent = "";
  dashboard.hidden = true;
  auth.hidden = false;
  document.getElementById("ops-lock").hidden = true;
  authError.textContent = message;
  setConnection(false);
  authForm.querySelector("input").focus();
}

function resetInactivityTimer() {
  if (!state.token) return;
  clearTimeout(state.inactivityTimer);
  state.inactivityTimer = setTimeout(() => lockDesk("Desk locked after 15 minutes of inactivity."), INACTIVITY_LIMIT_MS);
}

function statusLabel(value) {
  return String(value || "").replace(/^delivery\./, "").replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function formatMoney(amount, currency = "usd") {
  return new Intl.NumberFormat("en-US", { style: "currency", currency: String(currency).toUpperCase() }).format((Number(amount) || 0) / 100);
}

function formatDateTime(value) {
  return new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short" }).format(new Date(Number(value)));
}

function formatPhone(value) {
  const digits = String(value || "").replace(/\D/g, "").replace(/^1/, "");
  return digits.length === 10 ? `(${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}` : String(value || "");
}

function toLocalInput(date) {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60 * 1000);
  return shifted.toISOString().slice(0, 16);
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" })[character]);
}

function escapeAttribute(value) {
  return escapeHtml(value).replace(/`/g, "&#096;");
}
