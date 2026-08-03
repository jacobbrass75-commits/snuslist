const config = window.SNUS_CONFIG || { apiBase: "/api/v1" };

const INACTIVITY_LIMIT_MS = 15 * 60 * 1000;
const state = { token: "", authEpoch: 0, orders: [], routeSlots: [], routeZones: [], inventorySkus: [], inventoryLots: [], selectedOrderId: null, readiness: null, nextCursor: null, busy: false, inactivityTimer: null };
const pendingOpsRequests = new Set();
const auth = document.getElementById("ops-auth");
const dashboard = document.getElementById("ops-dashboard");
const authForm = document.getElementById("ops-auth-form");
const authError = document.getElementById("ops-auth-error");
const orderList = document.getElementById("ops-order-list");
const detailPanel = document.getElementById("ops-detail");
const notificationStatus = document.getElementById("ops-notification-status");
const providerProbeStatus = document.getElementById("ops-provider-probe-status");
const campaignForm = document.getElementById("ops-campaign-form");
const campaignStatus = document.getElementById("ops-campaign-status");
const routeSlotForm = document.getElementById("ops-route-slot-form");
const routeSlotStatus = document.getElementById("ops-route-slot-status");
const routeTransitionForm = document.getElementById("ops-route-transition-form");
const routeTransitionStatus = document.getElementById("ops-route-transition-status");
const inventoryReceiveForm = document.getElementById("ops-inventory-receive-form");
const inventoryReceiveStatus = document.getElementById("ops-inventory-receive-status");
const inventoryForm = document.getElementById("ops-inventory-form");
const inventoryStatus = document.getElementById("ops-inventory-status");
const commercePauseForm = document.getElementById("ops-commerce-pause-form");
const commercePauseStatus = document.getElementById("ops-commerce-pause-status");

campaignForm.elements.campaignId.value = `drop-${new Date().toISOString().slice(0, 10)}-01`;
setRouteSlotDefaults();
setRouteTransitionKey();
setInventoryReceiptDefaults();
setInventoryAdjustmentKey();

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = String(new FormData(authForm).get("token") || "");
  if (token.length < 32) {
    authError.textContent = "Enter the complete operations credential.";
    return;
  }
  const authEpoch = beginOpsSession(token);
  authError.textContent = "";
  try {
    await loadOrders();
    await loadReadiness({ soft: true });
    await loadRouteSlots();
    await loadInventoryLots();
    if (!state.token || state.authEpoch !== authEpoch) throw Object.assign(new Error("operator_unauthorized"), { userMessage: "The operations credential was not accepted." });
    authForm.reset();
    auth.hidden = true;
    dashboard.hidden = false;
    document.getElementById("ops-lock").hidden = false;
    setConnection(true);
    resetInactivityTimer();
  } catch (error) {
    if (state.authEpoch === authEpoch) {
      invalidateOpsSession();
      authError.textContent = error.userMessage || "The route desk could not be unlocked.";
    }
  }
});

document.getElementById("ops-lock").addEventListener("click", lockDesk);
document.getElementById("ops-refresh").addEventListener("click", refreshDesk);
document.getElementById("ops-filter").addEventListener("change", () => loadOrders());
document.getElementById("ops-load-more").addEventListener("click", () => loadOrders({ append: true }));
document.getElementById("ops-notification-failures").addEventListener("click", retryNotification);
document.getElementById("ops-notification-failures").addEventListener("submit", resolveNotification);
document.getElementById("ops-payment-event-recoveries").addEventListener("click", retryPaymentEvent);
document.getElementById("ops-checkout-recoveries").addEventListener("click", retryCheckoutRecovery);
document.getElementById("ops-provider-probe").addEventListener("click", runProviderProbe);
commercePauseForm.addEventListener("submit", pauseCommerce);
routeSlotForm.addEventListener("submit", handleRouteSlotCreate);
routeTransitionForm.addEventListener("submit", handleRouteSlotTransition);
routeTransitionForm.elements.slotId.addEventListener("change", syncRouteTransitionActions);
routeTransitionForm.elements.action.addEventListener("change", syncRouteTransitionActionCopy);
inventoryReceiveForm.addEventListener("submit", handleInventoryReceipt);
inventoryReceiveForm.addEventListener("input", syncInventoryReceiptVariance);
inventoryForm.addEventListener("submit", handleInventoryAdjustment);
document.addEventListener("pointerdown", resetInactivityTimer, { passive: true });
document.addEventListener("keydown", resetInactivityTimer);
window.addEventListener("pagehide", () => {
  if (state.token) lockDesk();
  else scrubSensitiveDesk();
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted) lockDesk("Desk locked after navigation.");
});
orderList.addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-order-id]");
  if (trigger) loadOrder(trigger.dataset.orderId);
});
detailPanel.addEventListener("submit", handleTransition);
detailPanel.addEventListener("submit", handleRouteReassignment);
detailPanel.addEventListener("submit", handleInventoryDisposition);
detailPanel.addEventListener("click", handleStatusAccess);
detailPanel.addEventListener("click", handleSubscriptionAccess);
document.getElementById("ops-inventory-blockers").addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-inventory-order-id]");
  if (trigger) loadOrder(trigger.dataset.inventoryOrderId);
});
campaignForm.addEventListener("submit", handleCampaign);
document.getElementById("ops-campaign-preview").addEventListener("click", () => submitCampaign(true));

async function refreshDesk() {
  if (!state.token || state.busy) return;
  try {
    await loadReadiness({ soft: true });
    await loadRouteSlots();
    await loadInventoryLots();
    await loadOrders();
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) lockDesk("Credential expired or invalid.");
  }
}

async function loadRouteSlots() {
  if (!state.token) return;
  const payload = await opsFetch("/internal/route-slots");
  state.routeSlots = payload.slots || [];
  state.routeZones = payload.zones || [];
  const zoneSelect = routeSlotForm.elements.zoneId;
  const selected = zoneSelect.value;
  zoneSelect.innerHTML = state.routeZones.map((zone) => `<option value="${escapeAttribute(zone.id)}">${escapeHtml(zone.locality)} · ${escapeHtml(zone.postalCode)}</option>`).join("");
  if (state.routeZones.some((zone) => zone.id === selected)) zoneSelect.value = selected;
  zoneSelect.disabled = !state.routeZones.length || state.busy;
  const inactiveBookedRoutes = state.routeSlots.filter((slot) => slot.routeEligible === false && Number(slot.reservedStops) > 0).length;
  const openRosteredRoutes = state.routeSlots.filter((slot) => slot.status === "open" && slot.routeEligible === true && Number(slot.cutoffAt) > Date.now());
  const openRosteredStops = openRosteredRoutes.reduce((sum, slot) => sum + Number(slot.remainingStops || 0), 0);
  document.getElementById("ops-route-slot-summary").textContent = `${openRosteredRoutes.length} open eligible · ${openRosteredStops} stops with open cutoff · ${inactiveBookedRoutes} booked ineligible route${inactiveBookedRoutes === 1 ? "" : "s"}`;
  document.getElementById("ops-route-slot-list").innerHTML = state.routeSlots.length
    ? state.routeSlots.map((slot) => `<div><span><strong>${escapeHtml(slot.locality)} · ${escapeHtml(slot.postalCode)} · ${escapeHtml(statusLabel(slot.status))}${slot.routeEligible === false ? " · ROUTE INELIGIBLE" : ""}</strong><small>${escapeHtml(slot.assignedEmployeeRef)} · ${Number(slot.heldStops || 0)} held · ${Number(slot.confirmedStops || 0)} confirmed · ${Number(slot.reservedStops)}/${Number(slot.stopCapacity)} stops · cutoff ${escapeHtml(formatDateTime(slot.cutoffAt))}</small><small>Eligibility ${escapeHtml(slot.employeeEligibilityId || "missing")} · license ${escapeHtml(slot.retailLicenseEvidenceId || "missing")} · permit ${escapeHtml(slot.deliveryPermitEvidenceId || "missing")}</small>${slot.routeEligible === false ? `<small>Blocked: ${escapeHtml((slot.eligibilityIssues || []).map(routeEligibilityIssueLabel).join("; "))}</small>` : ""}</span><time>${escapeHtml(formatDateTime(slot.startsAt))}</time></div>`).join("")
    : '<p class="ops-note">No route slots are recorded. Checkout remains blocked.</p>';
  const transitionSelect = routeTransitionForm.elements.slotId;
  const previousTransitionSlot = transitionSelect.value;
  const actionableSlots = state.routeSlots.filter((slot) => Array.isArray(slot.availableActions) && slot.availableActions.length);
  transitionSelect.innerHTML = actionableSlots.map((slot) => `<option value="${escapeAttribute(slot.id)}">${escapeHtml(slot.locality)} · ${escapeHtml(formatDateTime(slot.startsAt))} · ${escapeHtml(statusLabel(slot.status))}</option>`).join("");
  if (actionableSlots.some((slot) => slot.id === previousTransitionSlot)) transitionSelect.value = previousTransitionSlot;
  transitionSelect.disabled = !actionableSlots.length || state.busy;
  syncRouteTransitionActions();
}

function routeEligibilityIssueLabel(issue) {
  return ({
    employee_not_in_active_roster: "driver is not in the active roster",
    zone_inactive: "delivery zone is inactive",
    zone_not_effective_at_route_start: "delivery zone is not effective at route start",
    zone_expires_before_route_end: "delivery zone expires before route end",
    retail_location_inactive: "retail location is inactive",
    retail_license_expires_before_route_end: "retail license expires before route end",
    delivery_permit_expires_before_route_end: "delivery permit expires before route end",
    exact_route_evidence_invalid: "driver, license, or permit evidence is invalid"
  })[issue] || "route eligibility check failed";
}

async function handleRouteSlotCreate(event) {
  event.preventDefault();
  routeSlotStatus.textContent = "";
  if (!routeSlotForm.checkValidity()) {
    routeSlotForm.reportValidity();
    return;
  }
  if (state.busy) return;
  const values = new FormData(routeSlotForm);
  setBusy(true);
  try {
    const result = await opsFetch("/internal/route-slots", {
      method: "POST",
      body: JSON.stringify({
        zoneId: values.get("zoneId"),
        employeeRef: values.get("employeeRef"),
        employeeEligibilityId: values.get("employeeEligibilityId"),
        retailLicenseEvidenceId: values.get("retailLicenseEvidenceId"),
        deliveryPermitEvidenceId: values.get("deliveryPermitEvidenceId"),
        startsAtLocal: values.get("startsAt"),
        endsAtLocal: values.get("endsAt"),
        cutoffAtLocal: values.get("cutoffAt"),
        timeZone: "America/Denver",
        stopCapacity: Number(values.get("stopCapacity")),
        evidenceRef: values.get("evidenceRef"),
        idempotencyKey: values.get("idempotencyKey"),
        confirmed: values.get("confirmed") === "on"
      })
    });
    routeSlotStatus.textContent = result.duplicate ? "That exact route was already open." : "Attended route opened and capacity is now authoritative.";
    routeSlotForm.elements.confirmed.checked = false;
    await loadRouteSlots();
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    routeSlotStatus.textContent = error.userMessage || "The route slot could not be opened.";
  } finally {
    setBusy(false);
  }
}

async function handleRouteSlotTransition(event) {
  event.preventDefault();
  routeTransitionStatus.className = "";
  routeTransitionStatus.textContent = "";
  if (!routeTransitionForm.checkValidity()) {
    routeTransitionForm.reportValidity();
    return;
  }
  if (state.busy) return;
  const values = new FormData(routeTransitionForm);
  const slotId = String(values.get("slotId") || "");
  setBusy(true);
  try {
    const result = await opsFetch(`/internal/route-slots/${encodeURIComponent(slotId)}/transitions`, {
      method: "POST",
      body: JSON.stringify({
        action: values.get("action"),
        reasonCode: values.get("reasonCode"),
        evidenceRef: values.get("evidenceRef"),
        idempotencyKey: values.get("idempotencyKey")
      })
    });
    routeTransitionStatus.className = "is-success";
    routeTransitionStatus.textContent = result.duplicate
      ? "That exact route transition was already recorded."
      : `Route ${statusLabel(result.status).toLowerCase()} with immutable evidence.`;
    routeTransitionForm.elements.confirmed.checked = false;
    if (!result.duplicate) {
      routeTransitionForm.elements.evidenceRef.value = "";
      setRouteTransitionKey();
    }
    await loadRouteSlots();
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    routeTransitionStatus.className = "is-error";
    routeTransitionStatus.textContent = error.userMessage || "The route transition could not be recorded. The same transition key is preserved for a safe retry.";
  } finally {
    setBusy(false);
  }
}

function syncRouteTransitionActions() {
  const slot = state.routeSlots.find((candidate) => candidate.id === routeTransitionForm.elements.slotId.value);
  const actionSelect = routeTransitionForm.elements.action;
  const previousAction = actionSelect.value;
  const actions = Array.isArray(slot?.availableActions) ? slot.availableActions : [];
  actionSelect.innerHTML = actions.map((action) => `<option value="${escapeAttribute(action)}">${escapeHtml(statusLabel(action))}</option>`).join("");
  if (actions.includes(previousAction)) actionSelect.value = previousAction;
  actionSelect.disabled = !actions.length || state.busy;
  routeTransitionForm.querySelector('button[type="submit"]').disabled = !actions.length || state.busy;
  syncRouteTransitionActionCopy();
}

function syncRouteTransitionActionCopy() {
  const action = routeTransitionForm.elements.action.value;
  if (action === "cancel" && routeTransitionForm.elements.reasonCode.value === "booking-cutoff") {
    routeTransitionForm.elements.reasonCode.value = "route-cancelled";
  } else if (action === "close" && routeTransitionForm.elements.reasonCode.value === "route-cancelled") {
    routeTransitionForm.elements.reasonCode.value = "booking-cutoff";
  }
}

async function loadInventoryLots() {
  if (!state.token) return;
  const payload = await opsFetch("/internal/inventory/lots?include_empty=true");
  state.inventorySkus = payload.skus || [];
  state.inventoryLots = payload.lots || [];
  const skuSelect = inventoryReceiveForm.elements.sku;
  const selectedSku = skuSelect.value;
  skuSelect.innerHTML = '<option value="">Choose an approved SKU…</option>' + state.inventorySkus.map((item) => `<option value="${escapeAttribute(item.sku)}">${escapeHtml(item.displayName)} · ${escapeHtml(item.distributorSku)}</option>`).join("");
  if (state.inventorySkus.some((item) => item.sku === selectedSku)) skuSelect.value = selectedSku;
  skuSelect.disabled = !state.inventorySkus.length || state.busy;
  const lotSelect = inventoryForm.elements.lotId;
  const selected = lotSelect.value;
  lotSelect.innerHTML = state.inventoryLots.map((lot) => `<option value="${escapeAttribute(lot.id)}">${escapeHtml(lot.displayName)} · ${escapeHtml(lot.lotCode)} · ${Number(lot.quantityAvailable)} available${lot.receiptVerified ? "" : " · UNRECEIPTED"}</option>`).join("");
  if (state.inventoryLots.some((lot) => lot.id === selected)) lotSelect.value = selected;
  lotSelect.disabled = !state.inventoryLots.length || state.busy;
  const receiptBackedAvailable = state.inventoryLots.reduce((sum, lot) => sum + (lot.receiptVerified ? Number(lot.quantityAvailable || 0) : 0), 0);
  const unreceiptedLots = state.inventoryLots.filter((lot) => !lot.receiptVerified);
  const custodyBlockers = payload.custodyBlockers || [];
  document.getElementById("ops-inventory-summary").textContent = `${receiptBackedAvailable} receipt-backed available · ${unreceiptedLots.length} unreceipted warning${unreceiptedLots.length === 1 ? "" : "s"} · ${custodyBlockers.length} custody blocker${custodyBlockers.length === 1 ? "" : "s"}`;
  document.getElementById("ops-inventory-blockers").innerHTML = custodyBlockers.length ? custodyBlockers.map((blocker) => `
    <article class="is-blocking">
      <div><strong>${blocker.kind === "stale_quarantine" ? "Stale quarantine" : "Terminal allocation unresolved"}</strong><span>${escapeHtml(blocker.orderReference)} · lot ${escapeHtml(blocker.lotId)} · ${Number(blocker.quantity)} unit${Number(blocker.quantity) === 1 ? "" : "s"}</span><time>Open since ${escapeHtml(formatDateTime(blocker.openedAt))}</time><small>${escapeHtml(statusLabel(blocker.orderStatus))} order · ${escapeHtml(statusLabel(blocker.deliveryStatus))} delivery</small></div>
      <button class="text-button" type="button" data-inventory-order-id="${escapeAttribute(blocker.orderId)}">Open order</button>
    </article>
  `).join("") : "";
  document.getElementById("ops-inventory-list").innerHTML = state.inventoryLots.length
    ? state.inventoryLots.map((lot) => {
      const receiptStatus = lot.receiptVerified
        ? `<small class="ops-receipt-proof">Receipt verified · Invoice ${escapeHtml(lot.supplierInvoiceRef)} · Evidence ${escapeHtml(lot.receiptEvidenceRef || "missing")}</small>`
        : '<small class="ops-receipt-warning">Warning: unreceipted lot · excluded from saleable inventory until reconciled</small>';
      return `<div class="${lot.receiptVerified ? "is-receipted" : "is-unreceipted"}"><span><strong>${escapeHtml(lot.displayName)}</strong><small>SKU ${escapeHtml(lot.sku)} · Lot ${escapeHtml(lot.lotCode)} · ${Number(lot.quantityAvailable)}/${Number(lot.quantityReceived)} available · ${Number(lot.activeReservations)} active reservation${Number(lot.activeReservations) === 1 ? "" : "s"}</small>${receiptStatus}</span><time>${lot.receivedAt ? `Received ${escapeHtml(formatDateTime(lot.receivedAt))} · ` : ""}${lot.expiresAt ? `Expires ${escapeHtml(formatDateTime(lot.expiresAt))}` : "No expiry recorded"}</time></div>`;
    }).join("")
    : '<p class="ops-note">No inventory lots are recorded. Checkout remains blocked.</p>';
}

async function handleInventoryReceipt(event) {
  event.preventDefault();
  inventoryReceiveStatus.className = "";
  inventoryReceiveStatus.textContent = "";
  syncInventoryReceiptVariance();
  if (!inventoryReceiveForm.checkValidity()) {
    inventoryReceiveForm.reportValidity();
    return;
  }
  if (state.busy) return;
  const values = new FormData(inventoryReceiveForm);
  setBusy(true);
  try {
    const result = await opsFetch("/internal/inventory/lots", {
      method: "POST",
      body: JSON.stringify({
        sku: values.get("sku"),
        lotCode: values.get("lotCode"),
        supplierInvoiceRef: values.get("supplierInvoiceRef"),
        evidenceRef: values.get("evidenceRef"),
        quantityInvoiced: Number(values.get("quantityInvoiced")),
        quantityCounted: Number(values.get("quantityCounted")),
        quantityAccepted: Number(values.get("quantityAccepted")),
        quantityRejected: Number(values.get("quantityRejected")),
        varianceReason: values.get("varianceReason") || null,
        idempotencyKey: values.get("idempotencyKey"),
        receivedAt: new Date(values.get("receivedAt")).getTime(),
        expiresAt: new Date(values.get("expiresAt")).getTime()
      })
    });
    inventoryReceiveStatus.className = "is-success";
    inventoryReceiveStatus.textContent = result.duplicate
      ? "That exact receipt was already recorded. Its receipt key and values remain unchanged."
      : "Invoice-backed receipt recorded. Accepted units are now available.";
    inventoryReceiveForm.elements.confirmed.checked = false;
    if (!result.duplicate) {
      inventoryReceiveForm.reset();
      setInventoryReceiptDefaults();
    }
    await loadInventoryLots();
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    inventoryReceiveStatus.className = "is-error";
    inventoryReceiveStatus.textContent = error.userMessage || "The inventory receipt could not be recorded. The same receipt key and timestamps are preserved for a safe retry.";
  } finally {
    setBusy(false);
  }
}

function syncInventoryReceiptVariance() {
  const invoiced = Number(inventoryReceiveForm.elements.quantityInvoiced.value);
  const counted = Number(inventoryReceiveForm.elements.quantityCounted.value);
  const accepted = Number(inventoryReceiveForm.elements.quantityAccepted.value);
  const rejected = Number(inventoryReceiveForm.elements.quantityRejected.value);
  const countedInput = inventoryReceiveForm.elements.quantityCounted;
  const varianceInput = inventoryReceiveForm.elements.varianceReason;
  const arithmeticMatches = Number.isFinite(counted) && Number.isFinite(accepted) && Number.isFinite(rejected) && counted === accepted + rejected;
  const needsReason = Number.isFinite(invoiced) && Number.isFinite(counted) && Number.isFinite(rejected) && (invoiced !== counted || rejected > 0);
  countedInput.setCustomValidity(arithmeticMatches ? "" : "Physically counted units must equal accepted plus rejected units.");
  varianceInput.required = needsReason;
  varianceInput.disabled = state.busy || !needsReason;
  if (!needsReason) varianceInput.value = "";
  document.getElementById("ops-inventory-receive-variance").textContent = needsReason
    ? "Variance detected. Explain the invoice difference or rejected units before receiving this lot."
    : "Counts match. No variance explanation is needed.";
}

function setInventoryReceiptDefaults() {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14);
  inventoryReceiveForm.elements.receivedAt.value = toLocalInput(new Date());
  inventoryReceiveForm.elements.expiresAt.value = "";
  inventoryReceiveForm.elements.idempotencyKey.value = `lot-receipt-${stamp}-${crypto.randomUUID().slice(0, 8)}`;
  syncInventoryReceiptVariance();
}

async function handleInventoryAdjustment(event) {
  event.preventDefault();
  inventoryStatus.className = "";
  inventoryStatus.textContent = "";
  if (!inventoryForm.checkValidity()) {
    inventoryForm.reportValidity();
    return;
  }
  if (state.busy) return;
  const values = new FormData(inventoryForm);
  const lotId = String(values.get("lotId") || "");
  setBusy(true);
  try {
    const result = await opsFetch(`/internal/inventory/lots/${encodeURIComponent(lotId)}/adjustments`, {
      method: "POST",
      body: JSON.stringify({
        kind: values.get("kind"),
        quantity: Number(values.get("quantity")),
        reasonCode: values.get("reasonCode"),
        evidenceRef: values.get("evidenceRef"),
        idempotencyKey: values.get("idempotencyKey")
      })
    });
    inventoryStatus.className = "is-success";
    inventoryStatus.textContent = result.duplicate ? "That exact adjustment was already recorded." : "The immutable lot adjustment was recorded.";
    inventoryForm.elements.confirmed.checked = false;
    if (!result.duplicate) setInventoryAdjustmentKey();
    await loadInventoryLots();
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    inventoryStatus.className = "is-error";
    inventoryStatus.textContent = error.userMessage || "The inventory adjustment could not be recorded.";
  } finally {
    setBusy(false);
  }
}

function setInventoryAdjustmentKey() {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14);
  const suffix = crypto.randomUUID().slice(0, 8);
  inventoryForm.elements.idempotencyKey.value = `lot-adjustment-${stamp}-${suffix}`;
}

function setRouteSlotDefaults() {
  const start = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000);
  const cutoff = new Date(start.getTime() - 24 * 60 * 60 * 1000);
  const routeDate = toMountainInput(start).slice(0, 10);
  const cutoffDate = toMountainInput(cutoff).slice(0, 10);
  routeSlotForm.elements.startsAt.value = `${routeDate}T17:00`;
  routeSlotForm.elements.endsAt.value = `${routeDate}T20:00`;
  routeSlotForm.elements.cutoffAt.value = `${cutoffDate}T17:00`;
  routeSlotForm.elements.idempotencyKey.value = `boulder-route-${routeDate}-17-00-mt`;
}

function setRouteTransitionKey() {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14);
  routeTransitionForm.elements.idempotencyKey.value = `route-transition-${stamp}-${crypto.randomUUID().slice(0, 8)}`;
}

async function loadReadiness({ soft = false } = {}) {
  if (!state.token) return;
  try {
    state.readiness = await opsFetch("/internal/readiness");
    renderReadiness();
  } catch (error) {
    if (isStaleOpsSession(error)) throw error;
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
    if (isStaleOpsSession(error)) throw error;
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
    document.getElementById("ops-paid-exception-checkouts").innerHTML = "";
    document.getElementById("ops-provider-probe-detail").textContent = "No current read-only probe result.";
    document.getElementById("ops-commerce-pause-state").textContent = "Latch unavailable";
    document.getElementById("ops-commerce-pause").disabled = true;
    return;
  }
  const commercePaused = summary.commercePaused === true;
  document.getElementById("ops-commerce-pause-state").textContent = commercePaused ? "Checkout paused" : "Checkout permitted";
  document.getElementById("ops-commerce-pause").disabled = commercePaused || state.busy;
  commercePauseForm.classList.toggle("is-paused", commercePaused);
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
  const providerProbe = state.readiness?.providerProbe;
  document.getElementById("ops-provider-probe-detail").textContent = providerProbe?.ready
    ? `Configuration and a Stripe-signed delivery are verified until ${formatDateTime(providerProbe.validUntil)}.`
    : `Status: ${statusLabel(providerProbe?.status || "missing")}. Checkout remains blocked until this check passes.`;
  const mediaExceptions = state.readiness?.productMediaExceptions || [];
  document.getElementById("ops-product-media").innerHTML = mediaExceptions.length ? `
    <div class="ops-panel-heading"><h2>Product-photo authorization</h2><span>SKU-specific launch blockers</span></div>
    <div class="ops-failure-list">${mediaExceptions.map((item) => `
      <article class="is-blocking"><div><strong>${escapeHtml(item.displayName)}</strong><span>${escapeHtml(item.sku)} · ${escapeHtml(statusLabel(item.status))}</span><time>${item.reviewExpiresAt ? `Review expires ${escapeHtml(formatDateTime(item.reviewExpiresAt))}` : "No review expiration recorded"}</time><small>${item.evidenceRef ? `Evidence: ${escapeHtml(item.evidenceRef)}` : "Add a dated evidence reference that identifies the exact authorized asset."}</small></div><em class="ops-manual-review">Deactivate or renew</em></article>
    `).join("")}</div>
  ` : "";
  const failures = state.readiness?.notificationFailures || [];
  document.getElementById("ops-notification-failures").innerHTML = failures.length ? `
    <div class="ops-panel-heading"><div><h2>Unresolved notification incidents</h2><span>Durable after encrypted outbox cleanup</span></div><span>Provider acceptance or evidenced close required</span></div>
    <div class="ops-failure-list">${failures.map((failure) => `
      <article class="is-blocking"><div><strong>${escapeHtml(statusLabel(failure.kind))}</strong><span>${escapeHtml(statusLabel(failure.queue))} · ${Number(failure.attempts)} attempts · ${escapeHtml(statusLabel(failure.errorCode))}</span><time>Queued ${escapeHtml(formatDateTime(failure.createdAt))} · terminal ${escapeHtml(formatDateTime(failure.terminalAt))}</time><small>Outbox ${escapeHtml(failure.id)}${failure.outboxPresent ? " is retained." : " was pruned; the non-PII incident remains."}</small></div><div class="ops-notification-actions">${failure.retryAvailable ? `<button class="button button--cream" type="button" data-retry-notification="${escapeAttribute(failure.id)}" data-notification-queue="${escapeAttribute(failure.queue)}">Retry delivery</button>` : '<em class="ops-manual-review">Retry unavailable</em>'}<details><summary>Resolve with evidence</summary><form data-resolve-notification="${escapeAttribute(failure.id)}" data-notification-queue="${escapeAttribute(failure.queue)}"><label class="field"><span>Resolution reason</span><select name="reason" required><option value="">Choose reason</option><option value="customer_contact_confirmed">Customer contact confirmed</option><option value="delivery_not_required">Delivery no longer required</option><option value="duplicate_notification">Duplicate notification</option><option value="provider_reconciled_out_of_band">Provider reconciled out of band</option><option value="approved_operational_exception">Approved operational exception</option></select></label><label class="field"><span>Non-secret evidence reference</span><input name="evidenceRef" minlength="8" maxlength="180" pattern="(?:INC|TICKET|CASE|RUNBOOK|PROVIDER-EVENT|OPS-LOG)-[A-Za-z0-9._/#-]{4,160}" placeholder="INC-2026-1042" autocomplete="off" required /></label><label class="check-row check-row--dark"><input name="confirmed" type="checkbox" required /><span>I verified the external evidence. This closes the incident and disables further retry.</span></label><button class="button button--danger" type="submit">Record durable resolution</button></form></details></div></article>
    `).join("")}</div>
  ` : "";
  const paymentRecoveries = state.readiness?.paymentEventRecoveries || [];
  const paymentRecoveryTotal = Number(state.readiness?.paymentEventRecoveryTotal ?? paymentRecoveries.length);
  document.getElementById("ops-payment-event-recoveries").innerHTML = paymentRecoveries.length ? `
    <div class="ops-panel-heading"><h2>Payment-event recovery</h2><span>${paymentRecoveryTotal} unresolved${state.readiness?.paymentEventRecoveriesTruncated ? ` · showing first ${paymentRecoveries.length}` : ""}</span></div>
    <div class="ops-failure-list">${paymentRecoveries.map((recovery) => `
      <article class="${Number(recovery.attempts) >= 24 ? "is-blocking" : "is-retrying"}"><div><strong>${escapeHtml(recovery.eventType)}</strong><span>${escapeHtml(statusLabel(recovery.status))} · ${Number(recovery.attempts)} attempt${Number(recovery.attempts) === 1 ? "" : "s"}${recovery.errorCode ? ` · ${escapeHtml(statusLabel(recovery.errorCode))}` : ""}</span><time>Stripe event: <code>${escapeHtml(recovery.eventId)}</code> · object <code>${escapeHtml(recovery.objectRef)}</code></time><small>${recovery.replayAvailable ? "A signature-verified encrypted payload is available for audited replay." : "No durable payload is available; reconcile this legacy event in Stripe."}</small></div>${recovery.replayAvailable ? `<button class="button button--cream" type="button" data-retry-payment-event="${escapeAttribute(recovery.eventId)}">Replay verified event</button>` : '<em class="ops-manual-review">Manual lookup only</em>'}</article>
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
  const paidExceptionCheckouts = state.readiness?.paidExceptionCheckouts || [];
  document.getElementById("ops-paid-exception-checkouts").innerHTML = paidExceptionCheckouts.length ? `
    <div class="ops-panel-heading"><h2>Unmaterialized paid exceptions</h2><span>Stripe-authoritative · no local order</span></div>
    <div class="ops-failure-list">${paidExceptionCheckouts.map((exception) => `
      <article class="${exception.blocking ? "is-blocking" : "is-retrying"}"><div>
        <strong>${escapeHtml(exception.reference)} · ${escapeHtml(statusLabel(exception.resolutionState))}</strong>
        <span>${escapeHtml(statusLabel(exception.financialStatus))} · ${exception.amountTotal == null ? "Provider amount unavailable" : `${escapeHtml(String(exception.currency || "").toUpperCase())} ${escapeHtml(formatMoney(exception.amountTotal, exception.currency || "usd"))}`} · refunded ${exception.amountTotal == null ? escapeHtml(String(exception.refundedAmount)) : escapeHtml(formatMoney(exception.refundedAmount, exception.currency || "usd"))}</span>
        <time>Provider refs: Checkout <code>${escapeHtml(exception.checkoutId)}</code> · PaymentIntent <code>${escapeHtml(exception.providerPaymentRef || "missing")}</code>${exception.providerChargeRef ? ` · Charge <code>${escapeHtml(exception.providerChargeRef)}</code>` : ""}${exception.providerDisputeRef ? ` · Dispute <code>${escapeHtml(exception.providerDisputeRef)}</code>` : ""}</time>
        <small>${escapeHtml(exception.action)} Inventory claims: ${Number(exception.inventoryClaimsHeld)} held / ${Number(exception.inventoryClaimsReleased)} released; route claims: ${Number(exception.routeClaimsHeld)} held / ${Number(exception.routeClaimsReleased)} released; ${Number(exception.financialEventCount)} immutable financial event${Number(exception.financialEventCount) === 1 ? "" : "s"}.</small>
      </div><em class="ops-manual-review">${exception.blocking ? "Action required" : "Evidence retained"}</em></article>
    `).join("")}</div>
  ` : "";
}

async function pauseCommerce(event) {
  event.preventDefault();
  if (!state.token || state.busy || state.readiness?.summary?.commercePaused) return;
  if (!commercePauseForm.reportValidity()) return;
  const formData = new FormData(commercePauseForm);
  setBusy(true);
  commercePauseStatus.textContent = "Recording the emergency stop…";
  try {
    const result = await opsFetch("/internal/commerce/pause", {
      method: "POST",
      body: JSON.stringify({
        reason: formData.get("reason"),
        evidenceRef: formData.get("evidenceRef"),
        confirmed: formData.get("confirmed") === "on",
        confirmation: "PAUSE NEW CHECKOUT"
      })
    });
    commercePauseForm.reset();
    commercePauseStatus.textContent = result.duplicate
      ? "New checkout was already paused. No duplicate audit event was created."
      : "New checkout is paused. Existing paid orders and fulfillment remain available.";
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    commercePauseStatus.textContent = error.userMessage || "Checkout could not be paused. Use the deployment emergency switch now.";
  } finally {
    setBusy(false);
  }
}

async function runProviderProbe() {
  if (!state.token || state.busy) return;
  setBusy(true);
  providerProbeStatus.className = "ops-inline-status";
  providerProbeStatus.textContent = "Reading the configured Stripe webhook endpoint…";
  try {
    const result = await opsFetch("/internal/provider-probes/stripe-webhook", {
      method: "POST",
      body: JSON.stringify({ confirmed: true })
    });
    const awaitingSignedEvent = result.probe?.status === "awaiting_signed_event";
    providerProbeStatus.className = `ops-inline-status ${result.probe?.ready ? "is-success" : awaitingSignedEvent ? "" : "is-error"}`;
    providerProbeStatus.textContent = result.probe?.ready
      ? `Stripe webhook configuration passed. The result is valid until ${formatDateTime(result.probe.validUntil)}.`
      : awaitingSignedEvent
        ? "The endpoint configuration matches. Now send a test event from Stripe Workbench; checkout stays blocked until its current-secret signature arrives."
      : `Stripe webhook configuration failed: ${(result.probe?.details?.issues || ["unknown mismatch"]).map(statusLabel).join(", ")}.`;
    state.busy = false;
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    providerProbeStatus.className = "ops-inline-status is-error";
    providerProbeStatus.textContent = error.userMessage || "The Stripe webhook probe could not be completed.";
  } finally {
    setBusy(false);
  }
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
    if (isStaleOpsSession(error)) return;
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
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    notificationStatus.className = "ops-inline-status is-error";
    notificationStatus.textContent = error.userMessage || "The notification could not be queued for retry.";
  } finally {
    setBusy(false);
  }
}

async function resolveNotification(event) {
  const form = event.target.closest("[data-resolve-notification]");
  if (!form) return;
  event.preventDefault();
  if (state.busy || !form.reportValidity()) return;
  const formData = new FormData(form);
  setBusy(true);
  notificationStatus.className = "ops-inline-status";
  notificationStatus.textContent = "Recording immutable resolution evidence…";
  try {
    const result = await opsFetch(`/internal/notifications/${encodeURIComponent(form.dataset.notificationQueue)}/${encodeURIComponent(form.dataset.resolveNotification)}/resolve`, {
      method: "POST",
      body: JSON.stringify({
        reason: formData.get("reason"),
        evidenceRef: formData.get("evidenceRef"),
        confirmed: formData.get("confirmed") === "on",
        confirmation: "RESOLVE NOTIFICATION"
      })
    });
    notificationStatus.className = "ops-inline-status is-success";
    notificationStatus.textContent = result.duplicate
      ? "This incident already had durable resolution evidence."
      : "The incident is closed with non-secret immutable evidence.";
    await loadReadiness({ soft: true });
  } catch (error) {
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    notificationStatus.className = "ops-inline-status is-error";
    notificationStatus.textContent = error.userMessage || "The incident could not be resolved.";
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
    if (isStaleOpsSession(error)) return;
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
  providerProbeStatus.className = "ops-inline-status";
  providerProbeStatus.textContent = "";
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
    if (isStaleOpsSession(error)) return;
    if (error.status === 401) return lockDesk("Credential expired or invalid.");
    campaignStatus.className = "is-error";
    campaignStatus.textContent = error.userMessage || "The drop could not be queued.";
  } finally {
    setBusy(false);
  }
}

async function loadOrder(orderId) {
  const restoreQueueFocus = orderList.contains(document.activeElement);
  state.selectedOrderId = orderId;
  renderOrders();
  if (restoreQueueFocus) {
    const replacement = [...orderList.querySelectorAll("[data-order-id]")]
      .find((button) => button.dataset.orderId === orderId);
    replacement?.focus({ preventScroll: true });
  }
  detailPanel.innerHTML = '<div class="ops-loading">Decrypting the selected order...</div>';
  try {
    const order = await opsFetch(`/internal/orders/${encodeURIComponent(orderId)}`);
    renderDetail(order);
  } catch (error) {
    if (isStaleOpsSession(error)) return;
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
    ${renderInventoryCustody(order)}
    ${renderStatusAccessActions(order)}
    ${renderSubscriptionAccessActions(order)}
    ${renderRouteReassignment(order)}
    ${renderActions(order)}
    <div class="ops-history"><h3>Audit trail</h3>${order.events.map((event) => `<div><span>${escapeHtml(statusLabel(event.action))}<small>Actor: ${escapeHtml(statusLabel(event.actorRef))}${event.metadata?.assignedEmployeeRef ? ` · Assigned: ${escapeHtml(event.metadata.assignedEmployeeRef)}` : ""}${event.metadata?.fromSlotId && event.metadata?.toSlotId ? ` · ${escapeHtml(event.metadata.fromSlotId)} → ${escapeHtml(event.metadata.toSlotId)}` : ""}${event.metadata?.evidenceRef ? ` · Evidence: ${escapeHtml(event.metadata.evidenceRef)}` : ""}</small></span><time>${escapeHtml(formatDateTime(event.occurredAt))}</time></div>`).join("") || "<p>No events recorded.</p>"}</div>
  `;
}

function renderInventoryCustody(order) {
  const terminal = ["paid_exception", "cancelled", "refunded", "disputed"].includes(order.status);
  const movements = order.inventoryCustody || [];
  return `<section class="ops-action" data-inventory-panel>
    <h3>Inventory custody</h3>
    <p>Refunds do not restock product. Record every terminal lot outcome; any physical return must enter quarantine before inspected restock.</p>
    ${movements.length ? `<div class="ops-history">${movements.map((movement) => `<div><span>${Number(movement.quantity)} × ${escapeHtml(movement.lotId)}<small>${escapeHtml(statusLabel(movement.fromBucket))} → ${escapeHtml(statusLabel(movement.toBucket))} · ${escapeHtml(movement.reasonCode)} · ${escapeHtml(movement.evidenceRef)}</small></span><time>${escapeHtml(formatDateTime(movement.occurredAt))}</time></div>`).join("")}</div>` : '<p class="ops-note">No custody movement recorded for this order.</p>'}
    ${terminal ? `<form data-inventory-disposition data-order-id-value="${escapeAttribute(order.id)}">
      <input name="idempotencyKey" type="hidden" value="${escapeAttribute(`inventory-${order.id}-${Date.now()}`.toLowerCase())}" />
      <div class="ops-action__fields">
        <label class="field"><span>Lot</span><select name="lotId" required>${order.items.map((item) => `<option value="${escapeAttribute(item.lot_id)}">${escapeHtml(item.product_name)} · ${escapeHtml(item.lot_id)} · ${Number(item.quantity)} units</option>`).join("")}</select></label>
        <label class="field"><span>Quantity</span><input name="quantity" type="number" min="1" max="100" step="1" value="1" required /></label>
        <label class="field"><span>From custody</span><select name="fromBucket" required><option value="allocated">Allocated route stock</option><option value="customer">Customer return</option><option value="quarantine">Quarantine</option></select></label>
        <label class="field"><span>Outcome</span><select name="toBucket" required><option value="quarantine">Quarantine intake</option><option value="available">Inspected restock</option><option value="damaged">Damaged</option><option value="destroyed">Destroyed</option><option value="returned_supplier">Returned to supplier</option><option value="not_recovered">Not recovered</option></select></label>
        <label class="field"><span>Reason code</span><input name="reasonCode" value="terminal-order-review" minlength="3" maxlength="80" pattern="[A-Za-z0-9][A-Za-z0-9._:-]{2,79}" required /></label>
        <label class="field"><span>Evidence reference</span><input name="evidenceRef" minlength="8" maxlength="200" placeholder="inspection-2026-..." required /></label>
      </div>
      <label class="check-row check-row--light"><input name="confirmed" type="checkbox" required /><span>I inspected the lot and this custody record is accurate.</span></label>
      <button class="button button--ink" type="submit">Record immutable custody event</button><p class="form-error" role="alert"></p>
    </form>` : '<p class="ops-note">Custody disposition opens only after the order reaches a terminal financial state.</p>'}
  </section>`;
}

async function handleInventoryDisposition(event) {
  const form = event.target.closest("form[data-inventory-disposition]");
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
  const orderId = form.dataset.orderIdValue;
  setBusy(true);
  try {
    await opsFetch(`/internal/orders/${encodeURIComponent(orderId)}/inventory-dispositions`, {
      method: "POST",
      body: JSON.stringify({
        lotId: values.get("lotId"),
        quantity: Number(values.get("quantity")),
        fromBucket: values.get("fromBucket"),
        toBucket: values.get("toBucket"),
        reasonCode: values.get("reasonCode"),
        evidenceRef: values.get("evidenceRef"),
        idempotencyKey: values.get("idempotencyKey")
      })
    });
    await loadOrdersAfterMutation(orderId);
    await loadReadiness({ soft: true });
  } catch (requestError) {
    if (isStaleOpsSession(requestError)) return;
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    error.textContent = requestError.userMessage || "The custody event was not recorded.";
  } finally {
    setBusy(false);
  }
}

function renderStatusAccessActions(order) {
  return `<div class="ops-action" data-status-access-panel>
    <h3>Secure customer status link</h3>
    <p>Reissuing queues a fresh 90-day link. Earlier email links remain usable until the provider accepts the replacement message, then they are revoked atomically. Revoking all access also signs out any browser status link.</p>
    <div class="ops-row"><button class="button button--ink" type="button" data-status-access="reissue" data-order-id-value="${escapeAttribute(order.id)}">Reissue email link</button><button class="button button--ghost" type="button" data-status-access="revoke" data-order-id-value="${escapeAttribute(order.id)}">Revoke all links</button></div>
    <p class="form-error" role="status" aria-live="polite"></p>
  </div>`;
}

function renderSubscriptionAccessActions(order) {
  const subscription = order.subscription;
  if (!subscription) return "";
  const lifecycle = `${statusLabel(subscription.status)} · ${statusLabel(subscription.accessState)}`;
  const timing = subscription.revokedAt
    ? `Revoked ${formatDateTime(subscription.revokedAt)}`
    : `Current window ends ${formatDateTime(subscription.expiresAt)}`;
  return `<div class="ops-action" data-subscription-access-panel>
    <h3>Secure subscription-management link</h3>
    <p>${escapeHtml(lifecycle)} · ${escapeHtml(timing)}. Reissuing sends a fresh 400-day link without displaying it here. The current link remains unchanged until the email provider accepts the replacement; then the token hash and window swap atomically.</p>
    ${subscription.reissuePending ? `<p class="ops-note">A replacement delivery is ${escapeHtml(statusLabel(subscription.reissueDeliveryStatus || "pending"))}. Reissue again to reuse that same delivery and provider idempotency key.</p>` : ""}
    <div class="ops-row">
      ${subscription.reissueAllowed ? `<button class="button button--ink" type="button" data-subscription-access="reissue" data-subscription-id-value="${escapeAttribute(subscription.id)}">${subscription.reissuePending ? "Retry pending link" : "Reissue management link"}</button>` : '<em class="ops-manual-review">Reissue unavailable after cancellation or end</em>'}
      <button class="button button--ghost" type="button" data-subscription-access="revoke" data-subscription-id-value="${escapeAttribute(subscription.id)}">Revoke management access</button>
    </div>
    <p class="form-error" role="status" aria-live="polite"></p>
  </div>`;
}

function renderRouteReassignment(order) {
  const delivery = order.delivery;
  if (!["pending", "scheduled"].includes(delivery.status) || !order.route?.slotId) return "";
  const targets = (order.availableRouteSlots || []).filter((slot) => slot.id !== order.route.slotId);
  if (!targets.length) {
    return `<div class="ops-action ops-action--warning" data-route-reassignment-panel><h3>Move a paid route reservation</h3><p>No compatible future Boulder route currently has capacity. Open an evidenced replacement route before moving this paid delivery; do not alter payment or inventory records.</p></div>`;
  }
  const occurredAt = Date.now();
  return `<form class="ops-action" data-route-reassignment data-delivery-id="${escapeAttribute(delivery.id)}">
    <h3>Move paid route reservation</h3>
    <p>Use only when the booked route is unavailable before dispatch, including a route window missed without dispatch. The original slot, reservation history, payment, and inventory records remain preserved.</p>
    <input name="idempotencyKey" type="hidden" value="${escapeAttribute(`route-move-${delivery.id}-${occurredAt}`.toLowerCase())}" />
    <input name="occurredAt" type="hidden" value="${occurredAt}" />
    <div class="ops-action__fields">
      <label class="field"><span>Compatible Boulder route</span><select name="toSlotId" required>${targets.map((slot) => `<option value="${escapeAttribute(slot.id)}">${escapeHtml(formatDateTime(slot.startsAt))} · ${escapeHtml(slot.assignedEmployeeRef)} · ${Number(slot.remainingStops)} stop${Number(slot.remainingStops) === 1 ? "" : "s"} left</option>`).join("")}</select></label>
      <label class="field"><span>Reason code</span><input name="reasonCode" value="driver-unavailable" minlength="3" maxlength="80" pattern="[A-Za-z0-9][A-Za-z0-9._:-]{2,79}" required /></label>
      <label class="field"><span>Evidence reference</span><input name="evidenceRef" minlength="8" maxlength="200" placeholder="callout-record-2026-..." required /></label>
      ${delivery.status === "scheduled" ? '<label class="field"><span>Replacement non-event review evidence</span><input name="nonEventEvidenceRef" minlength="8" maxlength="200" placeholder="address-classification-2026-..." required /></label>' : ""}
    </div>
    ${delivery.status === "scheduled" ? '<label class="check-row check-row--light"><input name="nonEventConfirmed" type="checkbox" required /><span>I re-reviewed the verified destination and confirmed it is not an event for the replacement route.</span></label>' : ""}
    <label class="check-row check-row--light"><input name="confirmed" type="checkbox" required /><span>I reviewed the route evidence and confirmed this paid delivery has not been dispatched.</span></label>
    <button class="button button--ink" type="submit">Move confirmed reservation</button><p class="form-error" role="alert"></p>
  </form>`;
}

async function handleRouteReassignment(event) {
  const form = event.target.closest("form[data-route-reassignment]");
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
  setBusy(true);
  try {
    await opsFetch(`/internal/deliveries/${encodeURIComponent(form.dataset.deliveryId)}/route-reassignments`, {
      method: "POST",
      body: JSON.stringify({
        toSlotId: values.get("toSlotId"),
        reasonCode: values.get("reasonCode"),
        evidenceRef: values.get("evidenceRef"),
        idempotencyKey: values.get("idempotencyKey"),
        occurredAt: Number(values.get("occurredAt")),
        nonEventConfirmed: values.get("nonEventConfirmed") === "on",
        nonEventEvidenceRef: values.get("nonEventEvidenceRef"),
        confirmed: values.get("confirmed") === "on"
      })
    });
    await loadOrdersAfterMutation(state.selectedOrderId);
    await loadRouteSlots();
    await loadReadiness({ soft: true });
  } catch (requestError) {
    if (isStaleOpsSession(requestError)) return;
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    error.textContent = requestError.userMessage || "The paid route reservation was not moved.";
  } finally {
    setBusy(false);
  }
}

function renderActions(order) {
  const delivery = order.delivery;
  if (["pending", "failed"].includes(delivery.status)) {
    const isReschedule = delivery.status === "failed";
    if (!isReschedule && !order.route?.slotId) {
      return `<div class="ops-action ops-action--warning"><h3>Capacity allocation required</h3><p>This order has no authoritative route claim and cannot be scheduled. Reconcile it as a paid exception; monthly renewals remain disabled until pre-charge route allocation exists.</p></div>`;
    }
    const slotOptions = (order.availableRouteSlots || []).map((slot) => `<option value="${escapeAttribute(slot.id)}">${escapeHtml(formatDateTime(slot.startsAt))} · ${escapeHtml(slot.assignedEmployeeRef)} · ${Number(slot.remainingStops)} stop${Number(slot.remainingStops) === 1 ? "" : "s"} left</option>`).join("");
    if (isReschedule && !slotOptions) {
      return `<div class="ops-action ops-action--warning"><h3>New route required</h3><p>No open Boulder route has capacity for another attended attempt. Open an evidenced route slot before rescheduling.</p></div>`;
    }
    return `<form class="ops-action" data-delivery-id="${escapeAttribute(delivery.id)}" data-action="schedule">
      <h3>${isReschedule ? "Reschedule delivery" : "Confirm assigned route"}</h3>
      ${isReschedule
        ? `<label class="field"><span>Available attended route</span><select name="routeSlotId" required>${slotOptions}</select></label>`
        : `<p>${order.route?.startsAt ? `Assigned for <strong>${escapeHtml(formatDateTime(order.route.startsAt))}</strong>` : "The paid order is missing its authoritative route slot."}${delivery.assignedEmployeeRef ? ` with ${escapeHtml(delivery.assignedEmployeeRef)}` : ""}.</p>`}
      <label class="field"><span>Non-event review evidence</span><input name="nonEventEvidenceRef" minlength="8" maxlength="200" placeholder="address-classification-2026-..." required /></label>
      <label class="check-row check-row--light"><input name="nonEventConfirmed" type="checkbox" required /><span>I reviewed the verified destination and confirmed it is not an event for this route.</span></label>
      <button class="button button--ink" type="submit">${isReschedule ? "Claim new route capacity" : "Confirm schedule"}</button><p class="form-error" role="alert"></p>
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
        <label class="field"><span>Handoff non-event evidence</span><input name="handoffNonEventEvidenceRef" minlength="8" maxlength="200" placeholder="handoff-non-event-2026-..." required /></label>
        <label class="check-row check-row--light"><input name="handoffNonEventConfirmed" type="checkbox" required /><span>I confirmed at handoff that this destination is not an event.</span></label>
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
  if (action === "schedule") {
    if (values.get("routeSlotId")) payload.routeSlotId = values.get("routeSlotId");
    payload.nonEventConfirmed = values.get("nonEventConfirmed") === "on";
    payload.nonEventEvidenceRef = values.get("nonEventEvidenceRef");
  }
  if (action === "delivered") {
    payload.idTypeChecked = values.get("idTypeChecked");
    payload.recipientAgeConfirmed = values.get("recipientAgeConfirmed") === "on";
    payload.addressConfirmed = values.get("addressConfirmed") === "on";
    payload.handoffNonEventConfirmed = values.get("handoffNonEventConfirmed") === "on";
    payload.handoffNonEventEvidenceRef = values.get("handoffNonEventEvidenceRef");
  }
  if (action === "failed") payload.failureReason = values.get("failureReason");
  setBusy(true);
  try {
    await opsFetch(`/internal/deliveries/${encodeURIComponent(form.dataset.deliveryId)}/transitions`, { method: "POST", body: JSON.stringify(payload) });
    await loadOrdersAfterMutation(state.selectedOrderId);
  } catch (requestError) {
    if (isStaleOpsSession(requestError)) return;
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
      ? "A replacement link is queued. The current email link remains usable until delivery is accepted."
      : `${Number(result.revoked || 0)} active link${Number(result.revoked || 0) === 1 ? "" : "s"} revoked.`;
  } catch (requestError) {
    if (isStaleOpsSession(requestError)) return;
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    message.textContent = requestError.userMessage || "Status access could not be changed.";
  } finally {
    setBusy(false);
  }
}

async function handleSubscriptionAccess(event) {
  const trigger = event.target.closest("[data-subscription-access]");
  if (!trigger || state.busy) return;
  const action = trigger.dataset.subscriptionAccess;
  const subscriptionId = trigger.dataset.subscriptionIdValue;
  const panel = trigger.closest("[data-subscription-access-panel]");
  const message = panel.querySelector(".form-error");
  if (action === "revoke" && !window.confirm("Revoke the current subscription-management link and cancel any pending replacement delivery?")) return;
  message.textContent = "";
  setBusy(true);
  try {
    const result = await opsFetch(`/internal/subscriptions/${encodeURIComponent(subscriptionId)}/manage-access`, {
      method: "POST",
      body: JSON.stringify({ action })
    });
    message.textContent = action === "reissue"
      ? result.duplicate
        ? "The pending replacement was reused. The current link is unchanged until provider acceptance."
        : "A replacement link is queued. The current link is unchanged until provider acceptance."
      : `Management access revoked${Number(result.cancelledPending || 0) ? " and the pending replacement was cancelled" : ""}.`;
    await loadOrder(state.selectedOrderId);
  } catch (requestError) {
    if (isStaleOpsSession(requestError)) return;
    if (requestError.status === 401) return lockDesk("Credential expired or invalid.");
    message.textContent = requestError.userMessage || "Subscription management access could not be changed.";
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
  const authEpoch = state.authEpoch;
  const token = state.token;
  const controller = new AbortController();
  pendingOpsRequests.add(controller);
  try {
    const response = await fetch(`${config.apiBase}${path}`, {
      credentials: "same-origin",
      cache: "no-store",
      ...options,
      signal: controller.signal,
      headers: { Accept: "application/json", Authorization: `Bearer ${token}`, ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) }
    });
    let payload = {};
    try { payload = await response.json(); } catch { /* Use generic error. */ }
    if (authEpoch !== state.authEpoch || token !== state.token) throw staleOpsSessionError();
    if (!response.ok) {
      const error = new Error(payload.error || `Request failed (${response.status})`);
      error.status = response.status;
      error.userMessage = payload.message;
      throw error;
    }
    return payload;
  } catch (error) {
    if (authEpoch !== state.authEpoch || token !== state.token || error?.name === "AbortError") throw staleOpsSessionError();
    throw error;
  } finally {
    pendingOpsRequests.delete(controller);
  }
}

function beginOpsSession(token) {
  invalidateOpsSession();
  state.token = token;
  return state.authEpoch;
}

function invalidateOpsSession() {
  state.authEpoch += 1;
  state.token = "";
  for (const controller of pendingOpsRequests) controller.abort();
  pendingOpsRequests.clear();
}

function staleOpsSessionError() {
  const error = new Error("operator_session_changed");
  error.status = 401;
  error.code = "operator_session_changed";
  error.userMessage = "The route desk is locked.";
  return error;
}

function isStaleOpsSession(error) {
  return error?.code === "operator_session_changed";
}

function statusQuery(filter, cursor = null) {
  const query = new URLSearchParams();
  if (filter === "exceptions") {
    ["paid_exception", "failed_delivery", "cancelled", "refunded", "disputed"].forEach((status) => query.append("status", status));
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
  if (!busy) {
    routeSlotForm.elements.zoneId.disabled = !state.routeZones.length;
    syncRouteTransitionActions();
    inventoryReceiveForm.elements.sku.disabled = !state.inventorySkus.length;
    inventoryForm.elements.lotId.disabled = !state.inventoryLots.length;
    syncInventoryReceiptVariance();
    document.getElementById("ops-commerce-pause").disabled = state.readiness?.summary?.commercePaused !== false;
  }
}

function setConnection(connected) {
  const connection = document.getElementById("ops-connection");
  connection.classList.toggle("is-online", connected);
  connection.lastChild.textContent = connected ? " Desk unlocked" : " Locked";
}

function lockDesk(message = "") {
  clearTimeout(state.inactivityTimer);
  state.inactivityTimer = null;
  invalidateOpsSession();
  state.orders = [];
  state.routeSlots = [];
  state.routeZones = [];
  state.inventorySkus = [];
  state.inventoryLots = [];
  state.readiness = null;
  state.nextCursor = null;
  state.selectedOrderId = null;
  scrubSensitiveDesk();
  campaignStatus.className = "";
  campaignStatus.textContent = "";
  dashboard.hidden = true;
  auth.hidden = false;
  document.getElementById("ops-lock").hidden = true;
  authError.textContent = message;
  setConnection(false);
  authForm.querySelector("input").focus();
}

function scrubSensitiveDesk() {
  orderList.replaceChildren();
  detailPanel.replaceChildren();
  document.getElementById("ops-updated").textContent = "";
  document.getElementById("ops-load-more").hidden = true;
  authForm.reset();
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
  return new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short", timeZone: "America/Denver" }).format(new Date(Number(value)));
}

function formatPhone(value) {
  const digits = String(value || "").replace(/\D/g, "").replace(/^1/, "");
  return digits.length === 10 ? `(${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}` : String(value || "");
}

function toLocalInput(date) {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60 * 1000);
  return shifted.toISOString().slice(0, 16);
}

function toMountainInput(date) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Denver",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23"
  }).formatToParts(date).filter((part) => part.type !== "literal").map((part) => [part.type, part.value]));
  return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}`;
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" })[character]);
}

function escapeAttribute(value) {
  return escapeHtml(value).replace(/`/g, "&#096;");
}
