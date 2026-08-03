import { formatRouteWindow } from "./checkout-route-window.js";

const config = window.SNUS_CONFIG || { apiBase: "/api/v1" };
const sessionStore = createSessionStore();
const memberInvite = captureMemberInvite();

const story = {
  brand: { name: "Snus Supply", href: "#world" },
  cta: { label: "Join the List" },
  sceneScroll: 1.1,
  crossfade: 0.22,
  sections: [
    {
      id: "supply",
      label: "The Supply",
      navLabel: "Supply",
      accent: "#c8d58a",
      art: { type: "origin" },
      scroll: 1.35,
      linger: 0.2,
      eyebrow: "A Colorado availability list",
      title: "Rare finds. Boulder-delivered.",
      body: "A founding, adults-only service built around verified products and scheduled, attended delivery to approved Boulder addresses.",
      tags: ["Adults 21+", "Boulder delivery", "Attended handoff"],
      cta: {
        primary: { label: "Join The Snus List", href: "#list", action: "open-list" },
        secondary: { label: "Check availability", href: "#shop" }
      }
    },
    {
      id: "list",
      label: "The Snus List",
      navLabel: "The List",
      navTarget: "#list",
      accent: "#8da9a2",
      art: { type: "vault" },
      eyebrow: "A founding Boulder pilot",
      title: "100 locals. That’s the whole club.",
      body: "The hard cap keeps drop communication, support, and attended Boulder delivery manageable. Confirmed members receive private purchase access when a verified route opens.",
      tags: ["100 members maximum", "Member purchase access", "Unsubscribe anytime"],
      cta: { primary: { label: "Join the list", href: "#list", action: "open-list" } }
    },
    {
      id: "catalog",
      label: "The Catalog",
      navLabel: "Shop",
      navTarget: "#shop",
      accent: "#c9794b",
      art: { type: "finder" },
      eyebrow: "Exact products only",
      title: "Meet the cans we are chasing.",
      body: "Browse real packages, exact strengths, and member-requested flavors. A product becomes buyable only when it appears in a verified drop.",
      tags: ["Real package colors", "Exact strength", "Availability before checkout"],
      cta: { primary: { label: "Browse the collection", href: "#collection" } }
    },
    {
      id: "route",
      label: "The Route",
      navLabel: "Delivery",
      navTarget: "#delivery",
      accent: "#aabfcc",
      art: { type: "route" },
      eyebrow: "Boulder delivery only",
      title: "Boulder, not statewide.",
      body: "When verified routes open, delivery is limited to approved addresses around Boulder and CU Boulder. Eldora and Vail are Colorado landmarks, not service areas. No shipping or unattended drop-offs.",
      tags: ["Boulder addresses only", "Eldora + Vail landmarks", "ID at handoff"],
      cta: { primary: { label: "Check Boulder eligibility", href: "#shop" } }
    },
    {
      id: "monthly",
      label: "Northbound",
      navLabel: "Updates",
      navTarget: "#list",
      accent: "#c8d58a",
      art: { type: "monthly" },
      scroll: 1.3,
      linger: 0.25,
      eyebrow: "Availability, not pressure",
      title: "Hear about the drop. Choose for yourself.",
      body: "Get occasional availability updates. If monthly drops launch, the price and renewal terms will be clear and the option will always be yours.",
      tags: ["No fake urgency", "Monthly never preselected", "Clear terms"],
      cta: { primary: { label: "Join The Snus List", href: "#list", action: "open-list" } }
    }
  ],
  connectors: []
};

const world = document.getElementById("world");
window.mountScrollWorld(world, story);

const state = {
  products: [],
  cart: restoreCart(),
  commerceAvailable: false,
  waitlistOpen: false,
  waitlistStatus: "loading",
  waitlistCapacity: 100,
  waitlistRemaining: null,
  consentVersion: "waitlist-2026-08-02",
  memberInvite,
  memberInviteStatus: memberInvite ? "checking" : "none",
  storefrontLoaded: false,
  storefrontLoading: false,
  privacyPolicyVersion: null,
  termsVersion: null,
  subscriptions: {
    available: false,
    termsVersion: null,
    cadenceDays: null
  },
  purchase: restorePurchaseChoiceForReturn(),
  checkout: {
    busy: false,
    flowReady: false,
    deliveryVerified: false,
    deliveryInputDirty: false,
    addressConfirmed: false,
    normalizedAddress: null,
    ageVerified: false,
    ageStatus: null,
    route: null,
    turnstileRequired: false,
    turnstileSiteKey: null,
    turnstileToken: "",
    paymentState: "not_started",
    returnState: null
  }
};

const catalog = document.getElementById("catalog");
const cartDrawer = document.getElementById("route-drawer");
const listModal = document.getElementById("list-modal");
const ageGate = document.getElementById("age-gate");
const toast = document.getElementById("toast");
const customerStatusBanner = document.getElementById("customer-status-banner");
let toastTimer;

setupDialogs();
setupAgeGate();
setupWaitlist();
setupDeliveryCheck();
setupCart();
renderCollectionBadges();
renderSiteStatus();
document.getElementById("copyright-year").textContent = String(new Date().getFullYear());
showFooterSupportContact(config.supportEmail);
showFooterSupportContact(sessionStore.getItem("snus-support-email"));
loadStorefront();

const callbackStatus = new URLSearchParams(window.location.search).get("waitlist");
const callbackMessage = {
  confirmed: ["Email confirmed", "Your Snus List email is confirmed."],
  full: ["The list is full", "The 100-person Snus List is full. Retry this confirmation link before it expires if a place opens, or request a new link later."],
  unsubscribed: ["Updates stopped", "You have been unsubscribed from The Snus List."],
  invalid: ["Link expired", "That Snus List link is invalid or expired. Join again to request a new confirmation email."]
}[callbackStatus];
if (callbackMessage) {
  cleanWaitlistParameter();
  const present = () => showCustomerStatus(...callbackMessage);
  if (ageGate.open) ageGate.addEventListener("close", present, { once: true });
  else present();
}

document.querySelector("[data-dismiss-customer-status]")?.addEventListener("click", () => {
  customerStatusBanner.hidden = true;
});

async function loadStorefront() {
  if (state.storefrontLoading) return;
  state.storefrontLoading = true;
  if (state.waitlistStatus === "error") {
    state.waitlistStatus = "loading";
    renderSiteStatus();
  }
  try {
    const payload = await apiFetch("/storefront", { method: "GET" });
    showFooterSupportContact(payload.support?.email);
    state.products = Array.isArray(payload.products) ? payload.products : [];
    let cartAdjusted = false;
    for (const [sku, quantity] of state.cart) {
      const product = state.products.find((item) => item.sku === sku);
      const maximum = Number(product?.maxQuantity || 0);
      if (!product || maximum < 1) {
        state.cart.delete(sku);
        cartAdjusted = true;
      } else if (quantity > maximum) {
        state.cart.set(sku, maximum);
        cartAdjusted = true;
      }
    }
    persistCart();
    if (cartAdjusted) announceCartAdjustment();
    state.commerceAvailable = payload.commerce?.available === true;
    state.waitlistOpen = payload.waitlist?.open === true;
    state.waitlistStatus = state.waitlistOpen ? "open" : payload.waitlist?.full === true ? "full" : "closed";
    state.waitlistCapacity = Math.min(100, Math.max(0, Number(payload.waitlist?.capacity) || 100));
    state.waitlistRemaining = Number.isFinite(Number(payload.waitlist?.remaining))
      ? Math.min(state.waitlistCapacity, Math.max(0, Number(payload.waitlist.remaining)))
      : null;
    state.consentVersion = payload.waitlist?.consentVersion || state.consentVersion;
    state.privacyPolicyVersion = payload.commerce?.privacyPolicyVersion || null;
    state.termsVersion = payload.commerce?.termsVersion || null;
    state.checkout.turnstileRequired = Boolean(payload.commerce?.turnstileSiteKey);
    state.checkout.turnstileSiteKey = payload.commerce?.turnstileSiteKey || null;
    state.subscriptions.available = payload.subscriptions?.available === true;
    state.subscriptions.termsVersion = payload.subscriptions?.termsVersion || null;
    state.subscriptions.cadenceDays = Number(payload.subscriptions?.cadenceDays) || null;
    if (
      state.purchase.mode === "subscription" &&
      (!state.subscriptions.available || state.purchase.termsVersion !== state.subscriptions.termsVersion)
    ) clearPurchaseChoice();
    if (payload.waitlist?.turnstileSiteKey || payload.commerce?.turnstileSiteKey) {
      setupTurnstile(payload.waitlist?.turnstileSiteKey || payload.commerce?.turnstileSiteKey);
    }
    if (state.commerceAvailable) {
      if (state.memberInvite) await validateMemberInvite();
      if (!hasMemberCheckoutAccess()) {
        try { await hydrateExistingFlow(); } catch { /* Catalog remains viewable while flow recovery is unavailable. */ }
      }
    }
    state.storefrontLoaded = true;
    renderCatalog(payload.commerce?.message);
  } catch (error) {
    state.products = [];
    state.commerceAvailable = false;
    state.storefrontLoaded = false;
    state.waitlistStatus = "error";
    state.waitlistRemaining = null;
    renderCatalog("Current availability could not be loaded. No order or signup was submitted.", { retry: true });
  } finally {
    state.storefrontLoading = false;
  }
  renderSiteStatus();
  renderCart();
  await resumeCheckoutFromReturn();
}

function renderSiteStatus() {
  const flag = document.getElementById("site-status-flag");
  const footer = document.getElementById("footer-status");
  const availabilityFailed = state.waitlistStatus === "error";
  const availabilityLoading = state.waitlistStatus === "loading" || !state.storefrontLoaded;
  flag.classList.toggle("is-live", state.commerceAvailable && !availabilityFailed);
  flag.lastChild.textContent = availabilityFailed
    ? " Availability check failed"
    : availabilityLoading
      ? " Checking availability"
      : state.commerceAvailable ? " Shopping is open" : " Invite-only preview · shopping opens soon";
  footer.textContent = availabilityFailed
    ? "Availability is temporarily unavailable; no live order can start."
    : availabilityLoading
      ? "Checking current list and checkout availability."
      : state.commerceAvailable ? "Adults 21+; verified local delivery only." : "Invite-only preview; shopping is not open yet.";
  const shopTitle = document.getElementById("shop-title");
  const shopModeCopy = document.getElementById("shop-mode-copy");
  shopTitle.textContent = availabilityFailed
    ? "Verified availability is unavailable."
    : availabilityLoading
      ? "Checking verified drop availability."
      : state.commerceAvailable ? "Shop the verified drop." : "The next verified drop is being prepared.";
  shopModeCopy.textContent = availabilityFailed
    ? "Current stock and list status could not be confirmed. Retry below; no order or charge was started."
    : state.commerceAvailable
      ? "Only server-verified stock for the current private drop appears below. A valid member link and approved Boulder address are required."
      : "Shopping is not open yet. Browse the collection and join The Snus List for drop updates.";
  document.getElementById("monthly-faq-copy").textContent = state.subscriptions.available
    ? "Yes, for products showing a monthly price. Billing recurs once per calendar month, requires separate consent after the exact route fee is shown, and can be managed from the secure link sent after purchase."
    : "Monthly renewal is not available yet. If it launches, you will see the full price, delivery fee, renewal terms, and cancellation controls before choosing it.";
  document.querySelectorAll("[data-open-list]").forEach((button) => {
    if (!(button instanceof HTMLElement)) return;
    if (button instanceof HTMLButtonElement) button.disabled = false;
    const unavailable = state.waitlistStatus !== "open";
    button.removeAttribute("aria-disabled");
    if (unavailable) button.setAttribute("aria-describedby", "list-availability");
    else button.removeAttribute("aria-describedby");
    if (state.waitlistStatus === "loading") {
      button.textContent = "Checking list...";
      button.title = "Checking Snus List availability.";
    } else if (state.waitlistStatus === "error") {
      button.textContent = "List status unavailable";
      button.title = "Snus List availability could not be checked.";
    } else if (state.waitlistStatus === "full") {
      button.textContent = "100-person list full";
      button.title = "The 100-person Snus List is full.";
    } else if (state.waitlistStatus === "closed") {
      button.textContent = "List currently closed";
      button.title = "The Snus List is not accepting new requests right now.";
    } else {
      button.textContent = `Request a place${Number.isFinite(state.waitlistRemaining) ? ` · ${state.waitlistRemaining} left` : ""}`;
      button.removeAttribute("title");
    }
  });
  const availability = document.getElementById("list-availability");
  if (availability) {
    availability.textContent = state.waitlistStatus === "open"
      ? Number.isFinite(state.waitlistRemaining)
        ? `${state.waitlistRemaining} of ${state.waitlistCapacity} places currently available. Email confirmation required.`
        : `The list is capped at ${state.waitlistCapacity} people. Email confirmation required.`
      : state.waitlistStatus === "full"
        ? "The Snus List is full at 100 people."
        : state.waitlistStatus === "closed"
          ? "Requests are currently closed. The club remains capped at 100 people."
          : state.waitlistStatus === "error"
            ? "List availability could not be loaded. No information was submitted."
            : "Checking availability for the 100-person list...";
  }
  const statusPanel = document.getElementById("list-status-panel");
  const statusActions = document.getElementById("list-status-actions");
  const retryList = document.querySelector("[data-retry-list]");
  const listUnavailable = state.waitlistStatus !== "open" && state.waitlistStatus !== "loading";
  statusPanel?.classList.toggle("is-unavailable", listUnavailable);
  if (statusActions) statusActions.hidden = !listUnavailable;
  if (retryList instanceof HTMLButtonElement) {
    retryList.hidden = state.waitlistStatus !== "error";
    retryList.disabled = state.storefrontLoading;
  }
  syncStorefrontMetadata();
}

function syncStorefrontMetadata() {
  const metadata = state.storefrontLoaded && state.commerceAvailable
    ? {
        title: "Snus Supply | Verified Boulder drop",
        description: "Member checkout is available for a server-verified Snus Supply drop with scheduled, attended delivery to approved Boulder addresses. Adults 21+ only."
      }
    : state.storefrontLoaded && state.waitlistOpen
      ? {
          title: "Join the Snus List | Snus Supply",
          description: "The 100-person Snus List is accepting requests for verified-drop updates. Checkout is currently off. Adults 21+ only."
        }
      : state.waitlistStatus === "error"
        ? {
            title: "Snus Supply | Availability unavailable",
            description: "Current Snus List and checkout availability could not be confirmed. No order or signup was submitted."
          }
        : {
            title: "Snus Supply | Boulder collection preview",
            description: "Explore the Snus Supply collection for a 100-person Boulder club. Shopping and new list requests are not open yet. Adults 21+ only."
          };
  document.title = metadata.title;
  setMetadataContent('meta[name="description"]', metadata.description);
  setMetadataContent('meta[property="og:title"]', metadata.title);
  setMetadataContent('meta[property="og:description"]', metadata.description);
  setMetadataContent('meta[name="twitter:title"]', metadata.title);
  setMetadataContent('meta[name="twitter:description"]', metadata.description);
}

function setMetadataContent(selector, value) {
  document.querySelector(selector)?.setAttribute("content", value);
}

function renderCatalog(message = "", options = {}) {
  const status = document.getElementById("catalog-status");
  const hasVerifiedProducts = state.products.length > 0;
  status.textContent = state.commerceAvailable
    ? hasVerifiedProducts
      ? memberCheckoutStatusText()
      : "No verified stock"
    : "Next drop coming soon";
  status.classList.toggle("is-live", state.commerceAvailable && hasVerifiedProducts && hasMemberCheckoutAccess());

  if (!state.products.length) {
    catalog.innerHTML = `
      <div class="catalog-empty">
        <span class="catalog-empty__mark" aria-hidden="true">SS</span>
        <h3>The next verified drop is not open yet.</h3>
        <p>${escapeHtml(message || "Browse the 15-can collection below and join The Snus List for drop updates.")}</p>
        ${options.retry
          ? '<button class="button button--ink" type="button" data-retry-storefront>Retry availability check</button>'
          : '<a class="button button--ink" href="#collection">Browse the collection</a>'}
      </div>`;
    return;
  }

  const accessNotice = state.commerceAvailable && !hasMemberCheckoutAccess()
    ? `<aside class="catalog-access-note" aria-label="Private member checkout">
        <div>
          <strong>Buying requires your private drop link.</strong>
          <p>Confirmed members should open the link from their latest verified-drop email in this browser. Need access? The Snus List is capped at 100 people.</p>
        </div>
        <button class="button button--ink" type="button" data-open-list ${state.waitlistOpen ? "" : 'aria-disabled="true"'}>${state.waitlistOpen ? "Request one of 100 places" : "Check Snus List status"}</button>
      </aside>`
    : "";

  catalog.innerHTML = accessNotice + state.products.map((product) => `
    <article class="product-card" style="--product-color:${safeColor(product.color)};--product-ink:#07110e">
      <div class="product-card__visual">
        <img class="product-card__image" src="${escapeAttribute(safeProductImage(product.imagePath))}" alt="${escapeAttribute(product.displayName)} product package" width="560" height="560" loading="lazy" decoding="async" />
      </div>
      <div class="product-card__meta">
        <small>${escapeHtml(product.countryOfManufacture)} | ${escapeHtml(product.format)}</small>
        <h3>${escapeHtml(product.displayName)}</h3>
        <p>${escapeHtml(product.strengthLabel)} | ${escapeHtml(product.pouchCountLabel)} | ${escapeHtml(product.flavor)}</p>
        <p class="product-card__availability">Available in this drop · limit ${Number(product.maxQuantity || 0)} per order</p>
        ${product.subscription ? `<p class="product-card__monthly">Monthly: ${formatMoney(product.subscription.unitAmount, product.subscription.currency)} per calendar month</p>` : ""}
        ${product.offer ? `<div class="product-card__offer"><strong>BOGO</strong><span>${escapeHtml(product.offer.label)} &middot; add exactly ${Number(product.offer.requiredQuantity)}</span></div>` : ""}
        <div class="product-card__foot">
          <span class="product-card__price">${formatMoney(product.unitAmount, product.currency)} <small>per can</small></span>
          <button class="product-card__add" type="button" data-add-product="${escapeAttribute(product.sku)}" data-max-quantity="${Number(product.maxQuantity || 0)}" ${state.commerceAvailable && hasMemberCheckoutAccess() ? "" : "disabled"}>${memberCheckoutButtonText()}</button>
        </div>
      </div>
    </article>
  `).join("");
  syncCatalogControls();
}

function renderCollectionBadges() {
  document.querySelectorAll(".planned-card").forEach((card) => {
    if (card.querySelector(".planned-card__status")) return;
    const status = document.createElement("span");
    status.className = "planned-card__status";
    status.textContent = "Wishlist · not available today";
    card.prepend(status);
  });
}

function setupDialogs() {
  document.addEventListener("click", (event) => {
    const listTrigger = event.target.closest("[data-open-list]");
    const cartTrigger = event.target.closest("[data-open-route]");
    const retryListTrigger = event.target.closest("[data-retry-list]");
    const closeTrigger = event.target.closest("[data-close-dialog]");

    if (retryListTrigger) {
      retryListTrigger.disabled = true;
      retryListTrigger.textContent = "Retrying...";
      const retryRequest = loadStorefront();
      document.getElementById("list-status-panel")?.focus({ preventScroll: true });
      retryRequest.then(
        () => { retryListTrigger.textContent = "Retry availability"; },
        () => { retryListTrigger.textContent = "Retry availability"; }
      );
      return;
    }
    if (listTrigger) {
      event.preventDefault();
      if (!state.waitlistOpen) {
        const message = state.waitlistStatus === "loading"
          ? "Still checking Snus List availability. Try again in a moment."
          : state.waitlistStatus === "error"
            ? "Snus List availability could not be checked. No information was submitted. Retry the availability check below."
            : state.waitlistStatus === "full"
              ? "The Snus List is full at 100 people. No information was submitted."
              : "The Snus List is not accepting new requests right now. No information was submitted.";
        showListStatusPanel(message);
        return;
      }
      openDialog(listModal);
    }
    if (cartTrigger) {
      event.preventDefault();
      if (cartTrigger instanceof HTMLButtonElement && cartTrigger.disabled) return;
      openDialog(cartDrawer);
    }
    if (closeTrigger) closeTrigger.closest("dialog")?.close();
  });
}

function showListStatusPanel(message) {
  const panel = document.getElementById("list-status-panel");
  const availability = document.getElementById("list-availability");
  if (!panel || !availability) return;
  availability.textContent = message;
  panel.focus({ preventScroll: true });
  panel.scrollIntoView({
    block: "center",
    behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"
  });
}

function setupAgeGate() {
  const form = document.getElementById("age-form");
  const confirmation = document.getElementById("age-confirm");
  const error = document.getElementById("age-error");

  ageGate.addEventListener("cancel", (event) => {
    if (sessionStore.getItem("snus-age-gate") !== "passed") event.preventDefault();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!confirmation.checked) {
      error.textContent = "Confirm that you are at least 21 to enter.";
      confirmation.focus();
      return;
    }
    sessionStore.setItem("snus-age-gate", "passed");
    ageGate.close();
  });

  if (sessionStore.getItem("snus-age-gate") === "passed") {
    if (ageGate.open) ageGate.close();
    return;
  }
  if (ageGate.open) ageGate.close();
  openDialog(ageGate);
}

function setupWaitlist() {
  const form = document.getElementById("signup-form");
  const success = document.getElementById("signup-success");
  const error = document.getElementById("signup-error");
  const submitButton = form.querySelector("button[type='submit']");
  const retryButton = success.querySelector("[data-retry-signup]");

  retryButton?.addEventListener("click", () => {
    success.hidden = true;
    form.hidden = false;
    submitButton.disabled = false;
    submitButton.textContent = "Request one of 100 places";
    form.elements.email?.focus();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";

    const turnstileContainer = document.getElementById("turnstile-container");
    if (!turnstileContainer.hidden && !form.elements.turnstileToken.value) {
      error.textContent = "Complete the secure bot-protection check before joining.";
      (turnstileContainer.querySelector("button, iframe") || turnstileContainer).focus();
      return;
    }

    if (!form.checkValidity()) {
      error.textContent = "Enter a valid email and five-digit Boulder-area ZIP beginning with 803, then confirm age and email consent.";
      form.reportValidity();
      return;
    }

    const formData = new FormData(form);
    const payload = {
      email: formData.get("email"),
      firstName: formData.get("firstName"),
      postalCode: formData.get("postalCode"),
      lanes: formData.getAll("lane"),
      cadence: formData.get("cadence"),
      website: formData.get("website"),
      turnstileToken: formData.get("turnstileToken"),
      ageAttested: formData.get("ageAttested") === "on",
      marketingConsent: formData.get("marketingConsent") === "on",
      consentVersion: state.consentVersion
    };

    submitButton.disabled = true;
    submitButton.textContent = "Submitting securely...";

    try {
      await apiFetch("/waitlist", { method: "POST", body: JSON.stringify(payload) });
      form.reset();
      form.hidden = true;
      success.hidden = false;
      success.querySelector("button")?.focus();
    } catch (requestError) {
      error.textContent = requestError.userMessage || "The secure signup did not complete. Please try again.";
      submitButton.disabled = false;
      submitButton.textContent = "Request one of 100 places";
    }
  });

  listModal.addEventListener("close", () => {
    if (!success.hidden) {
      form.hidden = false;
      success.hidden = true;
      submitButton.disabled = false;
      submitButton.textContent = "Request one of 100 places";
    }
  });
}

function setupDeliveryCheck() {
  const form = document.getElementById("delivery-check-form");
  const result = document.getElementById("delivery-result");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    result.className = "form-status";
    if (!form.checkValidity()) {
      result.textContent = "Enter a five-digit Boulder-area ZIP beginning with 803.";
      form.reportValidity();
      return;
    }
    const button = form.querySelector("button");
    const postalInput = form.elements.postalCode;
    const submittedPostalCode = String(postalInput.value || "").trim();
    button.disabled = true;
    postalInput.readOnly = true;
    form.setAttribute("aria-busy", "true");
    result.textContent = "Checking service area...";
    try {
      const payload = await apiFetch("/delivery/eligibility", {
        method: "POST",
        body: JSON.stringify({ postalCode: submittedPostalCode })
      });
      if (String(postalInput.value || "").trim() !== submittedPostalCode) {
        result.textContent = "The ZIP changed while checking. Check the current ZIP again.";
        return;
      }
      result.textContent = payload.eligible
        ? `Delivery is currently available in ${payload.postalCode}. ${payload.deliveryDay ? `Typical route: ${payload.deliveryDay}.` : ""} ${payload.orderCutoff ? `Order cutoff: ${payload.orderCutoff}.` : ""} ${Number.isFinite(Number(payload.deliveryFeeAmount)) ? `Estimated route fee ${formatMoney(payload.deliveryFeeAmount, payload.currency)} if your full address verifies.` : ""}`
        : payload.previewClosed || !state.waitlistOpen
          ? `That ZIP is not in an active route yet. Availability updates are currently closed.`
          : `That ZIP is not in an active route yet. Join the list and we will let you know if it opens.`;
      result.classList.add(payload.eligible ? "is-success" : "is-neutral");
      const postalCode = String(payload.postalCode || "");
      const signupPostal = document.querySelector('#signup-form input[name="postalCode"]');
      if (signupPostal && !signupPostal.value) signupPostal.value = postalCode;
      const checkoutPostal = document.querySelector('#checkout-details-form input[name="postalCode"]');
      if (checkoutPostal && !checkoutPostal.value) checkoutPostal.value = postalCode;
    } catch (error) {
      result.textContent = String(postalInput.value || "").trim() === submittedPostalCode
        ? "Service-area checking is temporarily unavailable."
        : "The ZIP changed while checking. Check the current ZIP again.";
    } finally {
      button.disabled = false;
      postalInput.readOnly = false;
      form.removeAttribute("aria-busy");
    }
  });
}

function setupTurnstile(siteKey) {
  const container = document.getElementById("turnstile-container");
  if (!container || container.dataset.ready === "true") return;
  container.hidden = false;
  container.dataset.ready = "true";
  const submitButton = document.querySelector("#signup-form button[type='submit']");
  submitButton.disabled = true;
  const render = () => {
    try {
      const widgetId = window.turnstile?.render(container, {
        sitekey: siteKey,
        action: "waitlist",
        theme: "light",
        callback: (token) => {
          document.querySelector('input[name="turnstileToken"]').value = token;
          submitButton.disabled = false;
          document.getElementById("signup-error").textContent = "";
        },
        "expired-callback": () => {
          document.querySelector('input[name="turnstileToken"]').value = "";
          submitButton.disabled = true;
        },
        "error-callback": () => showTurnstileError(container, siteKey)
      });
      if (widgetId !== undefined) container.dataset.widgetId = String(widgetId);
      renderCheckoutTurnstile(siteKey);
    } catch {
      showTurnstileError(container, siteKey);
    }
  };
  if (window.turnstile) {
    render();
    return;
  }
  window.onTurnstileReady = render;
  const script = document.createElement("script");
  script.id = "turnstile-script";
  script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onTurnstileReady&render=explicit";
  script.async = true;
  script.defer = true;
  script.onerror = () => showTurnstileError(container, siteKey);
  document.head.appendChild(script);
}

function renderCheckoutTurnstile(siteKey = state.checkout.turnstileSiteKey) {
  const container = document.getElementById("checkout-turnstile-container");
  if (!container || !siteKey || !state.checkout.turnstileRequired || state.checkout.flowReady || !window.turnstile) return;
  if (container.dataset.ready) return;
  container.hidden = false;
  container.dataset.ready = "true";
  try {
    const widgetId = window.turnstile.render(container, {
      sitekey: siteKey,
      action: "checkout_flow",
      theme: "light",
      callback: (token) => {
        state.checkout.turnstileToken = token;
        document.getElementById("checkout-note").textContent = "Secure check complete. Continue when your delivery details are ready.";
        renderCart();
      },
      "expired-callback": () => {
        state.checkout.turnstileToken = "";
        renderCart();
      },
      "error-callback": () => {
        state.checkout.turnstileToken = "";
        showCheckoutTurnstileError(container);
      }
    });
    if (widgetId !== undefined) container.dataset.widgetId = String(widgetId);
  } catch {
    showCheckoutTurnstileError(container);
  }
}

function showCheckoutTurnstileError(container) {
  container.dataset.ready = "error";
  document.getElementById("checkout-note").textContent = "Secure checkout protection could not load. No order was submitted.";
  const retry = document.createElement("button");
  retry.type = "button";
  retry.className = "button button--ghost";
  retry.textContent = "Retry secure check";
  retry.addEventListener("click", resetCheckoutTurnstile, { once: true });
  container.replaceChildren(retry);
  renderCart();
}

function resetCheckoutTurnstile() {
  const container = document.getElementById("checkout-turnstile-container");
  state.checkout.turnstileToken = "";
  if (!container) return;
  try {
    if (container.dataset.widgetId) window.turnstile?.remove(container.dataset.widgetId);
  } catch {
    // The provider can already have removed an expired widget.
  }
  container.replaceChildren();
  delete container.dataset.ready;
  delete container.dataset.widgetId;
  if (state.checkout.turnstileRequired && !state.checkout.flowReady) renderCheckoutTurnstile();
}

function showTurnstileError(container, siteKey) {
  document.querySelector('input[name="turnstileToken"]').value = "";
  container.dataset.ready = "error";
  const copy = document.createElement("p");
  copy.textContent = "Bot protection could not load. Check the connection, then try again.";
  const retry = document.createElement("button");
  retry.type = "button";
  retry.className = "button button--small";
  retry.textContent = "Retry secure check";
  retry.addEventListener("click", () => {
    try {
      if (container.dataset.widgetId) window.turnstile?.remove(container.dataset.widgetId);
    } catch {
      // A failed widget can already be gone. Rebuild the container either way.
    }
    document.getElementById("turnstile-script")?.remove();
    container.replaceChildren();
    delete container.dataset.ready;
    delete container.dataset.widgetId;
    setupTurnstile(siteKey);
  }, { once: true });
  container.replaceChildren(copy, retry);
  document.querySelector("#signup-form button[type='submit']").disabled = true;
  document.getElementById("signup-error").textContent = "Secure signup protection is unavailable. No information was submitted.";
}

function setupCart() {
  catalog.addEventListener("click", (event) => {
    const retryButton = event.target.closest("[data-retry-storefront]");
    if (retryButton) {
      retryButton.disabled = true;
      retryButton.textContent = "Retrying...";
      loadStorefront();
      return;
    }
    const addButton = event.target.closest("[data-add-product]");
    if (!addButton || addButton.disabled) return;
    const result = changeQuantity(addButton.dataset.addProduct, 1);
    announceQuantityChange(result);
  });

  document.getElementById("route-lines").addEventListener("click", (event) => {
    const quantityButton = event.target.closest("[data-quantity]");
    if (!quantityButton || quantityButton.disabled) return;
    const sku = quantityButton.dataset.productId;
    const delta = Number(quantityButton.dataset.quantity);
    const result = changeQuantity(sku, delta);
    announceQuantityChange(result);
    requestAnimationFrame(() => {
      restoreQuantityFocus(sku, delta);
    });
  });

  document.getElementById("clear-route").addEventListener("click", (event) => {
    if (event.currentTarget.disabled) return;
    state.cart.clear();
    persistCart();
    resetCheckoutState();
    renderCart();
    announceCart("Cart cleared.");
  });
  const checkoutForm = document.getElementById("checkout-details-form");
  checkoutForm.addEventListener("submit", (event) => {
    event.preventDefault();
    handleCheckout();
  });
  checkoutForm.addEventListener("input", (event) => {
    if (!event.target.matches('[name="recipientName"], [name="email"], [name="phone"], [name="line1"], [name="line2"], [name="city"], [name="postalCode"]')) return;
    state.checkout.deliveryInputDirty = true;
    if (state.purchase.mode === "subscription" && state.purchase.recurringConsent) {
      state.purchase.recurringConsent = false;
      sessionStore.removeItem("snus-purchase-choice");
      sessionStore.removeItem("snus-checkout-key");
    }
    if (state.checkout.deliveryVerified || state.checkout.normalizedAddress || state.checkout.route) {
      state.checkout.deliveryVerified = false;
      state.checkout.addressConfirmed = false;
      state.checkout.normalizedAddress = null;
      state.checkout.route = null;
      document.getElementById("checkout-note").textContent = "Delivery details changed. Verify the address and review the route price again before payment.";
      renderCart();
    }
  });
  const monthlyMode = document.getElementById("monthly-mode");
  const recurringConsent = document.getElementById("recurring-consent");
  monthlyMode.addEventListener("change", () => {
    sessionStore.removeItem("snus-checkout-key");
    if (monthlyMode.checked) {
      if (!subscriptionCartDetails([...state.cart.entries()]).eligible) {
        monthlyMode.checked = false;
        showToast("Monthly renewal is not available for every item in this cart.");
        return;
      }
      state.purchase.mode = "subscription";
      state.purchase.termsVersion = state.subscriptions.termsVersion;
      state.purchase.recurringConsent = false;
      recurringConsent.checked = false;
      document.getElementById("checkout-note").textContent = "Verify the delivery address to see the exact monthly route fee, then review the recurring authorization.";
    } else {
      clearPurchaseChoice();
      document.getElementById("checkout-note").textContent = "Delivery and tax are confirmed after address verification.";
    }
    renderCart();
  });
  recurringConsent.addEventListener("change", () => {
    if (recurringConsent.checked && (!state.checkout.deliveryVerified || !state.checkout.route)) {
      recurringConsent.checked = false;
      document.getElementById("checkout-note").textContent = "Verify the delivery address before authorizing monthly charges.";
      renderCart();
      return;
    }
    state.purchase.recurringConsent = state.purchase.mode === "subscription" && recurringConsent.checked;
    sessionStore.removeItem("snus-checkout-key");
    if (state.purchase.recurringConsent) persistPurchaseChoiceForReturn();
    else sessionStore.removeItem("snus-purchase-choice");
    document.getElementById("checkout-note").textContent = state.purchase.recurringConsent
      ? "Monthly renewal authorized with the verified route fee shown above. Continue when ready."
      : "Review and accept the monthly renewal authorization to continue.";
    renderCart();
  });
}

function changeQuantity(sku, delta) {
  const product = state.products.find((item) => item.sku === sku);
  const current = state.cart.get(sku) || 0;
  if (!product && delta >= 0) return { changed: false, atMaximum: false, maximum: 0, quantity: current, productName: sku };
  const maximum = Number(product?.maxQuantity || 12);
  const next = Math.max(0, Math.min(maximum, current + delta));
  if (next) state.cart.set(sku, next);
  else state.cart.delete(sku);
  persistCart();
  resetCheckoutState();
  renderCart();
  return {
    changed: next !== current,
    atMaximum: delta > 0 && next === current && current >= maximum,
    maximum,
    quantity: next,
    productName: product?.displayName || sku,
    cartCount: [...state.cart.values()].reduce((sum, quantity) => sum + quantity, 0)
  };
}

function restoreQuantityFocus(sku, delta) {
  const controls = [...document.querySelectorAll("[data-product-id][data-quantity]")]
    .filter((button) => button.dataset.productId === sku);
  const direction = Math.sign(delta);
  const replacement = controls.find((button) => Number(button.dataset.quantity) === direction && !button.disabled)
    || controls.find((button) => !button.disabled)
    || document.getElementById("clear-route");
  replacement?.focus({ preventScroll: true });
}

function announceQuantityChange(result) {
  if (!result) return;
  const message = result.atMaximum
    ? `${result.productName} is already at the maximum of ${result.maximum}.`
    : result.quantity > 0
      ? `${result.productName}, quantity ${result.quantity}. Cart has ${result.cartCount} ${result.cartCount === 1 ? "item" : "items"}.`
      : `${result.productName} removed. Cart has ${result.cartCount} ${result.cartCount === 1 ? "item" : "items"}.`;
  announceCart(message);
}

function announceCart(message) {
  const announcement = document.getElementById("cart-announcement");
  if (!announcement) return;
  announcement.textContent = "";
  window.requestAnimationFrame(() => { announcement.textContent = message; });
}

function renderCart() {
  const lines = document.getElementById("route-lines");
  const entries = [...state.cart.entries()];
  const count = entries.reduce((sum, [, quantity]) => sum + quantity, 0);
  const cartLocked = state.checkout.busy;
  const oneTimeSubtotal = entries.reduce((sum, [sku, quantity]) => {
    const product = state.products.find((item) => item.sku === sku);
    return sum + (product?.unitAmount || 0) * quantity;
  }, 0);
  const subscriptionDetails = subscriptionCartDetails(entries);
  if (state.purchase.mode === "subscription" && !subscriptionDetails.eligible) clearPurchaseChoice();
  const monthlyMode = state.purchase.mode === "subscription" && subscriptionDetails.eligible;
  const offerProducts = entries.map(([sku, quantity]) => ({
    product: state.products.find((item) => item.sku === sku),
    quantity
  })).filter(({ product }) => product?.offer).sort(compareOfferProducts);
  const activeOffer = monthlyMode ? null : offerProducts.find(({ product, quantity }) =>
    quantity === Number(product.offer.requiredQuantity)
  ) || null;
  const offerProduct = activeOffer || offerProducts[0] || null;
  const discount = activeOffer ? Number(activeOffer.product.unitAmount || 0) : 0;
  const subtotal = monthlyMode ? subscriptionDetails.subtotal : oneTimeSubtotal - discount;

  lines.innerHTML = entries.length ? entries.map(([sku, quantity]) => {
    const product = state.products.find((item) => item.sku === sku);
    if (!product) {
      return `<div class="route-line-item route-line-item--unavailable">
        <strong>${escapeHtml(sku)}</strong>
        <span>Catalog details are temporarily unavailable. Your saved quantity is ${quantity}.</span>
        <div class="quantity-stepper" role="group" aria-label="Quantity for unavailable item ${escapeAttribute(sku)}">
          <button type="button" data-product-id="${escapeAttribute(sku)}" data-quantity="-${quantity}" aria-label="Remove unavailable item ${escapeAttribute(sku)}" ${cartLocked ? 'disabled title="Checkout check in progress"' : ""}>Remove</button>
        </div>
      </div>`;
    }
    const price = monthlyMode ? product.subscription : product;
    const cadence = monthlyMode ? " per calendar month" : "";
    return `<div class="route-line-item">
      <strong>${escapeHtml(product.displayName)}</strong>
      <span>${formatMoney(price.unitAmount, price.currency)} &times; ${quantity} = ${formatMoney(Number(price.unitAmount) * quantity, price.currency)}${cadence}</span>
      <div class="quantity-stepper" role="group" aria-label="Quantity for ${escapeAttribute(product.displayName)}">
        <button type="button" data-product-id="${escapeAttribute(sku)}" data-quantity="-1" aria-label="Decrease ${escapeAttribute(product.displayName)} quantity" ${cartLocked ? 'disabled title="Checkout check in progress"' : ""}>&minus;</button>
        <output aria-label="Quantity">${quantity}</output>
        <button type="button" data-product-id="${escapeAttribute(sku)}" data-quantity="1" aria-label="Increase ${escapeAttribute(product.displayName)} quantity" ${cartLocked ? 'disabled title="Checkout check in progress"' : quantity >= Number(product.maxQuantity || 12) ? `disabled title="Maximum ${Number(product.maxQuantity || 12)} cans"` : ""}>+</button>
      </div>
    </div>`;
  }).join("") : '<p class="empty-state">Your cart is empty.</p>';
  lines.setAttribute("aria-busy", String(cartLocked));

  document.getElementById("route-count").textContent = `${count} ${count === 1 ? "item" : "items"}`;
  const clearRoute = document.getElementById("clear-route");
  clearRoute.disabled = count === 0 || cartLocked;
  clearRoute.title = cartLocked ? "Checkout check in progress." : count === 0 ? "Cart is empty." : "Clear cart.";
  document.getElementById("route-total").textContent = formatMoney(subtotal, subscriptionDetails.currency || "usd");
  document.getElementById("route-total-label").textContent = monthlyMode ? "Monthly item subtotal" : "Subtotal";
  const offer = document.getElementById("route-offer");
  const offerCopy = document.getElementById("route-offer-copy");
  offer.hidden = monthlyMode || !offerProduct;
  if (offerProduct && !monthlyMode) {
    offer.classList.toggle("is-applied", Boolean(activeOffer));
    offerCopy.textContent = activeOffer
      ? `${activeOffer.product.offer.label} applied automatically. You save ${formatMoney(discount, activeOffer.product.currency)} before delivery and tax.`
      : `${offerProduct.product.offer.label}: set this item to exactly ${Number(offerProduct.product.offer.requiredQuantity)} cans to apply it automatically.`;
  }

  document.body.classList.toggle("is-monthly-mode", monthlyMode);
  const monthlyChoice = document.getElementById("monthly-choice");
  const monthlyInput = document.getElementById("monthly-mode");
  const monthlyPrice = document.getElementById("monthly-price");
  const recurringPanel = document.getElementById("recurring-consent-panel");
  const recurringConsent = document.getElementById("recurring-consent");
  monthlyChoice.hidden = !subscriptionDetails.eligible;
  monthlyInput.checked = monthlyMode;
  monthlyInput.disabled = state.checkout.busy;
  monthlyPrice.textContent = subscriptionDetails.eligible
    ? `${formatMoney(subscriptionDetails.subtotal, subscriptionDetails.currency)} item subtotal per calendar month; the exact recurring delivery fee appears after address verification`
    : "Monthly pricing is not available for this cart.";
  recurringPanel.hidden = !monthlyMode;
  recurringConsent.checked = monthlyMode && state.purchase.recurringConsent;
  recurringConsent.disabled = state.checkout.busy || !state.checkout.deliveryVerified || !state.checkout.route;
  recurringConsent.required = monthlyMode;
  document.getElementById("recurring-summary").textContent = monthlyMode
    ? state.checkout.deliveryVerified && state.checkout.route
      ? `Monthly item subtotal: ${formatMoney(subscriptionDetails.subtotal, subscriptionDetails.currency)}. Monthly delivery fee: ${formatMoney(state.checkout.route.deliveryFeeAmount, state.checkout.route.currency)}. Applicable tax is calculated before each charge. Manage or cancel before the next charge from your secure link.`
      : "Verify the delivery address first. The exact monthly delivery fee will appear here before you authorize recurring charges."
    : "";

  const checkoutPanel = document.getElementById("checkout-panel");
  checkoutPanel.hidden = count === 0 || !state.commerceAvailable;
  if (!checkoutPanel.hidden && hasMemberCheckoutAccess() && state.checkout.turnstileRequired && !state.checkout.flowReady) {
    renderCheckoutTurnstile();
  }
  const checkoutButton = document.getElementById("checkout-button");
  checkoutButton.disabled = count === 0 || !state.commerceAvailable || !hasMemberCheckoutAccess() || state.checkout.busy ||
    (monthlyMode && state.checkout.deliveryVerified && !state.purchase.recurringConsent) ||
    (state.checkout.turnstileRequired && !state.checkout.flowReady && !state.checkout.turnstileToken);
  checkoutButton.textContent = checkoutButtonLabel();
  if (!hasMemberCheckoutAccess() && !state.checkout.busy) {
    document.getElementById("checkout-note").textContent = "Private checkout opens from a current Snus List drop invite.";
  }
  const checkoutForm = document.getElementById("checkout-details-form");
  checkoutForm.setAttribute("aria-busy", String(state.checkout.busy));
  checkoutForm.inert = state.checkout.busy;
  const route = document.getElementById("checkout-route");
  route.classList.toggle("is-verified", state.checkout.deliveryVerified);
  const exactRouteWindow = state.checkout.route
    ? formatRouteWindow(state.checkout.route.scheduledStart, state.checkout.route.scheduledEnd)
    : "";
  route.textContent = state.checkout.route
    ? `${state.checkout.route.locality || "Colorado route"} \u00b7 ${exactRouteWindow || state.checkout.route.deliveryDay || "Route scheduling follows"} \u00b7 ${formatMoney(state.checkout.route.deliveryFeeAmount, state.checkout.route.currency)} delivery${state.checkout.route.orderCutoff ? ` \u00b7 Order cutoff ${state.checkout.route.orderCutoff}` : ""}`
    : "Delivery fee and route are confirmed after address verification.";
  const addressReview = document.getElementById("checkout-address-review");
  const normalizedAddress = state.checkout.normalizedAddress;
  addressReview.hidden = !state.checkout.deliveryVerified || !normalizedAddress || state.checkout.addressConfirmed;
  addressReview.textContent = normalizedAddress
    ? `Confirm the verified delivery address: ${[normalizedAddress.line1, normalizedAddress.line2, normalizedAddress.city, normalizedAddress.state, normalizedAddress.postalCode].filter(Boolean).join(", ")}.`
    : "";
  renderCheckoutProgress();
  document.querySelectorAll("[data-open-route]").forEach((trigger) => {
    if (!(trigger instanceof HTMLElement)) return;
    trigger.hidden = count === 0;
    if (trigger instanceof HTMLButtonElement) trigger.disabled = count === 0;
    trigger.setAttribute("aria-label", `Cart, ${count} ${count === 1 ? "item" : "items"}`);
    const badge = trigger.querySelector("[data-route-badge]");
    if (badge) badge.textContent = count;
  });
  syncCatalogControls();
}

function syncCatalogControls() {
  document.querySelectorAll("[data-add-product]").forEach((button) => {
    const product = state.products.find((item) => item.sku === button.dataset.addProduct);
    if (!product) return;
    const quantity = state.cart.get(product.sku) || 0;
    const maximum = Number(product.maxQuantity || 12);
    const atMaximum = quantity >= maximum;
    button.disabled = state.checkout.busy || !state.commerceAvailable || !hasMemberCheckoutAccess() || atMaximum;
    button.textContent = state.checkout.busy ? "Checking cart..." : !hasMemberCheckoutAccess() ? memberCheckoutButtonText() : atMaximum ? `Maximum ${maximum}` : quantity > 0 ? `Add another · ${quantity} in cart` : "Add to cart";
    button.title = state.checkout.busy ? "Checkout check in progress." : !hasMemberCheckoutAccess() ? "Private purchasing opens from a current Snus List drop email." : atMaximum ? `Maximum ${maximum} cans available for this product.` : "";
  });
}

async function handleCheckout() {
  const note = document.getElementById("checkout-note");
  const items = [...state.cart.entries()].map(([sku, quantity]) => ({ sku, quantity }));
  if (!items.length || !state.commerceAvailable || state.checkout.busy) return;
  if (!hasMemberCheckoutAccess()) {
    note.textContent = "Private member checkout opens from a current Snus List drop invite.";
    return;
  }
  if (state.purchase.mode === "subscription" && state.checkout.deliveryVerified && !state.purchase.recurringConsent) {
    note.textContent = "Review and accept the monthly renewal authorization to continue.";
    document.getElementById("recurring-consent").focus();
    return;
  }

  state.checkout.busy = true;
  note.textContent = "Checking this cart, delivery route, and eligibility...";
  renderCart();
  let attemptedFlowCreation = false;
  try {
    await hydrateExistingFlow();
    if (state.checkout.paymentState === "reconciling") {
      setCheckoutReturnState(
        "reconciling",
        "Payment status is still being checked",
        "Do not start another payment. Snus Supply is reconciling the previous secure payment session; contact support if this does not clear shortly.",
        true
      );
      note.textContent = "The previous payment session still needs confirmation. No new payment was started.";
      state.checkout.busy = false;
      renderCart();
      focusCheckoutReturn();
      return;
    }
    clearCheckoutReturnState();
    if (!state.checkout.flowReady) {
      if (state.checkout.turnstileRequired && !state.checkout.turnstileToken) {
        note.textContent = "Complete the secure checkout check before continuing.";
        state.checkout.busy = false;
        renderCart();
        document.getElementById("checkout-turnstile-container")?.focus();
        return;
      }
      const flow = await apiFetch("/checkout/flows", {
        method: "POST",
        body: JSON.stringify({
          turnstileToken: state.checkout.turnstileToken || null,
          memberInvite: state.memberInvite
        })
      });
      attemptedFlowCreation = true;
      state.checkout.flowReady = true;
      resetCheckoutTurnstile();
      state.privacyPolicyVersion = flow.privacyPolicyVersion;
      state.termsVersion = flow.termsVersion;
    }

    if (!state.checkout.deliveryVerified) {
      const form = document.getElementById("checkout-details-form");
      if (!form.checkValidity()) {
        state.checkout.busy = false;
        renderCart();
        note.textContent = "Enter the verified recipient and physical Colorado delivery address.";
        form.reportValidity();
        form.querySelector(":invalid")?.focus({ preventScroll: false });
        return;
      }
      const deliveryPayload = checkoutDeliveryPayload(form);
      const deliveryFingerprint = JSON.stringify(deliveryPayload);
      const grant = await apiFetch("/checkout/delivery-grants", {
        method: "POST",
        body: JSON.stringify(deliveryPayload)
      });
      if (deliveryFingerprint !== JSON.stringify(checkoutDeliveryPayload(form))) {
        throw userError("Delivery details changed during verification. Review them and verify the address again.");
      }
      state.checkout.deliveryVerified = grant.verified === true;
      state.checkout.deliveryInputDirty = false;
      state.checkout.addressConfirmed = false;
      state.checkout.normalizedAddress = grant.normalizedAddress || null;
      state.checkout.route = grant.route || null;
      note.textContent = "Review the verified delivery address, then confirm it to continue.";
      state.checkout.busy = false;
      renderCart();
      return;
    }

    if (!state.checkout.addressConfirmed) {
      state.checkout.addressConfirmed = true;
      note.textContent = "Address confirmed. Opening secure 21+ verification.";
      renderCart();
    }

    if (!state.checkout.ageVerified) {
      if (state.checkout.ageStatus === "pending") {
        note.textContent = "Identity verification is still processing. Check again in a moment; no payment has started.";
        state.checkout.busy = false;
        renderCart();
        return;
      }
      const age = await apiFetch("/checkout/age-grants", {
        method: "POST",
        body: JSON.stringify(checkoutIntentPayload(items))
      });
      if (!age.url) throw userError("Identity verification could not be opened.");
      state.checkout.ageStatus = "pending";
      persistPurchaseChoiceForReturn();
      sessionStore.setItem("snus-checkout-return", "pending");
      window.location.assign(age.url);
      return;
    }

    await openPaymentSession(items);
  } catch (error) {
    if (!state.checkout.flowReady && (attemptedFlowCreation || state.checkout.turnstileToken)) resetCheckoutTurnstile();
    if (error.code === "member_invite_required") {
      clearMemberInvite("invalid");
      renderCatalog();
    }
    note.textContent = error.userMessage || "Checkout is unavailable. No payment was made.";
    state.checkout.busy = false;
    renderCart();
  }
}

function checkoutDeliveryPayload(form) {
  const formData = new FormData(form);
  return {
    recipientName: formData.get("recipientName"),
    email: formData.get("email"),
    phone: formData.get("phone"),
    line1: formData.get("line1"),
    line2: formData.get("line2"),
    city: formData.get("city"),
    state: "CO",
    postalCode: formData.get("postalCode"),
    country: "US",
    acceptPolicies: formData.get("acceptPolicies") === "on",
    privacyPolicyVersion: state.privacyPolicyVersion,
    termsVersion: state.termsVersion
  };
}

async function hydrateExistingFlow() {
  try {
    const status = await apiFetch("/checkout/status", { method: "GET" });
    const preserveDeliveryDraft = state.checkout.deliveryInputDirty;
    state.checkout.flowReady = true;
    state.checkout.deliveryVerified = preserveDeliveryDraft ? false : status.delivery?.status === "verified";
    state.checkout.addressConfirmed = preserveDeliveryDraft ? false : state.checkout.addressConfirmed;
    state.checkout.normalizedAddress = preserveDeliveryDraft ? null : status.delivery?.normalizedAddress || state.checkout.normalizedAddress;
    state.checkout.ageVerified = status.age?.status === "verified";
    state.checkout.ageStatus = status.age?.status || null;
    state.checkout.route = preserveDeliveryDraft ? null : status.delivery?.route || state.checkout.route;
    state.checkout.paymentState = status.payment?.state || "not_started";
    restoreCheckoutIntent(status.checkoutIntent);
    return status;
  } catch (error) {
    if (["checkout_flow_required", "checkout_flow_invalid", "checkout_flow_expired"].includes(error.code)) {
      resetCheckoutState({ preservePurchase: error.code === "checkout_flow_required" });
      return null;
    }
    throw error;
  }
}

async function openPaymentSession(items) {
  const note = document.getElementById("checkout-note");
  const mode = state.purchase.mode === "subscription" ? "subscription" : "one_time";
  if (mode === "subscription" && (!state.purchase.recurringConsent || state.purchase.termsVersion !== state.subscriptions.termsVersion)) {
    throw userError("Review and accept the current monthly renewal terms before payment.");
  }
  note.textContent = "Opening processor-hosted payment. Tax is calculated from the verified address.";
  const payload = await apiFetch("/checkout/sessions", {
    method: "POST",
    headers: { "Idempotency-Key": checkoutIdempotencyKey(items) },
    body: JSON.stringify(checkoutIntentPayload(items))
  });
  if (!payload.url) throw userError("The payment provider did not return a secure checkout URL.");
  window.location.assign(payload.url);
}

function checkoutIntentPayload(items) {
  const mode = state.purchase.mode === "subscription" ? "subscription" : "one_time";
  return {
    items,
    mode,
    recurringConsent: mode === "subscription" && state.purchase.recurringConsent,
    subscriptionTermsVersion: mode === "subscription" ? state.purchase.termsVersion : null
  };
}

function restoreCheckoutIntent(intent) {
  const params = new URLSearchParams(window.location.search);
  if ((!params.has("verification") && !params.has("checkout")) || state.cart.size || !intent) return;
  if (!["one_time", "subscription"].includes(intent.mode) || !Array.isArray(intent.items) || !intent.items.length) {
    throw userError("Your saved checkout could not be restored. No payment was made.");
  }
  const restored = new Map();
  for (const item of intent.items) {
    const sku = String(item?.sku || "");
    const quantity = Number(item?.quantity);
    const product = state.products.find((candidate) => candidate.sku === sku);
    if (!product || !Number.isInteger(quantity) || quantity < 1 || quantity > Number(product.maxQuantity || 0) || restored.has(sku)) {
      throw userError("Your saved cart no longer matches the verified catalog. Review current availability before trying again.");
    }
    restored.set(sku, quantity);
  }

  state.cart = restored;
  persistCart();
  if (intent.mode === "subscription") {
    const entries = [...restored.entries()];
    if (
      intent.recurringConsent !== true ||
      intent.subscriptionTermsVersion !== state.subscriptions.termsVersion ||
      !subscriptionCartDetails(entries).eligible
    ) {
      clearPurchaseChoice();
      throw userError("Your cart was restored, but the monthly option needs a fresh review because its availability or terms changed. No payment was made.");
    }
    state.purchase = {
      mode: "subscription",
      recurringConsent: true,
      termsVersion: intent.subscriptionTermsVersion
    };
    persistPurchaseChoiceForReturn();
  } else {
    clearPurchaseChoice();
  }
}

async function resumeCheckoutFromReturn() {
  const params = new URLSearchParams(window.location.search);
  const verification = params.get("verification");
  const checkout = params.get("checkout");
  const hasVerificationReturn = params.has("verification");
  const hasCheckoutReturn = params.has("checkout");
  if (!hasVerificationReturn && !hasCheckoutReturn) return;

  openDialog(cartDrawer);
  const note = document.getElementById("checkout-note");
  if (hasCheckoutReturn) {
    let restoreError = null;
    try { await hydrateExistingFlow(); } catch (error) { restoreError = error; }
    state.checkout.busy = false;
    renderCart();
    const outcome = checkout === "cancelled" ? "cancelled" : checkout === "failed" ? "failed" : "unknown";
    const title = outcome === "cancelled"
      ? "Secure payment was left"
      : outcome === "failed"
        ? "Payment outcome needs review"
        : "Unrecognized payment return";
    let copy = outcome === "cancelled"
      ? "You left the payment page. Snus Supply has not confirmed an order or charge. If you completed payment or see a pending charge, do not try again—check your confirmation email or order status, or contact support."
      : "Snus Supply could not confirm an order or charge from this return. If you completed payment or see a pending charge, do not try again—check your confirmation email or order status, or contact support.";
    if (state.checkout.paymentState === "reconciling") {
      copy = "The previous secure payment session is still being reconciled. Do not try again yet; check your confirmation email or order status, or contact support.";
    } else if (restoreError || !state.cart.size) {
      copy += " This browser could not restore the saved cart, so review current availability before continuing.";
    } else if (state.checkout.paymentState === "resumable") {
      copy += " Your reserved cart is available if you choose to return to secure payment.";
    }
    setCheckoutReturnState(outcome, title, copy, outcome !== "cancelled" || Boolean(restoreError));
    note.textContent = restoreError?.userMessage || (state.checkout.paymentState === "reconciling"
      ? "The previous payment session still needs confirmation. No new payment was started."
      : "Review the payment return notice before continuing.");
    cleanReturnParameters();
    focusCheckoutReturn();
    return;
  }
  if (verification === "cancelled") {
    note.textContent = "21+ verification was cancelled. No payment was started.";
    try { await hydrateExistingFlow(); } catch (error) {
      if (error.userMessage) note.textContent = error.userMessage;
    }
    state.checkout.busy = false;
    renderCart();
    setCheckoutReturnState(
      "verification_cancelled",
      "21+ verification was cancelled",
      "No payment was started. You may continue with the same verified delivery details when you are ready.",
      false
    );
    cleanReturnParameters();
    focusCheckoutReturn();
    return;
  }
  if (verification !== "complete") {
    note.textContent = "This verification return was not recognized. No payment was started.";
    try { await hydrateExistingFlow(); } catch (error) {
      if (error.userMessage) note.textContent = error.userMessage;
    }
    state.checkout.busy = false;
    renderCart();
    setCheckoutReturnState(
      "verification_unknown",
      "Verification status needs review",
      "This return did not contain a recognized completion result. No payment was started; check verification status before continuing.",
      true
    );
    cleanReturnParameters();
    focusCheckoutReturn();
    return;
  }

  state.checkout.busy = true;
  note.textContent = "Confirming the signed 21+ verification result...";
  renderCart();
  try {
    let status = null;
    for (let attempt = 0; attempt < 8; attempt += 1) {
      status = await hydrateExistingFlow();
      if (status?.age?.status === "verified" && status?.delivery?.status === "verified") break;
      if (["failed", "expired"].includes(status?.age?.status)) break;
      await delay(750 + attempt * 250);
    }
    if (status?.age?.status !== "verified" || status?.delivery?.status !== "verified") {
      throw userError(status?.age?.status === "failed"
        ? "Age verification did not pass. No payment was started."
        : "Verification is still processing. Use Check verification status in a moment; your current verification remains active.");
    }
    const items = [...state.cart.entries()].map(([sku, quantity]) => ({ sku, quantity }));
    if (!items.length) throw userError("Your cart is empty. Add the verified items again.");
    clearCheckoutReturnState();
    renderCart();
    cleanReturnParameters();
    await openPaymentSession(items);
  } catch (error) {
    note.textContent = error.userMessage || "Verification could not be confirmed. No payment was started.";
    state.checkout.busy = false;
    renderCart();
    cleanReturnParameters();
  }
}

function renderCheckoutProgress() {
  const steps = {
    address: state.checkout.deliveryVerified ? "complete" : "active",
    age: state.checkout.ageVerified ? "complete" : state.checkout.deliveryVerified ? "active" : "pending",
    payment: state.checkout.returnState ? "attention" : state.checkout.ageVerified ? "active" : "pending"
  };
  document.querySelectorAll("[data-checkout-step]").forEach((element) => {
    const status = steps[element.dataset.checkoutStep];
    element.classList.toggle("is-active", status === "active");
    element.classList.toggle("is-complete", status === "complete");
    element.classList.toggle("is-attention", status === "attention");
    if (status === "active" || status === "attention") element.setAttribute("aria-current", "step");
    else element.removeAttribute("aria-current");
    element.setAttribute("aria-label", `${element.textContent.trim()}, ${status}`);
  });
}

function checkoutButtonLabel() {
  if (!state.commerceAvailable) return "Checkout unavailable";
  if (!hasMemberCheckoutAccess()) return "Member invite required";
  if (state.checkout.busy) return "Checking securely...";
  if (state.checkout.paymentState === "reconciling") return "Check payment status";
  if (state.checkout.returnState === "cancelled" && state.checkout.paymentState === "resumable") return "Return to secure payment";
  if (["failed", "unknown"].includes(state.checkout.returnState)) return "Review payment status";
  if (state.checkout.paymentState === "preparing") return "Check payment status";
  if (state.purchase.mode === "subscription" && state.checkout.deliveryVerified && !state.purchase.recurringConsent) return "Review monthly price & authorize";
  if (state.checkout.ageVerified) return state.purchase.mode === "subscription" ? "Continue to monthly payment" : "Continue to secure payment";
  if (state.checkout.ageStatus === "pending") return "Check verification status";
  if (state.checkout.deliveryVerified && !state.checkout.addressConfirmed) return "Confirm address & verify 21+";
  if (state.checkout.deliveryVerified) return "Continue to 21+ verification";
  return "Verify address & continue";
}

function hasMemberCheckoutAccess() {
  return state.memberInviteStatus === "valid" || state.checkout.flowReady;
}

function memberCheckoutStatusText() {
  if (hasMemberCheckoutAccess()) return "Member checkout open";
  if (state.memberInviteStatus === "checking") return "Checking private drop link…";
  if (state.memberInviteStatus === "error") return "Private drop link could not be verified";
  return "Drop preview · valid private drop link required";
}

function memberCheckoutButtonText() {
  if (hasMemberCheckoutAccess()) return "Add to cart";
  if (state.memberInviteStatus === "checking") return "Checking drop link…";
  if (state.memberInviteStatus === "error") return "Drop link unavailable";
  return "Valid drop link required";
}

async function validateMemberInvite() {
  if (!state.memberInvite) {
    state.memberInviteStatus = "none";
    return false;
  }
  state.memberInviteStatus = "checking";
  try {
    const result = await apiFetch("/member-invites/status", {
      method: "POST",
      body: JSON.stringify({ memberInvite: state.memberInvite })
    });
    if (result.valid === true) {
      state.memberInviteStatus = "valid";
      return true;
    }
    clearMemberInvite("invalid");
    return false;
  } catch {
    state.memberInviteStatus = "error";
    return false;
  }
}

function clearMemberInvite(status = "none") {
  state.memberInvite = null;
  state.memberInviteStatus = status;
  sessionStore.removeItem("snus-member-invite");
}

function checkoutIdempotencyKey(items) {
  const sortedItems = [...items].sort((left, right) => left.sku.localeCompare(right.sku));
  const mode = state.purchase.mode === "subscription" ? "subscription" : "one_time";
  const offerSignature = mode === "one_time" ? sortedItems.map((item) => {
    const offer = state.products.find((product) => product.sku === item.sku)?.offer;
    return offer ? `${offer.id}:${offer.requiredQuantity}` : null;
  }) : [];
  const signature = JSON.stringify({
    items: sortedItems,
    mode,
    offerSignature,
    recurringConsent: mode === "subscription" && state.purchase.recurringConsent,
    subscriptionTermsVersion: mode === "subscription" ? state.purchase.termsVersion : null
  });
  try {
    const stored = JSON.parse(sessionStore.getItem("snus-checkout-key") || "null");
    if (stored?.signature === signature && /^[A-Za-z0-9._:-]{16,200}$/.test(stored.key || "")) return stored.key;
  } catch { /* Replace invalid browser state. */ }
  const key = crypto.randomUUID();
  sessionStore.setItem("snus-checkout-key", JSON.stringify({ signature, key }));
  return key;
}

function compareOfferProducts(left, right) {
  return Number(right.product.offer.priority || 0) - Number(left.product.offer.priority || 0) ||
    String(left.product.offer.id || "").localeCompare(String(right.product.offer.id || ""));
}

function safeProductImage(value) {
  const path = String(value || "");
  if (!/^\/product-reference\/[a-z0-9-]+\.webp$/.test(path)) throw new Error("Invalid product package image path");
  return path;
}

function subscriptionCartDetails(entries) {
  if (!entries.length || !state.subscriptions.available || !state.subscriptions.termsVersion || !state.subscriptions.cadenceDays) {
    return { eligible: false, subtotal: 0, currency: "usd", cadenceDays: null };
  }
  const products = entries.map(([sku, quantity]) => ({
    product: state.products.find((item) => item.sku === sku),
    quantity
  }));
  const eligible = products.every(({ product }) =>
    product?.subscription &&
    product.subscription.termsVersion === state.subscriptions.termsVersion &&
    Number(product.subscription.cadenceDays) === state.subscriptions.cadenceDays &&
    product.subscription.currency === "usd" &&
    Number(product.subscription.unitAmount) > 0
  );
  if (!eligible) return { eligible: false, subtotal: 0, currency: "usd", cadenceDays: state.subscriptions.cadenceDays };
  return {
    eligible: true,
    subtotal: products.reduce((sum, { product, quantity }) => sum + Number(product.subscription.unitAmount) * quantity, 0),
    currency: "usd",
    cadenceDays: state.subscriptions.cadenceDays
  };
}

function persistPurchaseChoiceForReturn() {
  if (state.purchase.mode !== "subscription" || !state.purchase.recurringConsent || !state.purchase.termsVersion) {
    sessionStore.removeItem("snus-purchase-choice");
    return;
  }
  sessionStore.setItem("snus-purchase-choice", JSON.stringify({
    mode: "subscription",
    recurringConsent: true,
    termsVersion: state.purchase.termsVersion
  }));
}

function restorePurchaseChoiceForReturn() {
  const params = new URLSearchParams(window.location.search);
  const returning = params.has("verification") || params.has("checkout");
  if (!returning || sessionStore.getItem("snus-checkout-return") !== "pending") {
    sessionStore.removeItem("snus-purchase-choice");
    return { mode: "one_time", recurringConsent: false, termsVersion: null };
  }
  try {
    const stored = JSON.parse(sessionStore.getItem("snus-purchase-choice") || "null");
    if (
      stored?.mode === "subscription" && stored.recurringConsent === true &&
      /^[A-Za-z0-9._:-]{8,100}$/.test(String(stored.termsVersion || ""))
    ) return stored;
  } catch { /* Fall back to a one-time order. */ }
  return { mode: "one_time", recurringConsent: false, termsVersion: null };
}

function clearPurchaseChoice() {
  state.purchase.mode = "one_time";
  state.purchase.recurringConsent = false;
  state.purchase.termsVersion = null;
  sessionStore.removeItem("snus-purchase-choice");
  sessionStore.removeItem("snus-checkout-key");
}

function restoreCart() {
  try {
    const parsed = JSON.parse(sessionStore.getItem("snus-cart") || "[]");
    if (!Array.isArray(parsed)) return new Map();
    return new Map(parsed.filter(([sku, quantity]) =>
      /^[A-Za-z0-9._-]{1,80}$/.test(String(sku)) && Number.isInteger(quantity) && quantity >= 1 && quantity <= 24
    ));
  } catch {
    return new Map();
  }
}

function persistCart() {
  sessionStore.setItem("snus-cart", JSON.stringify([...state.cart.entries()]));
}

function resetCheckoutState({ preservePurchase = false } = {}) {
  state.checkout.flowReady = false;
  state.checkout.deliveryVerified = false;
  state.checkout.deliveryInputDirty = false;
  state.checkout.addressConfirmed = false;
  state.checkout.normalizedAddress = null;
  state.checkout.ageVerified = false;
  state.checkout.ageStatus = null;
  state.checkout.route = null;
  state.checkout.paymentState = "not_started";
  clearCheckoutReturnState();
  sessionStore.removeItem("snus-checkout-key");
  if (!preservePurchase) {
    clearPurchaseChoice();
    sessionStore.removeItem("snus-checkout-return");
  }
}

function setCheckoutReturnState(kind, title, copy, alert = false) {
  state.checkout.returnState = kind;
  const region = document.getElementById("checkout-return");
  document.getElementById("checkout-return-title").textContent = title;
  document.getElementById("checkout-return-copy").textContent = copy;
  region.classList.toggle("is-alert", alert);
  region.hidden = false;
  const button = document.getElementById("checkout-button");
  if (button) button.textContent = checkoutButtonLabel();
  renderCheckoutProgress();
}

function clearCheckoutReturnState() {
  state.checkout.returnState = null;
  const region = document.getElementById("checkout-return");
  if (!region) return;
  region.hidden = true;
  region.classList.remove("is-alert");
  document.getElementById("checkout-return-title").textContent = "";
  document.getElementById("checkout-return-copy").textContent = "";
}

function focusCheckoutReturn() {
  window.requestAnimationFrame(() => document.getElementById("checkout-return")?.focus({ preventScroll: false }));
}

function cleanReturnParameters() {
  const url = new URL(window.location.href);
  url.searchParams.delete("verification");
  url.searchParams.delete("checkout");
  window.history.replaceState({}, "", `${url.pathname}${url.search}${url.hash}`);
}

function userError(message) {
  const error = new Error(message);
  error.userMessage = message;
  return error;
}

function delay(milliseconds) {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}

async function apiFetch(path, options = {}) {
  const { timeoutMs = 12000, ...requestOptions } = options;
  const method = String(requestOptions.method || "GET").toUpperCase();
  const controller = requestOptions.signal ? null : new AbortController();
  const timeout = controller ? window.setTimeout(() => controller.abort(), timeoutMs) : null;
  let response;
  try {
    response = await fetch(`${config.apiBase}${path}`, {
      credentials: "same-origin",
      cache: method === "GET" ? "default" : "no-store",
      ...requestOptions,
      signal: requestOptions.signal || controller?.signal,
      headers: { "Content-Type": "application/json", ...(requestOptions.headers || {}) }
    });
  } finally {
    if (timeout !== null) window.clearTimeout(timeout);
  }
  let payload = {};
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.code = payload.error;
    error.status = response.status;
    error.userMessage = payload.message;
    throw error;
  }
  return payload;
}

function createSessionStore() {
  const memory = new Map();
  return {
    getItem(key) {
      try {
        const value = window.sessionStorage.getItem(key);
        if (value !== null) memory.set(key, value);
        return value ?? memory.get(key) ?? null;
      } catch {
        return memory.get(key) ?? null;
      }
    },
    setItem(key, value) {
      const normalized = String(value);
      memory.set(key, normalized);
      try { window.sessionStorage.setItem(key, normalized); } catch { /* In-memory state keeps this session usable. */ }
    },
    removeItem(key) {
      memory.delete(key);
      try { window.sessionStorage.removeItem(key); } catch { /* The in-memory copy is already cleared. */ }
    }
  };
}

function captureMemberInvite() {
  const hash = String(window.location.hash || "");
  if (hash.startsWith("#invite=")) {
    const invite = hash.slice("#invite=".length).trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(invite)) sessionStore.setItem("snus-member-invite", invite);
    else sessionStore.removeItem("snus-member-invite");
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}#shop`);
    window.requestAnimationFrame(() => document.getElementById("shop")?.scrollIntoView({ block: "start" }));
  }
  const stored = String(sessionStore.getItem("snus-member-invite") || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(stored)) {
    sessionStore.removeItem("snus-member-invite");
    return null;
  }
  return stored;
}

function openDialog(dialog) {
  if (!dialog.open) dialog.showModal();
}

function formatMoney(amount, currency = "usd") {
  return new Intl.NumberFormat("en-US", { style: "currency", currency: String(currency).toUpperCase() }).format((Number(amount) || 0) / 100);
}

function safeColor(value) {
  return /^#[0-9a-f]{6}$/i.test(value || "") ? value : "#c8d58a";
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  })[character]);
}

function escapeAttribute(value) {
  return escapeHtml(value).replace(/`/g, "&#096;");
}

function showToast(message) {
  window.clearTimeout(toastTimer);
  toast.textContent = message;
  toast.classList.add("is-visible");
  toastTimer = window.setTimeout(() => toast.classList.remove("is-visible"), 3200);
}

function showCustomerStatus(title, copy) {
  if (!customerStatusBanner) return;
  document.getElementById("customer-status-title").textContent = title;
  document.getElementById("customer-status-copy").textContent = copy;
  customerStatusBanner.hidden = false;
  window.requestAnimationFrame(() => customerStatusBanner.focus({ preventScroll: true }));
}

function showFooterSupportContact(value) {
  const supportEmail = String(value || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail)) return;
  const footerSupport = document.getElementById("footer-support");
  const footerSupportLink = document.getElementById("footer-support-link");
  footerSupportLink.textContent = supportEmail;
  footerSupportLink.href = `mailto:${supportEmail}`;
  footerSupport.hidden = false;
  sessionStore.setItem("snus-support-email", supportEmail);
}

function announceCartAdjustment() {
  const present = () => showToast("Your saved cart was updated to match current verified availability.");
  if (ageGate.open) ageGate.addEventListener("close", present, { once: true });
  else present();
}

function cleanWaitlistParameter() {
  const url = new URL(window.location.href);
  url.searchParams.delete("waitlist");
  window.history.replaceState({}, "", `${url.pathname}${url.search}${url.hash}`);
}
