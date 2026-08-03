const config = window.SNOOZE_CONFIG || { apiBase: "/api/v1" };

const story = {
  brand: { name: "Snooze Supply", href: "#world" },
  cta: { label: "Join the List" },
  sceneScroll: 1.42,
  crossfade: 0.22,
  sections: [
    {
      id: "supply",
      label: "The Supply",
      navLabel: "Supply",
      accent: "#c8d58a",
      art: { type: "origin" },
      scroll: 1.72,
      linger: 0.2,
      eyebrow: "A Colorado availability list",
      title: "Sweden-picked. Colorado-dropped.",
      body: "A private, adults-only service built around verified products and scheduled local delivery in approved Colorado areas.",
      tags: ["Adults 21+", "Colorado only", "Attended delivery"],
      cta: {
        primary: { label: "Join The Snooze List", href: "#list", action: "open-list" },
        secondary: { label: "Check availability", href: "#shop" }
      }
    },
    {
      id: "list",
      label: "The Snooze List",
      navLabel: "The List",
      accent: "#8da9a2",
      art: { type: "vault" },
      eyebrow: "Low-key by design",
      title: "The good list, without the noise.",
      body: "Join for verified drop and service-area updates. No street address, birth date, ID, or payment details are needed.",
      tags: ["No purchase required", "Minimal data", "Unsubscribe anytime"],
      cta: { primary: { label: "Join the list", href: "#list", action: "open-list" } }
    },
    {
      id: "catalog",
      label: "The Catalog",
      navLabel: "Shop",
      accent: "#c9794b",
      art: { type: "finder" },
      eyebrow: "Exact products only",
      title: "Nothing goes live on vibes alone.",
      body: "Products appear only when the exact SKU, source, authority, price, tax class, and available inventory are verified server-side.",
      tags: ["Exact strength", "Exact format", "Live inventory"],
      cta: { primary: { label: "See current availability", href: "#shop" } }
    },
    {
      id: "route",
      label: "The Route",
      navLabel: "Delivery",
      accent: "#aabfcc",
      art: { type: "route" },
      eyebrow: "Colorado, attended",
      title: "A real handoff, every time.",
      body: "A verified adult employee delivers inside an approved service area and checks government ID at the door. No shipping or unattended drop-offs.",
      tags: ["Scheduled windows", "Employee delivery", "ID at handoff"],
      cta: { primary: { label: "Check your ZIP", href: "#shop" } }
    },
    {
      id: "monthly",
      label: "Northbound",
      navLabel: "Updates",
      accent: "#c8d58a",
      art: { type: "monthly" },
      scroll: 1.65,
      linger: 0.25,
      eyebrow: "Availability, not pressure",
      title: "Hear about the drop. Choose for yourself.",
      body: "Get occasional availability updates now. Promotions and recurring orders stay off until their pricing, terms, and customer controls are complete.",
      tags: ["No fake urgency", "No pre-checked renewal", "Clear terms"],
      cta: { primary: { label: "Join The Snooze List", href: "#list", action: "open-list" } }
    }
  ],
  connectors: []
};

window.mountScrollWorld(document.getElementById("world"), story);

const state = {
  products: [],
  cart: new Map(),
  commerceAvailable: false,
  waitlistOpen: false,
  consentVersion: "waitlist-2026-08-02",
  storefrontLoaded: false
};

const catalog = document.getElementById("catalog");
const cartDrawer = document.getElementById("route-drawer");
const listModal = document.getElementById("list-modal");
const ageGate = document.getElementById("age-gate");
const toast = document.getElementById("toast");
let toastTimer;

setupDialogs();
setupAgeGate();
setupWaitlist();
setupDeliveryCheck();
setupCart();
document.getElementById("copyright-year").textContent = String(new Date().getFullYear());
loadStorefront();

const waitlistStatus = new URLSearchParams(window.location.search).get("waitlist");
if (waitlistStatus === "confirmed") showToast("Your Snooze List email is confirmed.");
if (waitlistStatus === "unsubscribed") showToast("You have been unsubscribed from The Snooze List.");

async function loadStorefront() {
  try {
    const payload = await apiFetch("/storefront", { method: "GET" });
    state.products = Array.isArray(payload.products) ? payload.products : [];
    state.commerceAvailable = payload.commerce?.available === true;
    state.waitlistOpen = payload.waitlist?.open === true;
    state.consentVersion = payload.waitlist?.consentVersion || state.consentVersion;
    if (payload.waitlist?.turnstileSiteKey) setupTurnstile(payload.waitlist.turnstileSiteKey);
    state.storefrontLoaded = true;
    renderCatalog(payload.commerce?.message);
  } catch (error) {
    state.storefrontLoaded = false;
    renderCatalog("Private preview is online. Verified inventory is not connected yet.");
  }
  renderCart();
}

function renderCatalog(message = "") {
  const status = document.getElementById("catalog-status");
  status.textContent = state.commerceAvailable ? "Checkout available" : "Checkout is off";
  status.classList.toggle("is-live", state.commerceAvailable);

  if (!state.products.length) {
    catalog.innerHTML = `
      <div class="catalog-empty">
        <span class="catalog-empty__mark" aria-hidden="true">SS</span>
        <h3>No verified drop is live right now.</h3>
        <p>${escapeHtml(message || "Join the list for verified availability updates. No product is reserved by joining.")}</p>
        <button class="button button--ink" type="button" data-open-list>Get availability updates</button>
      </div>`;
    return;
  }

  catalog.innerHTML = state.products.map((product) => `
    <article class="product-card" style="--product-color:${safeColor(product.color)};--product-ink:#07110e">
      <div class="product-card__visual" aria-hidden="true">
        <div class="product-card__can"><span>${escapeHtml(product.brand)}<br>${escapeHtml(product.displayName).toUpperCase()}</span></div>
      </div>
      <div class="product-card__meta">
        <small>${escapeHtml(product.countryOfManufacture)} | ${escapeHtml(product.format)}</small>
        <h3>${escapeHtml(product.displayName)}</h3>
        <p>${escapeHtml(product.strengthLabel)} | ${escapeHtml(product.pouchCountLabel)} | ${escapeHtml(product.flavor)}</p>
        <div class="product-card__foot">
          <span class="product-card__price">${formatMoney(product.unitAmount, product.currency)}</span>
          <button class="product-card__add" type="button" data-add-product="${escapeAttribute(product.sku)}" ${state.commerceAvailable ? "" : "disabled"}>Add to cart</button>
        </div>
      </div>
    </article>
  `).join("");
}

function setupDialogs() {
  document.addEventListener("click", (event) => {
    const listTrigger = event.target.closest("[data-open-list]");
    const cartTrigger = event.target.closest("[data-open-route]");
    const closeTrigger = event.target.closest("[data-close-dialog]");

    if (listTrigger) {
      event.preventDefault();
      openDialog(listModal);
    }
    if (cartTrigger) {
      event.preventDefault();
      openDialog(cartDrawer);
    }
    if (closeTrigger) closeTrigger.closest("dialog")?.close();
  });
}

function setupAgeGate() {
  const form = document.getElementById("age-form");
  const confirmation = document.getElementById("age-confirm");
  const error = document.getElementById("age-error");

  ageGate.addEventListener("cancel", (event) => {
    if (sessionStorage.getItem("snooze-age-gate") !== "passed") event.preventDefault();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!confirmation.checked) {
      error.textContent = "Confirm that you are at least 21 to enter.";
      confirmation.focus();
      return;
    }
    sessionStorage.setItem("snooze-age-gate", "passed");
    ageGate.close();
  });

  if (sessionStorage.getItem("snooze-age-gate") !== "passed") openDialog(ageGate);
}

function setupWaitlist() {
  const form = document.getElementById("signup-form");
  const success = document.getElementById("signup-success");
  const error = document.getElementById("signup-error");
  const submitButton = form.querySelector("button[type='submit']");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";

    if (!form.checkValidity()) {
      error.textContent = "Enter a valid email and five-digit Colorado ZIP, then confirm age and email consent.";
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
      submitButton.textContent = "Join The Snooze List";
    }
  });

  listModal.addEventListener("close", () => {
    if (!success.hidden) {
      form.hidden = false;
      success.hidden = true;
      submitButton.disabled = false;
      submitButton.textContent = "Join The Snooze List";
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
      result.textContent = "Enter a five-digit ZIP.";
      form.reportValidity();
      return;
    }
    const button = form.querySelector("button");
    button.disabled = true;
    result.textContent = "Checking service area...";
    try {
      const payload = await apiFetch("/delivery/eligibility", {
        method: "POST",
        body: JSON.stringify({ postalCode: new FormData(form).get("postalCode") })
      });
      result.textContent = payload.eligible
        ? `Delivery is currently available in ${payload.postalCode}. ${payload.deliveryDay ? `Typical route: ${payload.deliveryDay}.` : ""}`
        : `That ZIP is not in an active route yet. Join the list and we will let you know if it opens.`;
      result.classList.add(payload.eligible ? "is-success" : "is-neutral");
    } catch (error) {
      result.textContent = "Service-area checking is temporarily unavailable.";
    } finally {
      button.disabled = false;
    }
  });
}

function setupTurnstile(siteKey) {
  const container = document.getElementById("turnstile-container");
  if (!container || container.dataset.ready === "true") return;
  container.hidden = false;
  container.dataset.ready = "true";
  const render = () => window.turnstile?.render(container, {
    sitekey: siteKey,
    theme: "light",
    callback: (token) => { document.querySelector('input[name="turnstileToken"]').value = token; },
    "expired-callback": () => { document.querySelector('input[name="turnstileToken"]').value = ""; }
  });
  if (window.turnstile) {
    render();
    return;
  }
  window.onTurnstileReady = render;
  const script = document.createElement("script");
  script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onTurnstileReady&render=explicit";
  script.async = true;
  script.defer = true;
  document.head.appendChild(script);
}

function setupCart() {
  catalog.addEventListener("click", (event) => {
    const addButton = event.target.closest("[data-add-product]");
    if (!addButton || addButton.disabled) return;
    changeQuantity(addButton.dataset.addProduct, 1);
    showToast("Added to cart.");
  });

  document.getElementById("route-lines").addEventListener("click", (event) => {
    const quantityButton = event.target.closest("[data-quantity]");
    if (!quantityButton) return;
    changeQuantity(quantityButton.dataset.productId, Number(quantityButton.dataset.quantity));
  });

  document.getElementById("clear-route").addEventListener("click", () => {
    state.cart.clear();
    renderCart();
  });
  document.getElementById("checkout-button").addEventListener("click", handleCheckout);
}

function changeQuantity(sku, delta) {
  const product = state.products.find((item) => item.sku === sku);
  if (!product) return;
  const current = state.cart.get(sku) || 0;
  const next = Math.max(0, Math.min(product.maxQuantity || 12, current + delta));
  if (next) state.cart.set(sku, next);
  else state.cart.delete(sku);
  renderCart();
}

function renderCart() {
  const lines = document.getElementById("route-lines");
  const entries = [...state.cart.entries()];
  const count = entries.reduce((sum, [, quantity]) => sum + quantity, 0);
  const subtotal = entries.reduce((sum, [sku, quantity]) => {
    const product = state.products.find((item) => item.sku === sku);
    return sum + (product?.unitAmount || 0) * quantity;
  }, 0);

  lines.innerHTML = entries.length ? entries.map(([sku, quantity]) => {
    const product = state.products.find((item) => item.sku === sku);
    return `<div class="route-line-item">
      <strong>${escapeHtml(product.displayName)}</strong>
      <span>${formatMoney(product.unitAmount, product.currency)} &times; ${quantity}</span>
      <div class="quantity-stepper" aria-label="Quantity for ${escapeAttribute(product.displayName)}">
        <button type="button" data-product-id="${escapeAttribute(sku)}" data-quantity="-1" aria-label="Remove one">&minus;</button>
        <output>${quantity}</output>
        <button type="button" data-product-id="${escapeAttribute(sku)}" data-quantity="1" aria-label="Add one">+</button>
      </div>
    </div>`;
  }).join("") : '<p class="empty-state">Your cart is empty.</p>';

  document.getElementById("route-count").textContent = `${count} ${count === 1 ? "item" : "items"}`;
  document.getElementById("route-total").textContent = formatMoney(subtotal, "usd");
  const checkoutButton = document.getElementById("checkout-button");
  checkoutButton.disabled = count === 0 || !state.commerceAvailable;
  checkoutButton.textContent = state.commerceAvailable ? "Continue to secure checkout" : "Checkout unavailable";
  document.querySelectorAll("[data-route-badge]").forEach((badge) => { badge.textContent = count; });
}

async function handleCheckout() {
  const button = document.getElementById("checkout-button");
  const note = document.getElementById("checkout-note");
  const items = [...state.cart.entries()].map(([sku, quantity]) => ({ sku, quantity }));
  if (!items.length || !state.commerceAvailable) return;

  button.disabled = true;
  button.textContent = "Opening secure checkout...";
  try {
    const payload = await apiFetch("/checkout/sessions", {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify({ items, mode: "one_time" })
    });
    if (!payload.url) throw new Error("Checkout URL missing");
    window.location.assign(payload.url);
  } catch (error) {
    note.textContent = error.userMessage || "Checkout is unavailable. No payment was made.";
    button.disabled = false;
    button.textContent = "Continue to secure checkout";
  }
}

async function apiFetch(path, options = {}) {
  const response = await fetch(`${config.apiBase}${path}`, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) }
  });
  let payload = {};
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) {
    const error = new Error(payload.error || `Request failed (${response.status})`);
    error.userMessage = payload.message;
    throw error;
  }
  return payload;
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
