import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildPolicyManifest } from "../scripts/policy-digest.mjs";
import { formatRouteWindow } from "../checkout-route-window.js";
import { financialTerminalView, resolveCheckoutSession, resolveStatusAccess } from "../order-status-state.js";
import { securityHeaders } from "../worker/lib.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const index = readFileSync(resolve(root, "index.html"), "utf8");

test("storefront metadata has durable absolute sharing references and app identity", () => {
  assert.match(index, /<link rel="canonical" href="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:url" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:image" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/og-v2\.jpg" \/>/);
  assert.match(index, /<meta property="og:image:type" content="image\/jpeg" \/>/);
  assert.match(index, /<meta property="og:image:width" content="1731" \/>/);
  assert.match(index, /<meta property="og:image:height" content="909" \/>/);
  assert.match(index, /<meta name="twitter:image:alt"/);
  assert.match(index, /content="Snus Supply is a private 100-person Boulder availability club for verified adults 21\+, built around verified products and scheduled attended local delivery\."/);
  assert.match(index, /<meta property="og:description" content="A private 100-person Boulder club for verified adults 21\+, with exact-product availability and scheduled attended local delivery\." \/>/);
  assert.match(index, /<meta name="twitter:description" content="A private 100-person Boulder club for verified adults 21\+, with exact-product availability and scheduled attended local delivery\." \/>/);
  assert.doesNotMatch(index, /<meta[^>]+content="Join The Snus List/);
  assert.doesNotMatch(index, /<meta[^>]+attended local-delivery service/);
  assert.match(index, /<link rel="icon" type="image\/png" sizes="32x32" href="\.\/favicon-32\.png" \/>/);
  assert.match(index, /<link rel="manifest" href="\.\/site\.webmanifest" \/>/);

  const manifest = JSON.parse(readFileSync(resolve(root, "public", "site.webmanifest"), "utf8"));
  assert.equal(manifest.name, "Snus Supply");
  assert.match(manifest.description, /100-person Boulder availability club/);
  assert.doesNotMatch(manifest.description, /concept/i);
  assert.equal(manifest.theme_color, "#0b1714");
  assert.equal(manifest.icons[0].src, "/icon-192.png");
  assert.equal(manifest.icons[1].src, "/icon-512.png");
  for (const asset of ["favicon-32.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "og-v2.jpg"]) {
    assert.ok(existsSync(resolve(root, "public", asset)), `missing optimized identity asset ${asset}`);
  }
  assert.ok(statSync(resolve(root, "public", "og-v2.jpg")).size < 500_000, "share image should stay below 500 KB");
  assert.equal(existsSync(resolve(root, "public", "og.jpg")), false, "retired research-photo social card must not ship");
  assert.equal(readFileSync(resolve(root, "public", "robots.txt"), "utf8"), "User-agent: *\nDisallow: /\n");
  const staticHeaders = readFileSync(resolve(root, "public", "_headers"), "utf8");
  assert.match(staticHeaders, /^\/\*$/m);
  assert.match(staticHeaders, /^\s+Content-Security-Policy: .*frame-ancestors 'none'/m);
  assert.match(staticHeaders, /^\s+Strict-Transport-Security: max-age=31536000; includeSubDomains$/m);
  assert.match(staticHeaders, /^\s+X-Content-Type-Options: nosniff$/m);
  assert.match(staticHeaders, /^\s+X-Frame-Options: DENY$/m);
  assert.match(staticHeaders, /^\s+X-Robots-Tag: noindex, nofollow, noarchive$/m);
  const staticHeaderMap = new Map(staticHeaders.split("\n").slice(1).filter(Boolean).map((line) => {
    const normalized = line.trim();
    const delimiter = normalized.indexOf(":");
    return [normalized.slice(0, delimiter), normalized.slice(delimiter + 1).trim()];
  }));
  for (const [name, value] of Object.entries(securityHeaders())) {
    assert.equal(staticHeaderMap.get(name), value, `${name} must not drift between API and static responses`);
  }
});

test("production customer documents are routed through the Worker security policy", () => {
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const prepareDist = readFileSync(resolve(root, "scripts", "prepare-dist.mjs"), "utf8");
  const generatedFallback = readFileSync(resolve(root, "worker", "static-pages.generated.js"), "utf8");
  assert.match(worker, /import \{ STATIC_PAGES \} from "\.\/static-pages\.generated\.js"/);
  assert.match(worker, /const staticPage = STATIC_PAGES\[url\.pathname\]/);
  assert.match(worker, /return withStaticAssetHeaders\(new Response/);
  assert.match(prepareDist, /staticPages\[`\/\$\{entry\.name\}`\] = document/);
  assert.match(prepareDist, /if \(entry\.name === "index\.html"\) staticPages\["\/"\] = document/);
  assert.match(prepareDist, /rmSync\(assetPath\)/);
  assert.match(prepareDist, /static-pages\.generated\.js/);
  assert.match(generatedFallback, /Object\.freeze\(\{\}\)/);
});

test("customer-facing identity, Boulder map, and 100-person cap are explicit", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  assert.match(index, /Snus Supply/);
  assert.match(index, /The Snus List stops at 100 people/);
  assert.match(index, /Exactly 100 confirmed people maximum\. A pending request does not reserve a place/);
  assert.doesNotMatch([index, app, story, worker].join("\n"), /\bSnooze (?:Supply|List)\b/i);
  assert.match(index, /100 places total—never more/);
  assert.match(index, /Boulder-area ZIP/);
  assert.match(app, /Boulder, not statewide\./);
  assert.match(story, /BOULDER<small>PLANNED SERVICE AREA<\/small>/);
  assert.match(story, /ELDORA<small>LANDMARK ONLY<\/small>/);
  assert.match(story, /VAIL<small>LANDMARK ONLY<\/small>/);
  assert.match(story, /Colorado landmark · no delivery/);
  assert.doesNotMatch(story, />DEN<|>FOCO<|>GOLDEN</);
  assert.match(story, /container\.querySelector\("\.sw-static-fallback"\)\?\.remove\(\)/);
  assert.match(readFileSync(resolve(root, "styles.css"), "utf8"), /\.product-card:hover \.product-card__image \{ transform: rotate\(-7deg\); \}/);
  assert.match(worker, /const CLUB_CAPACITY = 100/);
  assert.match(worker, /full: waitlist\.full/);
  assert.match(index, /<details class="source-shelf">/);
  assert.doesNotMatch(index, /<details class="source-shelf" open>/);
  assert.match(index, /Explore 15 exact products under review\./);
  assert.match(index, /Research only · not for sale/);
});

test("every customer surface uses the Snus brand", () => {
  const customerFiles = [
    "index.html",
    "legal.html",
    "privacy.html",
    "terms.html",
    "order-confirmation.html",
    "subscription.html",
    "under-21.html",
    "waitlist-action.html",
    "ops.html",
    "app.js",
    "scroll-world.js",
    "order-confirmation.js",
    "subscription.js",
    "ops.js",
    "waitlist-action.js"
  ];
  const legacyPrivatePreviewOrigin = "https://snooze-supply-colorado.jabis2cool.chatgpt.site";

  for (const file of customerFiles) {
    const source = readFileSync(resolve(root, file), "utf8").replaceAll(legacyPrivatePreviewOrigin, "");
    assert.doesNotMatch(source, /\bsnooze\b/i, `${file} must use Snus, never Snooze`);
  }
});

test("source HTML does not reference missing local assets", () => {
  const pages = ["index.html", "legal.html", "privacy.html", "terms.html", "order-confirmation.html", "subscription.html", "ops.html", "under-21.html", "waitlist-action.html"];
  for (const page of pages) {
    const html = readFileSync(resolve(root, page), "utf8");
    for (const [, reference] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
      if (/^(?:https?:|#|mailto:|tel:|data:)/.test(reference)) continue;
      const clean = reference.split(/[?#]/, 1)[0];
      if (!clean) continue;
      const sourceTarget = clean.startsWith("/") ? resolve(root, "public", clean.slice(1)) : resolve(root, dirname(page), clean);
      const publicTarget = resolve(root, "public", clean.replace(/^\.\//, ""));
      assert.ok(existsSync(sourceTarget) || existsSync(publicTarget), `${page} references missing ${reference}`);
    }
  }
});

test("customer callbacks persist visibly and subscription credentials are fragment-only", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const subscription = readFileSync(resolve(root, "subscription.js"), "utf8");
  assert.match(index, /id="customer-status-banner"[^>]*tabindex="-1"[^>]*hidden/);
  assert.match(app, /showCustomerStatus/);
  assert.match(app, /url\.searchParams\.delete\("waitlist"\)/);
  assert.match(subscription, /fragment\.get\("token"\)/);
  assert.doesNotMatch(subscription, /fragment\.get\("token"\) \|\| query\.get\("token"\)/);
  assert.match(subscription, /if \(query\.has\("token"\)\)[\s\S]*sessionStorage\.removeItem\(storageKey\)[\s\S]*return "";/);
  assert.match(subscription, /const fragmentCredentialPresent = fragment\.has\("token"\)/);
  assert.match(subscription, /if \(fragmentCredentialPresent\)[\s\S]*sessionStorage\.removeItem\(storageKey\)[\s\S]*return "";/);
  assert.match(app, /hash\.startsWith\("#invite="\)/);
  assert.match(app, /sessionStore\.setItem\("snus-member-invite", invite\)/);
  assert.match(app, /memberInvite: state\.memberInvite/);
  assert.doesNotMatch(app, /searchParams\.get\("invite"\)/);
  assert.match(app, /function hasMemberCheckoutAccess\(\)[\s\S]*state\.memberInviteStatus === "valid" \|\| state\.checkout\.flowReady/);
  assert.match(app, /apiFetch\("\/member-invites\/status"/);
  assert.match(app, /clearMemberInvite\("invalid"\)/);
  assert.match(app, /if \(state\.commerceAvailable\)[\s\S]*validateMemberInvite\(\)[\s\S]*hydrateExistingFlow\(\)/);
});

test("waitlist email capabilities stay in fragments and are scrubbed before rendering", () => {
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const notifications = readFileSync(resolve(root, "worker", "notifications.js"), "utf8");
  const action = readFileSync(resolve(root, "waitlist-action.js"), "utf8");
  const page = readFileSync(resolve(root, "waitlist-action.html"), "utf8");
  assert.match(worker, /waitlistActionUrl\(publicOrigin, "confirm", confirmationToken\)/);
  assert.match(worker, /waitlistActionUrl\(publicOrigin, "unsubscribe", unsubscribeToken\)/);
  assert.match(worker, /waitlist-action\.html#\$\{action\}=\$\{encodeURIComponent\(token\)\}/);
  assert.doesNotMatch(worker, /confirmationUrl = `\$\{publicOrigin\}\$\{API_PREFIX\}\/waitlist\/confirm\?token=/);
  assert.match(notifications, /waitlist-action\.html#unsubscribe=\$\{encodeURIComponent\(unsubscribeToken\)\}/);
  assert.doesNotMatch(notifications, /waitlist\/unsubscribe\?token=/);
  assert.match(action, /new URLSearchParams\(window\.location\.hash\.slice\(1\)\)/);
  assert.match(action, /window\.history\.replaceState\(null, document\.title, window\.location\.pathname\)/);
  assert.match(action, /queryHadCredential/);
  assert.match(action, /tokenInput\.value = ""/);
  assert.match(page, /<meta name="referrer" content="no-referrer" \/>/);
  assert.match(page, /This club is capped at 100 people/);
  assert.match(page, /JavaScript is required to prepare this private email action\. No list setting was changed\./);
  assert.doesNotMatch(page, /Need help\? Use the contact/);
  assert.match(action, /Confirm email updates/);
});

test("conversion controls and accessible status updates fail closed", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  const styles = readFileSync(resolve(root, "styles.css"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const commerce = readFileSync(resolve(root, "worker", "commerce.js"), "utf8");

  assert.match(worker, /member-invites\/status/);
  assert.match(commerce, /memberInviteStatus[\s\S]*activeMemberForInvite/);
  assert.match(app, /document\.querySelectorAll\("\[data-open-list\]"\)[\s\S]*button instanceof HTMLElement/);
  assert.match(app, /navTarget: "#shop"/);
  assert.match(app, /navTarget: "#delivery"/);
  assert.match(story, /element\(section\.navTarget \? "a" : "button", "sw-nav__item"\)/);
  assert.match(story, /if \(section\.navTarget\) navButton\.href = section\.navTarget/);
  assert.match(index, /<li><span>02<\/span><h3>Verify the address<\/h3>/);
  assert.match(index, /<li><span>03<\/span><h3>Verify 21\+<\/h3>/);
  assert.match(index, /data-retry-signup>Review or use another email<\/button>/);
  assert.match(index, /Its link expires 24 hours after it is issued/);
  assert.match(app, /retryButton\?\.addEventListener\("click"/);
  assert.doesNotMatch(app, /if \(!\(button instanceof HTMLButtonElement\)\) return;/);
  assert.ok(story.indexOf("if (reducedMotion)") < story.indexOf('container.classList.add("sw-root")'));
  assert.match(index, /data-open-list>Join The Snus List<\/a>/);
  assert.match(index, /Receive a private drop link/);
  assert.match(index, /valid link opens member checkout subject to current stock and an approved Boulder route/);
  assert.match(index, /id="shop-mode-copy">Private preview: no product is for sale, reservable, or chargeable from this page\./);
  assert.match(app, /state\.commerceAvailable \? "Shop the verified drop\." : "Preview verified drop availability\."/);
  assert.match(app, /no order or charge was started/);

  assert.doesNotMatch(index, /id="catalog"[^>]*aria-live/);
  assert.doesNotMatch(index, /id="route-lines"[^>]*aria-live/);
  assert.match(index, /id="cart-announcement"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(app, /function announceCart\(message\)/);
  assert.match(app, /controls\.find\(\(button\) => Number\(button\.dataset\.quantity\) === direction && !button\.disabled\)[\s\S]*controls\.find\(\(button\) => !button\.disabled\)/);

  assert.doesNotMatch(styles, /\.planned-card::before/);
  assert.match(styles, /\.planned-card__status/);
  assert.match(app, /status\.textContent = "Research only · not stocked"/);
  assert.match(styles, /\.faq-grid summary \{ display: flex; min-height: 44px/);
  assert.match(styles, /\.text-button \{[\s\S]*min-height: 44px/);
  assert.match(styles, /\.microcopy--dark \{ color: rgb\(7 17 14 \/ 66%\)/);
  assert.match(styles, /\.field em \{[\s\S]*opacity: 0\.72/);
  assert.match(styles, /\.route-steps \{[\s\S]*grid-template-columns: repeat\(3, 1fr\)/);
  assert.match(styles, /\.sw-brand__words small \{ color: rgb\(241 238 229 \/ 62%\)/);
  assert.match(styles, /\.sw-copy__meta \{[\s\S]*color: rgb\(241 238 229 \/ 62%\)/);
  assert.match(app, /element\.setAttribute\("aria-current", "step"\)/);
  assert.doesNotMatch(app, /toggleAttribute\("aria-current"/);
  assert.match(index, /id="turnstile-container"[^>]+aria-label="Secure signup verification"[^>]+tabindex="-1"/);
  assert.match(index, /id="checkout-turnstile-container"[^>]+aria-label="Secure checkout verification"[^>]+tabindex="-1"/);
  assert.match(index, /id="delivery-help"/);
  assert.match(index, /name="postalCode"[^>]+aria-describedby="delivery-help delivery-result"/);
  assert.match(index, /id="age-confirm"[^>]+aria-describedby="age-error age-gate-note"/);
  assert.match(index, /id="checkout-button"[^>]+aria-describedby="checkout-note"/);
  assert.match(app, /querySelector\("button, iframe"\) \|\| turnstileContainer/);
  assert.match(styles, /\.modal__intro \{ min-height: auto; padding: 48px 22px 28px; \}/);
  assert.match(styles, /\.route-steps \{ grid-template-columns: repeat\(3, minmax\(0, 1fr\)\); margin-top: 24px; \}/);
  assert.match(styles, /\.route-steps li \{ min-height: 92px;/);
  assert.match(styles, /env\(safe-area-inset-top\)/);
  assert.match(styles, /env\(safe-area-inset-right\)/);
  assert.match(styles, /env\(safe-area-inset-bottom\)/);
});

test("checkout busy state freezes every cart mutation before asynchronous verification", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  assert.match(index, /id="clear-route"[^>]+disabled/);
  assert.match(app, /const cartLocked = state\.checkout\.busy/);
  assert.match(app, /if \(!quantityButton \|\| quantityButton\.disabled\) return/);
  assert.match(app, /if \(event\.currentTarget\.disabled\) return/);
  assert.match(app, /lines\.setAttribute\("aria-busy", String\(cartLocked\)\)/);
  assert.match(app, /clearRoute\.disabled = count === 0 \|\| cartLocked/);
  assert.match(app, /button\.disabled = state\.checkout\.busy \|\| !state\.commerceAvailable/);
  assert.match(app, /state\.checkout\.busy \? "Checking cart\.\.\."/);
  assert.match(app, /checkoutForm\.inert = state\.checkout\.busy/);
  assert.ok((app.match(/disabled title="Checkout check in progress"/g) || []).length >= 3);
});

test("checkout unlocks the delivery form before reporting invalid fields", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const checkoutStart = app.indexOf("async function handleCheckout()");
  const validationStart = app.indexOf('if (!form.checkValidity())', checkoutStart);
  const unlock = app.indexOf("state.checkout.busy = false", validationStart);
  const rerender = app.indexOf("renderCart()", unlock);
  const report = app.indexOf("form.reportValidity()", validationStart);
  const focus = app.indexOf('form.querySelector(":invalid")?.focus', validationStart);
  assert.ok(checkoutStart >= 0 && validationStart > checkoutStart);
  assert.ok(unlock > validationStart && rerender > unlock && report > rerender && focus > report);
  assert.match(app.slice(validationStart, focus + 100), /note\.textContent = "Enter the verified recipient and physical Colorado delivery address\."/);
});

test("delivery ZIP checks cannot apply a response to an edited ZIP", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  assert.match(app, /const submittedPostalCode = String\(postalInput\.value \|\| ""\)\.trim\(\)/);
  assert.match(app, /postalInput\.readOnly = true/);
  assert.match(app, /body: JSON\.stringify\(\{ postalCode: submittedPostalCode \}\)/);
  assert.match(app, /if \(String\(postalInput\.value \|\| ""\)\.trim\(\) !== submittedPostalCode\) \{[\s\S]*The ZIP changed while checking\. Check the current ZIP again\./);
  assert.match(app, /postalInput\.readOnly = false/);
  assert.match(app, /form\.setAttribute\("aria-busy", "true"\)[\s\S]*form\.removeAttribute\("aria-busy"\)/);
});

test("empty cart controls stay absent until a real cart exists", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  assert.match(index, /class="button button--ink shop-cart-trigger"[^>]+data-open-route hidden disabled/);
  assert.match(story, /class="sw-bag"[^>]+data-open-route hidden disabled/);
  assert.match(app, /document\.querySelectorAll\("\[data-open-route\]"\)[\s\S]*trigger\.hidden = count === 0/);
  assert.match(app, /trigger instanceof HTMLButtonElement\) trigger\.disabled = count === 0/);
  assert.match(app, /cartTrigger instanceof HTMLButtonElement && cartTrigger\.disabled/);
});

test("subscription skip navigation always targets the resolved-state region", () => {
  const subscription = readFileSync(resolve(root, "subscription.html"), "utf8");
  assert.match(subscription, /<a class="skip-link" href="#subscription-state">Skip to renewal status<\/a>/);
  assert.match(subscription, /<section class="subscription-state" id="subscription-state" tabindex="-1" aria-label="Renewal status">/);
  assert.ok(subscription.indexOf('id="subscription-state"') < subscription.indexOf('id="subscription-loading"'));
  assert.ok(subscription.indexOf('id="subscription-state"') < subscription.indexOf('id="subscription-error"'));
  assert.ok(subscription.indexOf('id="subscription-state"') < subscription.indexOf('id="subscription-content"'));
});

test("subscription management fails closed without JavaScript and announces a resolved renewal", () => {
  const subscriptionPage = readFileSync(resolve(root, "subscription.html"), "utf8");
  const subscriptionScript = readFileSync(resolve(root, "subscription.js"), "utf8");
  assert.match(subscriptionPage, /<noscript>[\s\S]*Monthly renewal management needs JavaScript\.[\s\S]*No billing, renewal, payment-method, or cancellation setting was changed\./);
  assert.match(subscriptionPage, /id="subscription-announcement" role="status" aria-live="polite" aria-atomic="true"/);
  assert.match(subscriptionScript, /announceSubscriptionLoaded\(\)/);
  assert.match(subscriptionScript, /Renewal loaded\. \$\{status\}\. Next charge: \$\{nextCharge\}\./);
});

test("storefront metadata stays truthful before and after availability resolves", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  assert.match(index, /<title>Snus Supply \| Private Boulder availability club<\/title>/);
  assert.doesNotMatch(index.match(/<meta[\s\S]+?<\/head>/)?.[0] || "", /signup and checkout are currently off/i);
  assert.match(app, /function syncStorefrontMetadata\(\)/);
  assert.match(app, /state\.storefrontLoaded && state\.commerceAvailable[\s\S]*Snus Supply \| Verified Boulder drop/);
  assert.match(app, /state\.storefrontLoaded && state\.waitlistOpen[\s\S]*Join the Snus List \| Snus Supply/);
  assert.match(app, /meta\[property="og:title"\]/);
  assert.match(app, /meta\[name="twitter:description"\]/);
});

test("customer status and offer labels preserve accessible contrast", () => {
  const styles = readFileSync(resolve(root, "styles.css"), "utf8");
  assert.match(styles, /\.subscription-status\[data-status="past_due"\] \{ color: var\(--ink\); background: var\(--copper\); \}/);
  assert.match(styles, /\.product-card__offer strong \{[^}]*color: var\(--ink\);[^}]*background: var\(--copper\);/);
  assert.match(styles, /\.promo-note span \{[^}]*color: var\(--ink\);[^}]*background: var\(--copper\);/);
  assert.match(styles, /\.order-status-card \.order-support a \{ color: var\(--spruce\);/);
  assert.match(styles, /\.subscription-error \.order-support a \{ color: var\(--chartreuse\);/);
  assert.doesNotMatch(styles, /\n\s*\.order-support a \{/);
});

test("customer support has an API-independent public configuration fallback", () => {
  const config = readFileSync(resolve(root, "config.js"), "utf8");
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const subscription = readFileSync(resolve(root, "subscription.js"), "utf8");
  const confirmation = readFileSync(resolve(root, "order-confirmation.js"), "utf8");
  assert.match(config, /supportEmail:\s*""/);
  assert.match(app, /showFooterSupportContact\(config\.supportEmail\)/);
  assert.match(subscription, /showSupportContact\(config\.supportEmail\)/);
  assert.match(confirmation, /showSupportContact\(config\.supportEmail\)/);
});

test("third-party new-tab links isolate the opener and referrer", () => {
  for (const [anchor] of index.matchAll(/<a\b[^>]*href="https?:\/\/[^>]+>/g)) {
    if (!/target="_blank"/.test(anchor)) continue;
    assert.match(anchor, /rel="[^"]*noopener[^"]*"/);
    assert.match(anchor, /rel="[^"]*noreferrer[^"]*"/);
  }
});

test("no-script and storage-denial states fail closed without breaking the session", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  assert.match(index, /<dialog class="gate" id="age-gate"[^>]* open>/);
  assert.match(index, /<noscript>[\s\S]*No signup, order, or payment can be submitted/);
  assert.doesNotMatch(app, /(?<!window\.)sessionStorage/);
  assert.match(app, /function createSessionStore\(\)/);
  assert.match(app, /catch \{ \/\* In-memory state keeps this session usable\. \*\//);
});

test("payment returns never auto-submit except an exact completed verification callback", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const start = app.indexOf("async function resumeCheckoutFromReturn()");
  const end = app.indexOf("function renderCheckoutProgress()", start);
  const resume = app.slice(start, end);
  assert.match(index, /id="checkout-return"[^>]*role="status"[^>]*aria-live="polite"[^>]*tabindex="-1"/);
  assert.match(resume, /if \(hasCheckoutReturn\) \{/);
  assert.match(resume, /if \(verification !== "complete"\) \{/);
  assert.ok(resume.indexOf('verification !== "complete"') < resume.indexOf("await openPaymentSession(items)"));
  assert.equal((resume.match(/await openPaymentSession\(items\)/g) || []).length, 1);
  assert.doesNotMatch(resume, /No new charge was made|your cart is still here/i);
  assert.match(resume, /has not confirmed an order or charge/);
});

test("delivery verification freezes mutable fields and rejects stale provider responses", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const start = app.indexOf("async function handleCheckout()");
  const end = app.indexOf("async function hydrateExistingFlow()", start);
  const checkout = app.slice(start, end);
  assert.match(app, /checkoutForm\.inert = state\.checkout\.busy/);
  assert.match(checkout, /const deliveryPayload = checkoutDeliveryPayload\(form\)/);
  assert.match(checkout, /const deliveryFingerprint = JSON\.stringify\(deliveryPayload\)/);
  assert.match(checkout, /deliveryFingerprint !== JSON\.stringify\(checkoutDeliveryPayload\(form\)\)/);
  assert.match(checkout, /Delivery details changed during verification/);
  assert.ok(checkout.indexOf("deliveryFingerprint !==") < checkout.indexOf("state.checkout.deliveryVerified ="));
});

test("checkout shows the exact attended Boulder route window before payment", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  assert.match(app, /formatRouteWindow\(state\.checkout\.route\.scheduledStart, state\.checkout\.route\.scheduledEnd\)/);
  assert.match(app, /exactRouteWindow \|\| state\.checkout\.route\.deliveryDay/);
  assert.equal(
    formatRouteWindow(Date.parse("2026-08-07T23:00:00Z"), Date.parse("2026-08-08T02:00:00Z")),
    "Friday, August 7 \u00b7 5:00 PM MDT\u20138:00 PM MDT"
  );
  assert.equal(
    formatRouteWindow(Date.parse("2026-08-08T05:30:00Z"), Date.parse("2026-08-08T08:30:00Z")),
    "Friday, August 7 at 11:30 PM MDT\u2013Saturday, August 8 at 2:30 AM MDT"
  );
  assert.equal(
    formatRouteWindow(Date.parse("2026-11-01T07:30:00Z"), Date.parse("2026-11-01T09:30:00Z")),
    "Sunday, November 1 \u00b7 1:30 AM MDT\u20132:30 AM MST"
  );
  assert.equal(formatRouteWindow("invalid", Date.now()), "");
});

test("order confirmation keeps estimates nonfinal and status capabilities out of URLs", () => {
  const confirmation = readFileSync(resolve(root, "order-confirmation.js"), "utf8");
  const statusState = readFileSync(resolve(root, "order-status-state.js"), "utf8");
  const confirmationHtml = readFileSync(resolve(root, "order-confirmation.html"), "utf8");
  const styles = readFileSync(resolve(root, "styles.css"), "utf8");
  assert.match(confirmation, /Checkout estimate — not a receipt/);
  assert.match(confirmation, /Final charged amount/);
  assert.match(confirmation, /Not yet confirmed/);
  assert.match(confirmation, /Server-confirmed receipt/);
  assert.match(confirmation, /Total charged/);
  assert.match(confirmation, /Net paid/);
  assert.match(confirmation, /Amount reported by Stripe/);
  assert.match(confirmation, /Authorization: `Bearer \$\{statusToken\}`/);
  assert.match(statusState, /new URLSearchParams\(String\(url\.hash/);
  assert.match(confirmation, /resolveStatusAccess\(\{ url: pageUrl, storage: sessionStorage, hasExplicitSession \}\)/);
  assert.match(confirmation, /statusResolution\.conflictingSources/);
  assert.match(confirmation, /persistStatusAccess\(sessionStorage, statusLocator, statusToken\)/);
  assert.match(confirmation, /pageUrl\.hash = ""/);
  assert.match(confirmation, /financialTerminalView\(status\.paymentStatus, deliveryStatus\)/);
  assert.match(confirmation, /No charge was confirmed by the server/);
  assert.match(confirmation, /<dl class="order-receipt__rows">/);
  assert.match(confirmationHtml, /id="order-financial-announcement"[^>]*aria-live="polite"/);
  assert.match(styles, /grid-template-columns: minmax\(0, 1fr\) auto/);
  assert.match(styles, /\.order-receipt__row dd[^}]*white-space: nowrap/);
  assert.doesNotMatch(confirmation, /localStorage/);
  assert.doesNotMatch(confirmation, /orders\/status\?token=/);
});

test("order status access is keyed per order and rejects conflicting or malformed sources", () => {
  const values = new Map();
  const storage = {
    getItem: (key) => values.get(key) || null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key)
  };
  const tokenA = `ost_${"a".repeat(43)}`;
  const tokenB = `ost_${"b".repeat(43)}`;
  const linkA = new URL(`https://shop.example/order-confirmation.html?ref=SS-AAAAAAAAAAAA#token=${tokenA}`);
  const linkB = new URL(`https://shop.example/order-confirmation.html?ref=SS-BBBBBBBBBBBB#token=${tokenB}`);
  assert.equal(resolveStatusAccess({ url: linkA, storage }).value, tokenA);
  assert.equal(resolveStatusAccess({ url: linkB, storage }).value, tokenB);
  assert.equal(resolveStatusAccess({ url: new URL("https://shop.example/order-confirmation.html?ref=SS-AAAAAAAAAAAA"), storage }).value, tokenA);
  assert.equal(resolveStatusAccess({ url: new URL("https://shop.example/order-confirmation.html?ref=SS-BBBBBBBBBBBB"), storage }).value, tokenB);

  const conflict = resolveStatusAccess({
    url: new URL(`https://shop.example/order-confirmation.html?session_id=cs_test_new123&ref=SS-AAAAAAAAAAAA#token=${tokenA}`),
    storage,
    hasExplicitSession: true
  });
  assert.equal(conflict.conflictingSources, true);
  assert.equal(conflict.value, "");
  assert.equal(resolveStatusAccess({ url: new URL("https://shop.example/order-confirmation.html?ref=SS-AAAAAAAAAAAA"), storage }).value, "");

  const malformed = resolveStatusAccess({
    url: new URL("https://shop.example/order-confirmation.html?ref=SS-BBBBBBBBBBBB#token=broken"),
    storage
  });
  assert.equal(malformed.invalidFragment, true);
  assert.equal(resolveStatusAccess({ url: new URL("https://shop.example/order-confirmation.html?ref=SS-BBBBBBBBBBBB"), storage }).value, "");
});

test("order references never fall back to a stale checkout session", () => {
  const values = new Map([["checkout-session", "cs_test_orderB123"]]);
  const storage = {
    getItem: (key) => values.get(key) || null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key)
  };
  const keyed = resolveCheckoutSession({
    queryValue: null,
    storage,
    storageKey: "checkout-session",
    hasStatusSource: true
  });
  assert.equal(keyed.value, "");
  assert.equal(values.has("checkout-session"), false);

  values.set("checkout-session", "cs_test_orderB123");
  const explicitMixed = resolveCheckoutSession({
    queryValue: "cs_test_orderB123",
    storage,
    storageKey: "checkout-session",
    hasStatusSource: true
  });
  assert.equal(explicitMixed.value, "");
  assert.equal(values.has("checkout-session"), false);

  values.set("checkout-session", "cs_test_orderB123");
  const conflict = resolveCheckoutSession({
    queryValue: "cs_test_orderB123",
    storage,
    storageKey: "checkout-session",
    hasStatusSource: true,
    conflictingSources: true
  });
  assert.equal(conflict.value, "");
  assert.equal(values.has("checkout-session"), false);
  const reload = resolveCheckoutSession({
    queryValue: null,
    storage,
    storageKey: "checkout-session",
    hasStatusSource: true
  });
  assert.equal(reload.value, "");
});

test("post-delivery refunds and disputes preserve the completed delivery timeline", () => {
  for (const paymentStatus of ["refunded", "disputed"]) {
    const view = financialTerminalView(paymentStatus, "delivered");
    assert.match(view.message, /after the attended delivery was completed/);
    assert.match(view.deliveryText, /delivery was completed before this financial update/i);
    assert.equal(view.reviewClass, "is-complete");
    assert.equal(view.deliveryClass, "is-complete");
    assert.doesNotMatch(JSON.stringify(view), /No delivery will occur/);
  }
});

test("story exits before the shop and closed list actions lead to persistent recovery", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  assert.match(index, /<a class="skip-link" href="#shop">/);
  assert.match(index, /<section class="store-section" id="shop" aria-labelledby="shop-title" tabindex="-1">/);
  assert.match(story, /container\.classList\.toggle\("is-past", pastStory\)/);
  assert.match(story, /container\.inert = pastStory/);
  assert.match(story, /jumpTo\(index, true\)/);
  assert.doesNotMatch(app, /button\.disabled\s*=\s*!state\.waitlistOpen/);
  assert.doesNotMatch(app, /setAttribute\("aria-disabled", String\(unavailable\)\)/);
  assert.match(app, /button\.setAttribute\("aria-describedby", "list-availability"\)/);
  assert.match(index, /id="list-status-panel" tabindex="-1"/);
  assert.match(index, /data-retry-list hidden>Retry availability<\/button>/);
  assert.match(index, /href="\.\/legal\.html">Read launch status<\/a>/);
  assert.match(app, /showListStatusPanel\(message\)/);
  assert.match(app, /panel\.focus\(\{ preventScroll: true \}\)/);
  assert.match(app, /Retry the availability check below\./);
  assert.match(app, /No information was submitted\./);
  assert.match(app, /Availability updates are currently closed in this private preview\./);
  assert.match(app, /Retry this confirmation link before it expires if a place opens, or request a new link later\./);
  assert.doesNotMatch(app, /remains pending in case a place opens/);
});

test("story art restores exact cited product cans without changing private-preview controls", () => {
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  assert.match(story, /const PRODUCT_TINS =/);
  assert.match(story, /"HELWIT MINT": "\.\/product-reference\/helwit-mint\.webp"/);
  assert.match(story, /"XQS TROPICAL": "\.\/product-reference\/xqs-tropical\.webp"/);
  assert.match(story, /"GLITCH CHERRY COLA": "\.\/product-reference\/glitch-cherry-cola\.webp"/);
  assert.match(story, /"DUNC ICE": "\.\/product-reference\/dunc-ice\.webp"/);
  assert.match(story, /"77 WATERMELON": "\.\/product-reference\/77-watermelon\.webp"/);
  assert.match(story, /tin tin--photo/);
  assert.match(story, /fetchpriority="high"/);
  assert.doesNotMatch(story, /Sweden-picked|STHLM|SEP 03|SKIP · PAUSE|NORDIC/);
  assert.match(story, /PLANNED SERVICE AREA/);
  assert.match(index, /Commercial media rights are not documented/);
  assert.match(index, /Research only · not for sale/);
});

test("checkout requires a private member capability and never restores a stale verified address over edits", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const commerce = readFileSync(resolve(root, "worker", "commerce.js"), "utf8");
  assert.match(app, /Member invite required/);
  assert.match(app, /Valid drop link required/);
  assert.match(app, /Buying requires your private drop link\./);
  assert.match(app, /The Snus List is capped at 100 people\./);
  assert.match(app, /Drop preview · valid private drop link required/);
  assert.match(app, /event\.target\.matches\('\[name="recipientName"\][^']+\[name="postalCode"\]'\)/);
  assert.match(app, /deliveryInputDirty = true/);
  assert.match(app, /const preserveDeliveryDraft = state\.checkout\.deliveryInputDirty/);
  assert.match(app, /deliveryVerified = preserveDeliveryDraft \? false/);
  assert.match(app, /deliveryInputDirty = false/);
  assert.match(commerce, /member_invite_required/);
  assert.match(commerce, /member_email_mismatch/);
  assert.match(commerce, /uq_checkout_member_payable/);
  assert.match(commerce, /uq_checkout_member_active/);
  assert.match(commerce, /member_id = \? AND status IN \('creating', 'created'\)/);
  assert.match(commerce, /subjectMatch === true/);
  assert.match(commerce, /age\.delivery_grant_id !== delivery\.id/);
  assert.doesNotMatch(commerce, /SELECT grant\.\*, zone\.delivery_fee_amount/);
});

test("public GET requests can use short server caches while mutations remain uncached", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  assert.match(app, /cache: method === "GET" \? "default" : "no-store"/);
  assert.match(worker, /PUBLIC_PROBE_CACHE_CONTROL = "public, max-age=5, must-revalidate"/);
  assert.match(worker, /const key = `\$\{url\.pathname\}\|\$\{publicCacheNamespace\(env\)\}`/);
  assert.match(worker, /const publicGetCaches = new WeakMap\(\)/);
  assert.match(worker, /body: response\.body == null \? null : await response\.text\(\)/);
  assert.match(worker, /return new Response\(entry\.body/);
  assert.doesNotMatch(worker, /cached\?\.response|cached\?\.pending|response\.clone\(\)/);
  assert.doesNotMatch(worker, /caches\?\.default|caches\.default/);
  assert.doesNotMatch(worker, /stale-if-error/);
});

test("monthly authorization follows calendar-month language and exact route pricing", () => {
  const surfaces = ["app.js", "index.html", "terms.html", "subscription.html", "subscription.js", "order-confirmation.js"]
    .map((file) => readFileSync(resolve(root, file), "utf8"))
    .join("\n");
  assert.doesNotMatch(surfaces, /every 30 days/i);
  assert.match(surfaces, /once per calendar month/i);
  assert.match(index, /exact recurring delivery fee shown above/);
  assert.match(readFileSync(resolve(root, "app.js"), "utf8"), /recurringConsent\.disabled = state\.checkout\.busy \|\| !state\.checkout\.deliveryVerified/);
});

test("required nicotine warning and policy approval gate are present", () => {
  const controls = readFileSync(resolve(root, "worker", "lib.js"), "utf8");
  assert.match(index, /WARNING: This product contains nicotine\. Nicotine is an addictive chemical\./);
  assert.match(controls, /"final_policies"/);
  assert.match(controls, /"product_media_rights"/);
  assert.doesNotMatch(index, /\bmild\b/i);
});

test("customer policy pages stay honest without exposing owner-only launch checklists", () => {
  const legal = readFileSync(resolve(root, "legal.html"), "utf8");
  const privacy = readFileSync(resolve(root, "privacy.html"), "utf8");
  const terms = readFileSync(resolve(root, "terms.html"), "utf8");
  const config = readFileSync(resolve(root, "config.js"), "utf8");

  assert.doesNotMatch(legal, /owner launch sequence|owner-launch-sequence/i);
  assert.doesNotMatch(privacy, /owner completion record/i);
  assert.doesNotMatch(terms, /owner completion record/i);
  assert.match(legal, /Signup, checkout, promotions, monthly plans, and delivery are closed\./);
  assert.match(legal, /A confirmed place on The Snus List will not guarantee stock or delivery\./);
  assert.match(privacy, /data-policy-status="draft" data-policy-version="preview-2026-08-03"/);
  assert.match(terms, /data-policy-status="draft" data-policy-version="preview-2026-08-03"/);
  assert.match(privacy, /Draft notice only\. Do not activate public data collection/);
  assert.match(terms, /Draft terms only\. Do not activate commerce/);
  assert.match(config, /shipped to every browser: use only a public, monitored mailbox/);
  assert.match(config, /supportEmail:\s*""/);
});

test("route desk scrubs decrypted customer data on lock and browser lifecycle exits", () => {
  const ops = readFileSync(resolve(root, "ops.js"), "utf8");
  assert.match(ops, /window\.addEventListener\("pagehide", \(\) => \{[\s\S]*lockDesk\(\)[\s\S]*scrubSensitiveDesk\(\)/);
  assert.match(ops, /window\.addEventListener\("pageshow", \(event\) => \{[\s\S]*event\.persisted[\s\S]*lockDesk\("Desk locked after navigation\."\)/);
  assert.match(ops, /function lockDesk[\s\S]*state\.orders = \[\][\s\S]*state\.routeSlots = \[\][\s\S]*state\.inventoryLots = \[\][\s\S]*scrubSensitiveDesk\(\)/);
  assert.match(ops, /function scrubSensitiveDesk\(\) \{[\s\S]*orderList\.replaceChildren\(\)[\s\S]*detailPanel\.replaceChildren\(\)[\s\S]*authForm\.reset\(\)/);
  assert.match(ops, /const pendingOpsRequests = new Set\(\)/);
  assert.match(ops, /function invalidateOpsSession\(\) \{[\s\S]*state\.authEpoch \+= 1[\s\S]*controller\.abort\(\)/);
  assert.match(ops, /const authEpoch = state\.authEpoch[\s\S]*if \(authEpoch !== state\.authEpoch \|\| token !== state\.token\) throw staleOpsSessionError\(\)/);
  assert.match(ops, /error\.code = "operator_session_changed"/);
  assert.match(ops, /function isStaleOpsSession\(error\)[\s\S]*operator_session_changed/);
  assert.doesNotMatch(ops, /catch \((?:error|requestError)\) \{\r?\n\s+if \((?:error|requestError)\.status === 401\)/);
  assert.match(ops, /function lockDesk[\s\S]*invalidateOpsSession\(\)[\s\S]*scrubSensitiveDesk\(\)/);
});

test("route desk renders SKU-specific product-media blockers safely", () => {
  const opsHtml = readFileSync(resolve(root, "ops.html"), "utf8");
  const ops = readFileSync(resolve(root, "ops.js"), "utf8");
  assert.match(opsHtml, /id="ops-product-media"/);
  assert.match(ops, /productMediaExceptions/);
  assert.match(ops, /escapeHtml\(item\.displayName\)/);
  assert.match(ops, /escapeHtml\(item\.sku\)/);
  assert.match(ops, /escapeHtml\(item\.evidenceRef\)/);
  assert.match(ops, /Deactivate or renew/);
  assert.match(opsHtml, /id="ops-payment-event-recoveries"/);
  assert.match(ops, /data-retry-payment-event/);
  assert.match(ops, /verified encrypted payload/i);
  assert.match(opsHtml, /id="ops-paid-exception-checkouts"/);
  assert.match(ops, /paidExceptionCheckouts/);
  assert.match(ops, /Unmaterialized paid exceptions/);
  assert.match(ops, /Stripe-authoritative · no local order/);
  assert.match(ops, /Provider refs/);
  assert.match(ops, /exception\.action/);
  assert.match(ops, /data-subscription-access-panel/);
  assert.match(ops, /Secure subscription-management link/);
  assert.match(ops, /current link remains unchanged until the email provider accepts/i);
  assert.match(ops, /internal\/subscriptions\/\$\{encodeURIComponent\(subscriptionId\)\}\/manage-access/);
  assert.match(ops, /Reissue unavailable after cancellation or end/);
  assert.match(ops, /Unresolved notification incidents/);
  assert.match(ops, /Durable after encrypted outbox cleanup/);
  assert.match(ops, /data-resolve-notification/);
  assert.match(ops, /RESOLVE NOTIFICATION/);
  assert.match(ops, /PROVIDER-EVENT/);
  assert.match(ops, /This closes the incident and disables further retry/);
  assert.match(ops, /internal\/notifications\/\$\{encodeURIComponent\(form\.dataset\.notificationQueue\)\}\/\$\{encodeURIComponent\(form\.dataset\.resolveNotification\)\}\/resolve/);
});

test("route desk exposes receipt-backed inventory and evidenced route lifecycle controls", () => {
  const opsHtml = readFileSync(resolve(root, "ops.html"), "utf8");
  const ops = readFileSync(resolve(root, "ops.js"), "utf8");
  assert.match(opsHtml, /id="ops-inventory-receive-form"/);
  assert.match(opsHtml, /Quantity physically counted/);
  assert.match(opsHtml, /Exact package expiry/);
  assert.match(ops, /receiptVerified/);
  assert.match(ops, /UNRECEIPTED/);
  assert.match(opsHtml, /id="ops-route-transition-form"/);
  assert.match(opsHtml, /Closing stops new bookings/);
  assert.match(ops, /availableActions/);
  assert.match(ops, /route-slots\/\$\{encodeURIComponent\(slotId\)\}\/transitions/);
  assert.match(ops, /data-route-reassignment/);
  assert.match(ops, /route-reassignments/);
  assert.match(ops, /original slot, reservation history, payment, and inventory records remain preserved/i);
  assert.match(ops, /route window missed without dispatch/i);
  assert.match(ops, /ROUTE INELIGIBLE/);
  assert.match(ops, /routeEligible/);
  assert.match(ops, /delivery permit expires before route end/);
  assert.match(ops, /openRosteredRoutes/);
  const operations = readFileSync(resolve(root, "worker", "operations.js"), "utf8");
  assert.match(operations, /Post-payment delivery recovery/);
  assert.match(operations, /ineligible_booked_routes/);
  assert.match(opsHtml, /id="ops-inventory-blockers"/);
  assert.match(ops, /Terminal allocation unresolved/);
  assert.match(ops, /data-inventory-order-id/);
  assert.match(ops, /"cancelled", "refunded", "disputed"/);
  assert.match(ops, /Evidence reference/);
  assert.match(opsHtml, /id="ops-provider-probe"/);
  assert.match(ops, /provider-probes\/stripe-webhook/);
  assert.match(opsHtml, /id="ops-commerce-pause-form"/);
  assert.match(opsHtml, /Pause new checkout now/);
  assert.match(ops, /internal\/commerce\/pause/);
  assert.match(ops, /PAUSE NEW CHECKOUT/);
  assert.match(ops, /startsAtLocal: values\.get\("startsAt"\)/);
  assert.match(ops, /endsAtLocal: values\.get\("endsAt"\)/);
  assert.match(ops, /cutoffAtLocal: values\.get\("cutoffAt"\)/);
  assert.match(opsHtml, /name="employeeEligibilityId"/);
  assert.match(opsHtml, /name="retailLicenseEvidenceId"/);
  assert.match(opsHtml, /name="deliveryPermitEvidenceId"/);
  assert.match(ops, /employeeEligibilityId: values\.get\("employeeEligibilityId"\)/);
  assert.match(ops, /retailLicenseEvidenceId: values\.get\("retailLicenseEvidenceId"\)/);
  assert.match(ops, /deliveryPermitEvidenceId: values\.get\("deliveryPermitEvidenceId"\)/);
  assert.match(ops, /confirmed: values\.get\("confirmed"\) === "on"/);
  assert.match(ops, /name="nonEventEvidenceRef"/);
  assert.match(ops, /nonEventConfirmed: values\.get\("nonEventConfirmed"\) === "on"/);
  assert.match(ops, /name="handoffNonEventEvidenceRef"/);
  assert.match(ops, /handoffNonEventConfirmed = values\.get\("handoffNonEventConfirmed"\) === "on"/);
  assert.match(ops, /const restoreQueueFocus = orderList\.contains\(document\.activeElement\)/);
  assert.match(ops, /replacement\?\.focus\(\{ preventScroll: true \}\)/);
  assert.match(ops, /timeZone: "America\/Denver"/);
  assert.match(ops, /timeZone: "America\/Denver",\s*year: "numeric"/);
});

test("renewal maintenance rotates discovery and cannot starve paid recovery", () => {
  const subscriptions = readFileSync(resolve(root, "worker", "subscriptions.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const operations = readFileSync(resolve(root, "worker", "operations.js"), "utf8");
  const schema = readFileSync(resolve(root, "db", "schema.ts"), "utf8");
  assert.match(schema, /renewalScanAt: integer\("renewal_scan_at"/);
  assert.match(subscriptions, /RENEWAL_PAY_SAFETY_MS = 5 \* 60 \* 1000/);
  assert.match(subscriptions, /RENEWAL_DISCOVERY_LOOKAHEAD_MS = 15 \* 60 \* 1000/);
  assert.match(subscriptions, /discoverSubscriptionRenewalInvoices\(env, limit = 10\)/);
  assert.match(worker, /discoverSubscriptionRenewalInvoices\(env, 10\)/);
  assert.match(subscriptions, /ORDER BY COALESCE\(renewal_scan_at, 0\), COALESCE\(next_charge_at, 0\), id LIMIT \?/);
  assert.match(subscriptions, /finally \{[\s\S]*UPDATE subscriptions SET renewal_scan_at = \?/);
  assert.match(operations, /upcoming_unscanned_renewals/);
  assert.match(operations, /overdue_unscanned_renewals/);
  assert.match(operations, /overdueUnscannedRenewals \? "blocked" : upcomingUnscannedRenewals \? "warning" : "ready"/);
  assert.match(subscriptions, /ORDER BY CASE status WHEN 'paid' THEN 0 WHEN 'void_dispatching' THEN 1 ELSE 2 END/);
  assert.match(subscriptions, /subscription_pay_provider_indeterminate[\s\S]*UPDATE subscription_renewal_attempts SET lease_until = \?, updated_at = \?/);
});

test("every displayed pouch uses an exact cited product package image", () => {
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const manifest = JSON.parse(readFileSync(resolve(root, "public", "product-reference", "catalog.json"), "utf8"));
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.auditedAt, "2026-08-03");
  assert.equal(manifest.usage.status, "research_only");
  assert.equal(manifest.usage.commercialRights, "not_documented");
  assert.equal(manifest.usage.federalMarketingAuthority, "not_documented");
  assert.match(manifest.usage.authoritySourceUrl, /^https:\/\/www\.fda\.gov\//);
  assert.match(index, /A source listing does not establish our stock, federal marketing authority/);
  assert.equal(manifest.products.length, 15);
  assert.equal(manifest.products.filter((product) => product.federalMarketingAuthority === "documented").length, 0);
  assert.ok(manifest.products.every((product) => product.federalMarketingAuthority === "not_documented"));
  assert.equal(new Set(manifest.products.map((product) => product.distributorSku)).size, 15);
  assert.equal(new Set(manifest.products.map((product) => product.sourcePageUrl)).size, 15);
  assert.equal(new Set(manifest.products.map((product) => product.localAsset)).size, 15);
  const references = [...index.matchAll(/src="\.\/product-reference\/([a-z0-9-]+\.webp)"/g)].map((match) => match[1]);
  assert.equal(new Set(references).size, 15);
  for (const name of new Set(references)) assert.ok(existsSync(resolve(root, "public", "product-reference", name)), `missing product photo ${name}`);
  for (const product of manifest.products) {
    assert.match(product.sourceImageSha256, /^[a-f0-9]{64}$/);
    assert.match(product.localAssetSha256, /^[a-f0-9]{64}$/);
    const asset = resolve(root, "public", product.localAsset.replace(/^\//, ""));
    assert.ok(existsSync(asset), `manifest references missing ${product.localAsset}`);
    assert.equal(createHash("sha256").update(readFileSync(asset)).digest("hex"), product.localAssetSha256);
    assert.ok(index.includes(`href="${product.sourcePageUrl}"`), `missing source link for ${product.displayName}`);
    assert.ok(index.includes(`src=".${product.localAsset}"`), `missing research image for ${product.displayName}`);
    assert.ok(worker.includes(product.distributorSku), `missing server SKU mapping for ${product.displayName}`);
    assert.ok(worker.includes(`"${product.displayName}"`), `missing server identity mapping for ${product.displayName}`);
  }
  const storyReferences = [...story.matchAll(/"\.\/product-reference\/([a-z0-9-]+\.webp)"/g)].map((match) => match[1]);
  assert.deepEqual(new Set(storyReferences), new Set([
    "helwit-mint.webp",
    "xqs-tropical.webp",
    "glitch-cherry-cola.webp",
    "dunc-ice.webp",
    "77-watermelon.webp"
  ]));
  for (const name of storyReferences) assert.ok(existsSync(resolve(root, "public", "product-reference", name)), `missing story product photo ${name}`);
  assert.equal(new Set([...index.matchAll(/href="https:\/\/snusme\.io\/(?:ca\/)?[^"#]+\.html"/g)].map((match) => match[0])).size, 15);
  assert.equal((index.match(/View source on SnusMe/g) || []).length, 15);
  assert.match(readFileSync(resolve(root, "app.js"), "utf8"), /Research only · not stocked/);
  assert.match(readFileSync(resolve(root, "styles.css"), "utf8"), /\.planned-card__status/);
  assert.doesNotMatch(`${index}\n${story}`, /BIRCH MINT|JUNIPER|DARK ROAST|NORTH STAR|HOUSE PICK/);
  assert.match(worker, /packageImageForCatalogRow/);
  assert.match(worker, /display_name[^}]+reference\[0\]/s);
  assert.match(index, /Exact product photography from the cited SnusMe listings/);
  assert.match(index, /product-reference\/catalog\.json/);
});

test("policy release metadata fingerprints the exact coordinated draft bundle", () => {
  const release = buildPolicyManifest(root);
  assert.equal(release.schemaVersion, 1);
  assert.equal(release.status, "draft");
  assert.match(release.sha256, /^[a-f0-9]{64}$/);
  assert.equal(release.evidenceRef, `policy-sha256:${release.sha256}`);
  assert.deepEqual(release.documents.map(({ kind, status, version }) => ({ kind, status, version })), [
    { kind: "privacy", status: "draft", version: "preview-2026-08-03" },
    { kind: "terms", status: "draft", version: "preview-2026-08-03" }
  ]);
});
