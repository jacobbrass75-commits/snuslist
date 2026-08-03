import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildPolicyManifest } from "../scripts/policy-digest.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const index = readFileSync(resolve(root, "index.html"), "utf8");

test("storefront metadata has durable absolute sharing references and app identity", () => {
  assert.match(index, /<link rel="canonical" href="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:url" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:image" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/og\.jpg" \/>/);
  assert.match(index, /<meta property="og:image:width" content="1200" \/>/);
  assert.match(index, /<meta property="og:image:height" content="628" \/>/);
  assert.match(index, /<meta name="twitter:image:alt"/);
  assert.match(index, /<link rel="icon" type="image\/png" sizes="32x32" href="\.\/favicon-32\.png" \/>/);
  assert.match(index, /<link rel="manifest" href="\.\/site\.webmanifest" \/>/);

  const manifest = JSON.parse(readFileSync(resolve(root, "public", "site.webmanifest"), "utf8"));
  assert.equal(manifest.name, "Snus Supply");
  assert.equal(manifest.theme_color, "#0b1714");
  assert.equal(manifest.icons[0].src, "/icon-192.png");
  assert.equal(manifest.icons[1].src, "/icon-512.png");
  for (const asset of ["favicon-32.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png", "og.jpg"]) {
    assert.ok(existsSync(resolve(root, "public", asset)), `missing optimized identity asset ${asset}`);
  }
  assert.equal(readFileSync(resolve(root, "public", "robots.txt"), "utf8"), "User-agent: *\nDisallow: /\n");
});

test("customer-facing identity, Boulder map, and 100-person cap are explicit", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  assert.match(index, /Snus Supply/);
  assert.match(index, /The Snus List stops at 100 people/);
  assert.match(index, /100 places total—never more/);
  assert.match(app, /Boulder, not statewide\./);
  assert.match(story, /BOULDER<small>ACTIVE DELIVERY AREA<\/small>/);
  assert.match(story, /ELDORA<small>LANDMARK ONLY<\/small>/);
  assert.match(story, /VAIL<small>LANDMARK ONLY<\/small>/);
  assert.match(story, /Colorado landmark · no delivery/);
  assert.doesNotMatch(story, />DEN<|>FOCO<|>GOLDEN</);
  assert.match(worker, /const CLUB_CAPACITY = 100/);
  assert.match(worker, /full: waitlist\.full/);
});

test("source HTML does not reference missing local assets", () => {
  const pages = ["index.html", "legal.html", "privacy.html", "terms.html", "order-confirmation.html", "subscription.html", "ops.html"];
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

test("story exits before the shop and closed list actions remain explainable", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  assert.match(story, /container\.classList\.toggle\("is-past", pastStory\)/);
  assert.match(story, /container\.inert = pastStory/);
  assert.match(story, /jumpTo\(index, true\)/);
  assert.doesNotMatch(app, /button\.disabled\s*=\s*!state\.waitlistOpen/);
  assert.match(app, /button\.setAttribute\("aria-disabled", String\(unavailable\)\)/);
  assert.match(app, /No information was submitted\./);
  assert.match(app, /Availability updates are currently closed in this private preview\./);
});

test("required nicotine warning and policy approval gate are present", () => {
  const controls = readFileSync(resolve(root, "worker", "lib.js"), "utf8");
  assert.match(index, /WARNING: This product contains nicotine\. Nicotine is an addictive chemical\./);
  assert.match(controls, /"final_policies"/);
  assert.match(controls, /"product_media_rights"/);
  assert.doesNotMatch(index, /\bmild\b/i);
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
});

test("every displayed pouch uses an exact cited product package image", () => {
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  const worker = readFileSync(resolve(root, "worker", "index.js"), "utf8");
  const manifest = JSON.parse(readFileSync(resolve(root, "public", "product-reference", "catalog.json"), "utf8"));
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.auditedAt, "2026-08-03");
  assert.equal(manifest.usage.status, "research_only");
  assert.equal(manifest.usage.commercialRights, "not_documented");
  assert.equal(manifest.products.length, 15);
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
  for (const [, name] of story.matchAll(/"\.\/product-reference\/([a-z0-9-]+\.webp)"/g)) {
    assert.ok(existsSync(resolve(root, "public", "product-reference", name)), `story references missing product photo ${name}`);
  }
  assert.equal(new Set([...index.matchAll(/href="https:\/\/snusme\.io\/(?:ca\/)?[^"#]+\.html"/g)].map((match) => match[0])).size, 15);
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
    { kind: "privacy", status: "draft", version: "preview-2026-08-02" },
    { kind: "terms", status: "draft", version: "preview-2026-08-02" }
  ]);
});
