import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const index = readFileSync(resolve(root, "index.html"), "utf8");

test("storefront metadata has durable absolute sharing references and app identity", () => {
  assert.match(index, /<link rel="canonical" href="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:url" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/" \/>/);
  assert.match(index, /<meta property="og:image" content="https:\/\/snooze-supply-colorado\.jabis2cool\.chatgpt\.site\/og\.png" \/>/);
  assert.match(index, /<meta property="og:image:width" content="1734" \/>/);
  assert.match(index, /<meta property="og:image:height" content="907" \/>/);
  assert.match(index, /<meta name="twitter:image:alt"/);
  assert.match(index, /<link rel="icon" type="image\/png" href="\.\/ss-app-icon-v1\.png" \/>/);
  assert.match(index, /<link rel="manifest" href="\.\/site\.webmanifest" \/>/);

  const manifest = JSON.parse(readFileSync(resolve(root, "public", "site.webmanifest"), "utf8"));
  assert.equal(manifest.name, "Snooze Supply");
  assert.equal(manifest.theme_color, "#0b1714");
  assert.equal(manifest.icons[0].src, "/ss-app-icon-v1.png");
  assert.equal(manifest.icons[0].sizes, "1254x1254");
  assert.ok(existsSync(resolve(root, "public", "ss-app-icon-v1.png")));
  assert.equal(readFileSync(resolve(root, "public", "robots.txt"), "utf8"), "User-agent: *\nDisallow: /\n");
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

test("story exits before the shop and closed list actions remain explainable", () => {
  const app = readFileSync(resolve(root, "app.js"), "utf8");
  const story = readFileSync(resolve(root, "scroll-world.js"), "utf8");
  assert.match(story, /container\.classList\.toggle\("is-past", pastStory\)/);
  assert.match(story, /container\.inert = pastStory/);
  assert.match(story, /jumpTo\(index, true\)/);
  assert.doesNotMatch(app, /button\.disabled\s*=\s*!state\.waitlistOpen/);
  assert.match(app, /button\.setAttribute\("aria-disabled", String\(unavailable\)\)/);
  assert.match(app, /No information was submitted\./);
});

test("required nicotine warning and policy approval gate are present", () => {
  const controls = readFileSync(resolve(root, "worker", "lib.js"), "utf8");
  assert.match(index, /WARNING: This product contains nicotine\. Nicotine is an addictive chemical\./);
  assert.match(controls, /"final_policies"/);
  assert.doesNotMatch(index, /\bmild\b/i);
});
