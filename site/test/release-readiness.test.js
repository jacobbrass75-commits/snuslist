import assert from "node:assert/strict";
import test from "node:test";
import { inspectStaticRelease } from "../scripts/release-readiness.mjs";

const readySources = {
  index: `
    <meta property="og:url" content="https://snussupply.example/" />
    <meta name="twitter:image" content="https://snussupply.example/og.jpg" />
    <link rel="canonical" href="https://snussupply.example/" />
    <main>Snus Supply</main>`,
  privacy: '<main data-policy-status="final">Privacy</main>',
  terms: '<main data-policy-status="final">Terms</main>',
  config: 'window.SNUS_CONFIG = { supportEmail: "help@snussupply.example" };',
  robots: "User-agent: *\nAllow: /\n",
  staticHeaders: "/*\n  X-Content-Type-Options: nosniff\n",
  catalog: {
    usage: { commercialRights: "documented", federalMarketingAuthority: "documented" },
    products: [{ federalMarketingAuthority: "documented" }]
  }
};

test("static release inspection accepts a finalized brand-safe surface", () => {
  assert.deepEqual(inspectStaticRelease(readySources), []);
});

test("static release inspection reports every private-preview gate", () => {
  const blockers = inspectStaticRelease({
    ...readySources,
    index: `
      <meta name="robots" content="noindex,nofollow" />
      <meta property="og:url" content="https://snooze-supply.jabis2cool.chatgpt.site/" />
      <meta name="twitter:image" content="https://other.example/og.jpg" />
      <link rel="canonical" href="https://snooze-supply.jabis2cool.chatgpt.site/" />
      <p>Private preview</p><img src="/product-reference/example.webp" />`,
    privacy: '<main data-policy-status="draft">Launch draft</main>',
    terms: '<main data-policy-status="draft">Draft terms</main>',
    config: 'window.SNUS_CONFIG = { supportEmail: "" };',
    robots: "User-agent: *\nDisallow: /\n",
    staticHeaders: "/*\n  X-Robots-Tag: noindex, nofollow, noarchive\n",
    catalog: {
      usage: { commercialRights: "not_documented", federalMarketingAuthority: "not_documented" },
      products: [{ federalMarketingAuthority: "not_documented" }]
    }
  });
  assert.deepEqual(new Set(blockers.map(({ code }) => code)), new Set([
    "policies_not_final",
    "customer_domain_not_final",
    "social_origin_mismatch",
    "indexing_still_private",
    "public_support_missing",
    "product_media_rights_missing",
    "product_marketing_authority_missing",
    "preview_copy_present"
  ]));
});
