import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export function inspectStaticRelease(sources) {
  const blockers = [];
  const add = (code, message) => blockers.push({ code, message });
  const canonical = sources.index.match(/<link rel="canonical" href="([^"]+)"/i)?.[1] || "";
  const openGraphUrl = sources.index.match(/<meta property="og:url" content="([^"]+)"/i)?.[1] || "";
  const twitterImage = sources.index.match(/<meta name="twitter:image" content="([^"]+)"/i)?.[1] || "";
  const supportEmail = sources.config.match(/supportEmail:\s*"([^"]*)"/)?.[1]?.trim() || "";
  const privacyStatus = sources.privacy.match(/data-policy-status="([^"]+)"/i)?.[1] || "";
  const termsStatus = sources.terms.match(/data-policy-status="([^"]+)"/i)?.[1] || "";
  const researchImagesPublished = /(?:src|content)="[^"']*product-reference\//i.test(sources.index);
  const commercialRights = String(sources.catalog?.usage?.commercialRights || "").trim();
  const federalMarketingAuthority = String(sources.catalog?.usage?.federalMarketingAuthority || "").trim();
  const exactProductAuthorityDocumented = Array.isArray(sources.catalog?.products) && sources.catalog.products.length > 0 &&
    sources.catalog.products.every((product) => product?.federalMarketingAuthority === "documented");

  if (privacyStatus !== "final" || termsStatus !== "final") {
    add("policies_not_final", "Privacy and Terms must both be counsel-approved final releases.");
  }
  if (!canonical.startsWith("https://") || canonical !== openGraphUrl || /snooze|jabis2cool\.chatgpt\.site/i.test(canonical)) {
    add("customer_domain_not_final", "Canonical and Open Graph URLs must use the same final Snus-branded HTTPS domain.");
  }
  if (!twitterImage.startsWith(canonical) || !canonical) {
    add("social_origin_mismatch", "The social image must use the final canonical origin.");
  }
  if (
    /noindex|nofollow/i.test(sources.index) ||
    /^\s*Disallow:\s*\/\s*$/im.test(sources.robots) ||
    /^\s*X-Robots-Tag:\s*[^\n]*(?:noindex|nofollow)/im.test(sources.staticHeaders || "")
  ) {
    add("indexing_still_private", "Remove private-preview indexing blocks only after public launch is authorized.");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail) || /example\.|replace|placeholder/i.test(supportEmail)) {
    add("public_support_missing", "Set the durable public support mailbox in config.js before launch.");
  }
  if (researchImagesPublished && commercialRights !== "documented") {
    add("product_media_rights_missing", "Remove research imagery or document commercial rights before public launch.");
  }
  if (researchImagesPublished && (federalMarketingAuthority !== "documented" || !exactProductAuthorityDocumented)) {
    add("product_marketing_authority_missing", "Remove the research products or document current federal marketing authority for every exact SKU before public sales or advertising.");
  }
  if (/private preview|launch draft|draft terms|draft explains/i.test(`${sources.index}\n${sources.privacy}\n${sources.terms}`)) {
    add("preview_copy_present", "Remove private-preview and draft-policy copy from the authorized public release.");
  }

  return blockers;
}

export function readStaticReleaseSources(root) {
  return {
    index: readFileSync(resolve(root, "index.html"), "utf8"),
    privacy: readFileSync(resolve(root, "privacy.html"), "utf8"),
    terms: readFileSync(resolve(root, "terms.html"), "utf8"),
    config: readFileSync(resolve(root, "config.js"), "utf8"),
    robots: readFileSync(resolve(root, "public", "robots.txt"), "utf8"),
    staticHeaders: readFileSync(resolve(root, "public", "_headers"), "utf8"),
    catalog: JSON.parse(readFileSync(resolve(root, "public", "product-reference", "catalog.json"), "utf8"))
  };
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath === fileURLToPath(import.meta.url)) {
  const root = resolve(import.meta.dirname, "..");
  const blockers = inspectStaticRelease(readStaticReleaseSources(root));
  const result = {
    scope: "static_release",
    status: blockers.length ? "blocked" : "ready",
    blockers,
    note: "Runtime controls, legal approvals, licensed inventory, providers, and route operations require separate evidence."
  };
  console.log(JSON.stringify(result, null, 2));
  if (blockers.length) process.exitCode = 1;
}
