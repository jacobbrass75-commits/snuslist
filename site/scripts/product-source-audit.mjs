import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const manifestPath = resolve(root, "public", "product-reference", "catalog.json");
const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
const localOnly = process.argv.includes("--local-only");

if (manifest.schemaVersion !== 1 || manifest.usage?.status !== "research_only") {
  throw new Error("Unsupported or unsafe product-reference manifest.");
}
if (
  !["documented", "not_documented"].includes(manifest.usage?.federalMarketingAuthority) ||
  !/^https:\/\/www\.fda\.gov\//.test(String(manifest.usage?.authoritySourceUrl || ""))
) {
  throw new Error("Product-reference manifest must record the FDA authority source and portfolio review status.");
}
if (!Array.isArray(manifest.products) || manifest.products.length !== 15) {
  throw new Error("Product-reference manifest must contain exactly 15 audited products.");
}

const seenSkus = new Set();
const seenPages = new Set();
const results = await Promise.all(manifest.products.map(async (product) => {
  if (!product.displayName || !product.distributorSku || seenSkus.has(product.distributorSku)) {
    throw new Error(`Invalid or duplicate distributor SKU: ${product.distributorSku || "missing"}`);
  }
  if (!["documented", "not_documented"].includes(product.federalMarketingAuthority)) {
    throw new Error(`Missing federal marketing-authority status for ${product.displayName}.`);
  }
  if (!product.sourcePageUrl || seenPages.has(product.sourcePageUrl)) {
    throw new Error(`Invalid or duplicate source page for ${product.displayName}.`);
  }
  seenSkus.add(product.distributorSku);
  seenPages.add(product.sourcePageUrl);

  const assetPath = resolve(root, "public", String(product.localAsset).replace(/^\//, ""));
  const localDigest = digest(await readFile(assetPath));
  if (localDigest !== product.localAssetSha256) {
    throw new Error(`Local product image digest changed for ${product.displayName}.`);
  }
  if (localOnly) return { sku: product.distributorSku, local: "verified", source: "skipped", federalAuthority: product.federalMarketingAuthority };

  const [pageResponse, imageResponse] = await Promise.all([
    fetch(product.sourcePageUrl, { signal: AbortSignal.timeout(20_000) }),
    fetch(product.sourceImageUrl, { signal: AbortSignal.timeout(20_000) })
  ]);
  if (!pageResponse.ok) throw new Error(`Source page returned ${pageResponse.status} for ${product.displayName}.`);
  if (!imageResponse.ok) throw new Error(`Source image returned ${imageResponse.status} for ${product.displayName}.`);

  const imageFilename = decodeURIComponent(new URL(product.sourceImageUrl).pathname.split("/").at(-1));
  const page = await pageResponse.text();
  if (!page.toLocaleLowerCase("en-US").includes(product.displayName.toLocaleLowerCase("en-US")) || !page.includes(imageFilename)) {
    throw new Error(`Source page identity changed for ${product.displayName}.`);
  }
  const sourceDigest = digest(new Uint8Array(await imageResponse.arrayBuffer()));
  if (sourceDigest !== product.sourceImageSha256) {
    throw new Error(`Source product image changed for ${product.displayName}; review before updating the manifest.`);
  }
  return { sku: product.distributorSku, local: "verified", source: "verified", federalAuthority: product.federalMarketingAuthority };
}));

console.log(JSON.stringify({
  auditedAt: manifest.auditedAt,
  commercialRights: manifest.usage.commercialRights,
  federalMarketingAuthority: manifest.usage.federalMarketingAuthority,
  productsWithDocumentedFederalAuthority: results.filter((result) => result.federalAuthority === "documented").length,
  products: results.length,
  localVerified: results.every((result) => result.local === "verified"),
  sourceVerified: localOnly ? null : results.every((result) => result.source === "verified")
}));

function digest(value) {
  return createHash("sha256").update(value).digest("hex");
}
