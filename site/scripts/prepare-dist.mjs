import { cpSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { collectBuildProvenance, renderBuildProvenanceModule } from "./build-provenance.mjs";

const root = resolve(import.meta.dirname, "..");
const output = resolve(root, "dist");
const clientOutput = resolve(output, "client");

mkdirSync(clientOutput, { recursive: true });
for (const entry of readdirSync(output, { withFileTypes: true })) {
  if ([".openai", "client", "server"].includes(entry.name)) continue;
  renameSync(resolve(output, entry.name), resolve(clientOutput, entry.name));
}
mkdirSync(resolve(output, "server"), { recursive: true });
mkdirSync(resolve(output, ".openai"), { recursive: true });
mkdirSync(resolve(output, ".openai", "drizzle"), { recursive: true });

cpSync(resolve(root, "worker"), resolve(output, "server"), { recursive: true });
writeFileSync(
  resolve(output, "server", "build-provenance.js"),
  renderBuildProvenanceModule(collectBuildProvenance(root))
);

// Sites currently serves matching assets before the Worker. Embed customer HTML in
// the Worker and remove the matching files so document responses always receive
// the same security headers as API responses. Hashed JS/CSS and media stay on the
// high-performance static asset path.
const staticPages = {};
for (const entry of readdirSync(clientOutput, { withFileTypes: true })) {
  if (!entry.isFile() || !entry.name.endsWith(".html")) continue;
  const assetPath = resolve(clientOutput, entry.name);
  const document = readFileSync(assetPath, "utf8");
  staticPages[`/${entry.name}`] = document;
  if (entry.name === "index.html") staticPages["/"] = document;
  rmSync(assetPath);
}
writeFileSync(
  resolve(output, "server", "static-pages.generated.js"),
  `export const STATIC_PAGES = Object.freeze(${JSON.stringify(staticPages)});\n`
);

cpSync(resolve(root, ".openai", "hosting.json"), resolve(output, ".openai", "hosting.json"));
cpSync(resolve(root, "drizzle"), resolve(output, ".openai", "drizzle"), { recursive: true });
