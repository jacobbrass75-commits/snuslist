import { cpSync, mkdirSync, readdirSync, renameSync } from "node:fs";
import { resolve } from "node:path";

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
cpSync(resolve(root, ".openai", "hosting.json"), resolve(output, ".openai", "hosting.json"));
cpSync(resolve(root, "drizzle"), resolve(output, ".openai", "drizzle"), { recursive: true });
