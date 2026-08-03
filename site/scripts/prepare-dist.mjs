import { cpSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const output = resolve(root, "dist");

mkdirSync(resolve(output, "server"), { recursive: true });
mkdirSync(resolve(output, ".openai"), { recursive: true });
mkdirSync(resolve(output, ".openai", "drizzle"), { recursive: true });

cpSync(resolve(root, "worker"), resolve(output, "server"), { recursive: true });
cpSync(resolve(root, ".openai", "hosting.json"), resolve(output, ".openai", "hosting.json"));
cpSync(resolve(root, "drizzle"), resolve(output, ".openai", "drizzle"), { recursive: true });
