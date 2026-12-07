import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { format } from "prettier";

const generated = spawnSync(
  "cargo",
  [
    "run",
    "--locked",
    "--quiet",
    "-p",
    "mastervpn-core",
    "--example",
    "export_types",
  ],
  { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
);
if (generated.status !== 0) process.exit(generated.status ?? 1);
const content = await format(generated.stdout, { parser: "typescript" });
const path = "apps/desktop/src/bindings/models.ts";
if (process.argv.includes("--check")) {
  if (readFileSync(path, "utf8") !== content) {
    console.error("Rust/TypeScript types differ. Run npm run types.");
    process.exit(1);
  }
  console.log("Rust/TypeScript contracts match.");
} else {
  writeFileSync(path, content);
  console.log(`Generated ${path}`);
}
