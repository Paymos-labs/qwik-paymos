import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(rootDir, "dist");
const tscBin = resolve(rootDir, "node_modules", "typescript", "bin", "tsc");

rmSync(distDir, { recursive: true, force: true });

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.esm.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.cjs.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

mkdirSync(resolve(distDir, "esm"), { recursive: true });
mkdirSync(resolve(distDir, "cjs"), { recursive: true });

writeFileSync(resolve(distDir, "esm", "package.json"), '{\n  "type": "module"\n}\n', "utf8");
writeFileSync(resolve(distDir, "cjs", "package.json"), '{\n  "type": "commonjs"\n}\n', "utf8");

function collectFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...collectFiles(full));
    } else {
      found.push(full);
    }
  }
  return found;
}

const allDistFiles = collectFiles(distDir);
const mapFiles = allDistFiles.filter((file) => file.endsWith(".map"));
if (mapFiles.length > 0) {
  throw new Error(`Unexpected source/declaration .map files in dist/: ${mapFiles.join(", ")}`);
}

for (const jsFile of allDistFiles.filter((file) => file.endsWith(".js"))) {
  const content = readFileSync(jsFile, "utf8");
  if (/(?:from|require)\s*\(?['"]node:/.test(content)) {
    throw new Error(`Unexpected node:* runtime import in ${jsFile}`);
  }
}

for (const dtsFile of allDistFiles.filter((file) => file.endsWith(".d.ts"))) {
  const content = readFileSync(dtsFile, "utf8");
  if (content.includes("Uint8Array<")) {
    throw new Error(`Unexpected TS 5.7+ Uint8Array< generic in ${dtsFile}`);
  }
}
