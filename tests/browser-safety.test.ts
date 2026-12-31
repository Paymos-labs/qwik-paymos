import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const rootDir = resolve(import.meta.dirname, "..");
const srcDir = resolve(rootDir, "src");

function listTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listTsFiles(full));
    } else if (entry.name.endsWith(".ts")) {
      results.push(full);
    }
  }
  return results;
}

describe("Browser & Edge Safety + Package Export Hygiene", () => {
  it("contains zero node:* imports anywhere in src/ (pure Web Crypto + Fetch)", () => {
    const files = listTsFiles(srcDir);
    expect(files.length).toBeGreaterThan(0);

    for (const file of files) {
      const content = readFileSync(file, "utf8");
      const codeLines = content
        .split(/\r?\n/)
        .filter((line) => !line.trimStart().startsWith("*") && !line.trimStart().startsWith("//"))
        .join("\n");
      expect(codeLines, `${file} must not import node:*`).not.toMatch(
        /(?:from|require)\s*\(?['"]node:/,
      );
      expect(codeLines, `${file} must not import @builder.io/qwik* at runtime`).not.toMatch(
        /from\s+['"]@builder\.io\/qwik/,
      );
      // LOW-2: zero TS 5.7+ Uint8Array<ArrayBuffer> generic signatures for TS 5.4-5.6 compatibility
      expect(codeLines, `${file} must not expose TS 5.7+ Uint8Array< generic`).not.toContain(
        "Uint8Array<",
      );
    }
  });

  it("keeps browser-safe subpaths (catalog, problem, checkout) isolated from server client & webhook modules", () => {
    const browserSafeFiles = ["catalog.ts", "problem.ts", "checkout.ts", "utf8.ts"];
    for (const file of browserSafeFiles) {
      const content = readFileSync(join(srcDir, file), "utf8");
      expect(content, `${file} must not import client.js`).not.toMatch(/from\s+["']\.\/client\.js["']/);
      expect(content, `${file} must not import webhooks.js`).not.toMatch(
        /from\s+["']\.\/webhooks\.js["']/,
      );
      expect(content, `${file} must not import signing.js`).not.toMatch(
        /from\s+["']\.\/signing\.js["']/,
      );
    }
  });

  it("declares zero runtime dependencies, optional Qwik peerDependencies, and all 6 subpath exports", () => {
    const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8")) as {
      name: string;
      version: string;
      type: string;
      dependencies?: Record<string, string>;
      peerDependencies: Record<string, string>;
      peerDependenciesMeta: Record<string, { optional?: boolean }>;
      exports: Record<string, unknown>;
    };

    expect(pkg.name).toBe("@paymos/qwik");
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.type).toBe("module");
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.peerDependencies["@builder.io/qwik"]).toBe(">=1.5.0 <3.0.0");
    expect(pkg.peerDependencies["@builder.io/qwik-city"]).toBe(">=1.5.0 <3.0.0");
    expect(pkg.peerDependenciesMeta["@builder.io/qwik"]?.optional).toBe(true);
    expect(pkg.peerDependenciesMeta["@builder.io/qwik-city"]?.optional).toBe(true);

    for (const subpath of [".", "./client", "./webhooks", "./checkout", "./catalog", "./problem"]) {
      expect(pkg.exports[subpath], `Missing subpath export ${subpath}`).toBeDefined();
    }
  });
});
