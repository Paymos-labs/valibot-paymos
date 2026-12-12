import { existsSync, readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as v from "valibot";
import { describe, expect, it } from "vitest";

const rootDir = resolve(fileURLToPath(new URL(".", import.meta.url)), "..");
const distDir = resolve(rootDir, "dist");

function collectFiles(dir: string): string[] {
  const found: string[] = [];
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

describe("Dual ESM + CJS built exports, declaration hygiene, and browser-safe /schemas subpath", () => {
  it("contains zero .map files and zero node:* imports across all built JS modules (including /schemas and /webhooks)", () => {
    expect(existsSync(distDir), "Run `npm run build` before testing built artifacts").toBe(true);
    const allFiles = collectFiles(distDir);
    const mapFiles = allFiles.filter((file) => file.endsWith(".map"));
    expect(mapFiles).toEqual([]);

    const jsFiles = allFiles.filter((file) => file.endsWith(".js"));
    expect(jsFiles.length).toBeGreaterThan(0);

    const nodeBuiltinImportRe =
      /(?:from\s+["']node:|require\(\s*["']node:|from\s+["']crypto["']|require\(\s*["']crypto["']\))/;
    for (const jsFile of jsFiles) {
      const content = readFileSync(jsFile, "utf8");
      expect(content, `Unexpected Node built-in import in ${jsFile}`).not.toMatch(
        nodeBuiltinImportRe,
      );
    }
  });

  it("emits zero DOM-only SubtleCrypto/CryptoKey/KeyUsage globals in signing.d.ts and zero unexported unique symbols in errors.d.ts", () => {
    for (const relPath of ["esm/signing.d.ts", "cjs/signing.d.ts"]) {
      const dts = readFileSync(resolve(distDir, relPath), "utf8");
      expect(dts, relPath).not.toMatch(/\b(?:SubtleCrypto|CryptoKey|KeyUsage)\b/);
    }
    for (const relPath of ["esm/errors.d.ts", "cjs/errors.d.ts"]) {
      const dts = readFileSync(resolve(distDir, relPath), "utf8");
      expect(dts, relPath).not.toContain("unique symbol");
      expect(dts, relPath).not.toContain("CUSTOM_INSPECT_SYMBOL");
    }
  });

  it("loads root, /schemas, and /webhooks cleanly via both ESM import() and CJS require() with exact export parity", async () => {
    const esmRoot = (await import(
      pathToFileURL(resolve(distDir, "esm", "index.js")).href
    )) as Record<string, unknown>;
    const esmSchemas = (await import(
      pathToFileURL(resolve(distDir, "esm", "schemas.js")).href
    )) as Record<string, unknown>;
    const esmWebhooks = (await import(
      pathToFileURL(resolve(distDir, "esm", "webhooks.js")).href
    )) as Record<string, unknown>;

    const requireFromTest = createRequire(import.meta.url);
    const cjsRoot = requireFromTest(resolve(distDir, "cjs", "index.js")) as Record<string, unknown>;
    const cjsSchemas = requireFromTest(resolve(distDir, "cjs", "schemas.js")) as Record<
      string,
      unknown
    >;
    const cjsWebhooks = requireFromTest(resolve(distDir, "cjs", "webhooks.js")) as Record<
      string,
      unknown
    >;

    expect(Object.keys(esmRoot).sort()).toEqual(Object.keys(cjsRoot).sort());
    expect(Object.keys(esmSchemas).sort()).toEqual(Object.keys(cjsSchemas).sort());
    expect(Object.keys(esmWebhooks).sort()).toEqual(Object.keys(cjsWebhooks).sort());

    expect(esmSchemas.createInvoiceInputSchema).toBeDefined();
    expect(esmSchemas.createWithdrawalInputSchema).toBeDefined();
    expect(esmSchemas.paymosWebhookEventSchema).toBeDefined();
    expect(typeof esmSchemas.formatValibotProblemDetails).toBe("function");
    expect(typeof esmSchemas.parsePaymosWebhookEvent).toBe("function");
    expect(esmSchemas.createPaymosWebhookHandler).toBeUndefined();
    expect(esmSchemas.signPaymosRequest).toBeUndefined();

    expect(typeof esmWebhooks.verifyAndParsePaymosWebhook).toBe("function");
    expect(typeof esmWebhooks.createPaymosWebhookHandler).toBe("function");
    expect(typeof esmWebhooks.PaymosWebhookError).toBe("function");
    expect(typeof esmWebhooks.toProblemDetails).toBe("function");
    expect(esmWebhooks.PAYMOS_WEBHOOK_SIGNATURE_HEADER).toBe("X-Webhook-Signature");

    const esmCheck = v.safeParse(esmSchemas.createWithdrawalInputSchema as v.GenericSchema, {
      destination_address: "alice.near",
      network: "NEAR",
      currency: "USDT",
      amount: "10.00",
      external_order_id: "wdr-near",
    });
    expect(esmCheck.success).toBe(false);

    const cjsCheck = v.safeParse(cjsSchemas.createInvoiceInputSchema as v.GenericSchema, {
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-cjs-1",
    });
    expect(cjsCheck.success).toBe(true);
  });
});
