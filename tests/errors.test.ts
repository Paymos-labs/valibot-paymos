import { inspect } from "node:util";
import * as v from "valibot";
import { describe, expect, it } from "vitest";
import {
  PaymosError,
  PaymosValidationError,
  PaymosWebhookError,
  createInvoiceInputSchema,
  createProblemResponse,
  formatValibotProblemDetails,
  parseProblemDetails,
  paymosCryptoAssetSchema,
  paymosDecimalAmountSchema,
  paymosProblemDetailsSchema,
  paymosWithdrawalNetworkSchema,
  redactSecrets,
  sanitizeErrorCause,
  sanitizeHeaders,
  scrubControlChars,
  toAsciiLowerCase,
  toProblemDetails,
  type PaymosProblemDetails,
} from "../src/index.js";

describe("Hostile-audit secret redaction & control-char scrubbing", () => {
  it("redacts raw Paymos keys, secrets, webhook secrets, and HMAC-SHA256 Authorization tokens", () => {
    for (const sample of [
      "key=pk_live_abc123456",
      "key=pk_test_abc123456",
      "key=rk_live_payout999",
      "key=rk_test_payout999",
      "secret=sk_live_topSecret+9/=",
      "secret=sk_test_topSecret+9/=",
      "hook=whsec_webhookSecret123",
      "Authorization: HMAC-SHA256 pk_live_abc:BASE64SIG+==",
    ]) {
      const redacted = redactSecrets(sample);
      expect(redacted, `failed to redact: ${sample}`).toContain("[REDACTED]");
      expect(redacted).not.toMatch(
        /abc123456|payout999|topSecret|webhookSecret123|BASE64SIG/,
      );
    }
    expect(redactSecrets("config_key=foo_whsec_bar")).toBe("config_key=foo_whsec_bar");
  });

  it("redacts JSON \\uXXXX, ES6 \\u{...}, \\xXX, multi-pass, \\/, URL %XX, and control-boundary secrets", () => {
    const samples = [
      '{"secret":"\\u0073k_live_unicode123"}',
      '{"secret":"\\u{73}k_live_es6brace123"}',
      '{"secret":"\\x73k_live_hexescape123"}',
      '{"secret":"\\u005cu0073k_live_doubleenc123"}',
      "err=%73%6b_live_urlenc123",
      "err=%2573%256b_live_dblurl123",
      '{"s":"sk_live_abc\\/def\\/ghi"}',
      "\\nsk_live_afterNewline123",
      "%0Ask_live_afterPctLf123",
      "\\u009bsk_live_afterC1Esc123",
    ];

    for (const sample of samples) {
      const redacted = redactSecrets(sample, ["sk_live_abc/def/ghi"]);
      expect(redacted, `failed to redact: ${sample}`).toContain("[REDACTED]");
      expect(redacted).not.toMatch(
        /unicode123|es6brace123|hexescape123|doubleenc123|urlenc123|dblurl123|def\\\/ghi|afterNewline123|afterPctLf123|afterC1Esc123/,
      );
    }

    const redactedJson = redactSecrets('{"msg":"bad \\"quote\\"","k":"\\u0073k_live_json123"}');
    expect(() => JSON.parse(redactedJson)).not.toThrow();
    expect(JSON.parse(redactedJson).k).toBe("[REDACTED]");
  });

  it("never throws URIError on lone UTF-16 surrogates in redactSecrets(), PaymosError, or formatValibotProblemDetails()", () => {
    const loneSecret = "\uD800secret_tail";
    expect(() => redactSecrets(`leaked ${loneSecret} sk_live_abc999`, [loneSecret])).not.toThrow();
    const out = redactSecrets(`leaked ${loneSecret} sk_live_abc999`, [loneSecret]);
    expect(out).toBe("leaked [REDACTED] [REDACTED]");

    expect(() => new PaymosError("bad \uDFFF value", { secrets: ["\uD800bad"] })).not.toThrow();

    const loneRes = v.safeParse(paymosCryptoAssetSchema, "\uD800xxxx");
    expect(loneRes.success).toBe(false);
    if (!loneRes.success) {
      expect(() => formatValibotProblemDetails(loneRes.issues)).not.toThrow();
      const problem = formatValibotProblemDetails(loneRes.issues);
      expect(problem.status).toBe(400);
      expect(JSON.stringify(problem)).not.toContain("xxxx");
    }
  });

  it("preserves exact code-unit indices around Turkish dotted capital İ (U+0130) without drift", () => {
    const customSecret = "MY_CUSTOM/SECRET+TOKEN";
    const urlEncoded = encodeURIComponent(customSecret).toLowerCase();
    const input = `İİİ_prefix_${urlEncoded}_suffix`;

    expect(toAsciiLowerCase("İABC")).toBe("İabc");
    expect(toAsciiLowerCase("İABC").length).toBe("İABC".length);
    expect(redactSecrets(input, [customSecret])).toBe("İİİ_prefix_[REDACTED]_suffix");
  });

  it("runs in strictly linear O(N) time against adversarial 100k-backslash ReDoS inputs", () => {
    const adversarial = `${"\\".repeat(100_000)}u0073k_live_redosCheck123`;
    const start = performance.now();
    const out = redactSecrets(adversarial);
    const elapsedMs = performance.now() - start;

    expect(out).toBe("[REDACTED]");
    expect(elapsedMs).toBeLessThan(250);
  });

  it("scrubs C0, DEL, C1, and Unicode line/paragraph separators (U+2028/U+2029)", () => {
    const dirty = "line1\r\nline2\u0000\u001b[31m\u007f\u0085\u009b[2J\u2028next\u2029end";
    const clean = scrubControlChars(dirty);
    expect(clean).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
    expect(clean).toContain("line1");
    expect(clean).toContain("end");
  });

  it("sanitizes headers, null-prototype error causes, PaymosError.toJSON(), and Problem Details bodies", () => {
    const headers = new Headers({
      Authorization: "HMAC-SHA256 pk_live_abc:sig123",
      "X-Webhook-Signature": "t=1700000000,v1=" + "a".repeat(64),
      "X-Custom-Api-Key": "secret_val",
      "X-Trace-Id": "trc_123 sk_live_leak999",
    });
    const safe = sanitizeHeaders(headers);
    expect(safe.get("authorization")).toBe("[REDACTED]");
    expect(safe.get("x-webhook-signature")).toBe("[REDACTED]");
    expect(safe.get("x-custom-api-key")).toBe("[REDACTED]");
    expect(safe.get("x-trace-id")).toBe("trc_123 [REDACTED]");

    const nullProtoCause = Object.create(null) as object;
    const safeCause = sanitizeErrorCause(nullProtoCause);
    expect(safeCause).toBeInstanceOf(Error);
    expect(safeCause?.message).toBe("[Unserializable error cause]");

    const err = new PaymosError("Failed with sk_live_abc123\r\nnext", {
      cause: new Error("upstream whsec_hidden456"),
    });
    expect(err.message).not.toContain("sk_live_abc123");
    expect(err.message).not.toContain("\r");
    expect(JSON.stringify(err)).not.toContain("whsec_hidden456");
    expect(inspect(err)).not.toContain("whsec_hidden456");

    const parsedProblem = parseProblemDetails(
      '{"type":"about:blank","status":400,"detail":"leaked sk_live_secret777","errors":[{"code":"bad","field":"k","message":"bad whsec_secret888"}]}',
    );
    expect(parsedProblem?.detail).not.toContain("sk_live_secret777");
    expect(parsedProblem?.errors?.[0]?.message).not.toContain("whsec_secret888");
  });
});

describe("RFC 9457 formatValibotProblemDetails(), toProblemDetails(), and createProblemResponse()", () => {
  it("strips Valibot 'but received' echoed inputs and redacts secrets without mangling static schema words", () => {
    // 1. Passing benign word "network" or "decimal" must NEVER mangle static diagnostic messages
    const netRes = v.safeParse(paymosWithdrawalNetworkSchema, "network");
    expect(netRes.success).toBe(false);
    if (!netRes.success) {
      const p = formatValibotProblemDetails(netRes.issues);
      expect(p.errors?.[0]?.message).toContain("Invalid withdrawal network.");
      expect(p.errors?.[0]?.message).not.toContain("[REDACTED]");
    }

    const decRes = v.safeParse(paymosDecimalAmountSchema, "decimal");
    expect(decRes.success).toBe(false);
    if (!decRes.success) {
      const p = formatValibotProblemDetails(decRes.issues);
      expect(p.errors).toHaveLength(1);
      expect(p.errors?.[0]?.message).toContain("positive decimal string");
      expect(p.errors?.[0]?.message).not.toContain("[REDACTED]");
    }

    // 2. Secret strings passed to schemas are strictly redacted & never echoed
    const picklistRes = v.safeParse(paymosCryptoAssetSchema, "sk_live_secretValue123");
    expect(picklistRes.success).toBe(false);
    if (!picklistRes.success) {
      const problem = formatValibotProblemDetails(picklistRes.issues);
      expect(problem.type).toBe("https://paymos.io/docs/errors/codes#validation_error");
      expect(problem.status).toBe(400);
      expect(problem.code).toBe("validation_error");
      expect(JSON.stringify(problem)).not.toContain("sk_live_secretValue123");
    }

    // 3. Built-in literal echoes, record keys, and quoted custom echoes are redacted
    const rawSecretSchema = v.object({
      token: v.literal("expected_token"),
      custom: v.pipe(
        v.string(),
        v.check(
          () => false,
          (issue) => `Rejected "${String(issue.input)}"`,
        ),
      ),
      nested: v.record(v.string(), v.string()),
    });
    const customRes = v.safeParse(rawSecretSchema, {
      token: "my-private-user-secret-pii-999",
      custom: "my-custom-echoed-secret",
      nested: { "whsec_keyInRecord999\r\n": 123 },
    });
    expect(customRes.success).toBe(false);
    if (!customRes.success) {
      const problem = formatValibotProblemDetails(customRes.issues, {
        traceId: "trc_abc\r\nsk_live_traceLeak",
      });
      const serialized = JSON.stringify(problem);
      expect(serialized).not.toContain("my-private-user-secret-pii-999");
      expect(serialized).not.toContain("my-custom-echoed-secret");
      expect(serialized).not.toContain("whsec_keyInRecord999");
      expect(serialized).not.toContain("sk_live_traceLeak");
      expect(problem.trace_id).toBe("trc_abc [REDACTED]");
    }

    // 4. Huge 500 KB invalid input causes zero amplification or slowdown
    const hugeInput = "x".repeat(500_000);
    const hugeRes = v.safeParse(paymosDecimalAmountSchema, hugeInput);
    expect(hugeRes.success).toBe(false);
    if (!hugeRes.success) {
      const start = performance.now();
      const problem = formatValibotProblemDetails(hugeRes.issues);
      expect(performance.now() - start).toBeLessThan(100);
      expect(problem.errors).toHaveLength(1);
    }
  });

  it("preserves cross-field paths, caps max errors, and keeps PaymosProblemDetails compatible with schema output", () => {
    const invRes = v.safeParse(createInvoiceInputSchema, {
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      network: "TRC20",
      external_order_id: "ord-1",
    });
    expect(invRes.success).toBe(false);
    if (!invRes.success) {
      const problem = formatValibotProblemDetails(invRes.issues);
      expect(problem.errors?.[0]?.field).toBe("network");
    }

    const manySchema = v.array(v.string());
    const manyRes = v.safeParse(
      manySchema,
      Array.from({ length: 80 }, (_, i) => i),
    );
    expect(manyRes.success).toBe(false);
    if (!manyRes.success) {
      const capped = formatValibotProblemDetails(manyRes.issues, { maxErrors: 10 });
      expect(capped.errors).toHaveLength(10);
    }

    // exactOptionalPropertyTypes compatibility between PaymosProblemDetailsOutput and PaymosProblemDetails
    const validated: PaymosProblemDetails = v.parse(paymosProblemDetailsSchema, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Validation failed.",
      code: "validation_error",
      field: null,
      errors: null,
      trace_id: null,
    });
    expect(validated.status).toBe(400);
  });

  it("maps errors safely via toProblemDetails() and prevents extraHeaders from overriding RFC 9457 security headers", async () => {
    let caughtVali: unknown;
    try {
      v.parse(paymosCryptoAssetSchema, "whsec_valiErrorLeak123");
    } catch (e) {
      caughtVali = e;
    }
    const valiProblem = toProblemDetails(caughtVali);
    expect(valiProblem.status).toBe(400);
    expect(valiProblem.code).toBe("validation_error");
    expect(JSON.stringify(valiProblem)).not.toContain("whsec_valiErrorLeak123");

    const invRes = v.safeParse(createInvoiceInputSchema, {});
    expect(invRes.success).toBe(false);
    if (!invRes.success) {
      const valErr = new PaymosValidationError(invRes.issues);
      expect(toProblemDetails(valErr, { traceId: "trc_1" }).trace_id).toBe("trc_1");
    }

    const whErr = new PaymosWebhookError("timestamp_skew");
    const whProblem = toProblemDetails(whErr);
    expect(whProblem.status).toBe(401);
    expect(whProblem.code).toBe("timestamp_skew");

    const internalProblem = toProblemDetails(
      new Error("ECONNREFUSED postgres://admin:sk_live_dbPass999@10.0.0.5/paymos"),
    );
    expect(internalProblem.status).toBe(500);
    expect(internalProblem.code).toBe("webhook_handler_error");
    expect(internalProblem.detail).toBe("An internal error occurred.");
    expect(JSON.stringify(internalProblem)).not.toContain("ECONNREFUSED");
    expect(JSON.stringify(internalProblem)).not.toContain("sk_live_dbPass999");

    // Attempt to override security headers via mixed-case extraHeaders must fail — security headers win
    const resp = createProblemResponse(whProblem, {
      "Content-Type": "text/html",
      "X-Content-Type-Options": "evil",
      "Cache-Control": "public, max-age=86400",
      Allow: "POST",
    });
    expect(resp.status).toBe(401);
    expect(resp.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(resp.headers.get("x-content-type-options")).toBe("nosniff");
    expect(resp.headers.get("cache-control")).toBe("no-store");
    expect(resp.headers.get("allow")).toBe("POST");
    expect(await resp.json()).toEqual(whProblem);
  });
});
