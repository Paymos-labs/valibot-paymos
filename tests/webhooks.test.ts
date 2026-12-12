import * as v from "valibot";
import { describe, expect, it } from "vitest";
import {
  JsonNestingDepthError,
  createInvoiceInputSchema,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "../src/schemas.js";
import {
  InMemoryWebhookDedupeStore,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosConfigurationError,
  PaymosWebhookError,
  buildPaymosWebhookSignatureHeader,
  createPaymosWebhookHandler,
  parsePaymosWebhook,
  parsePaymosWebhookEvent,
  parsePaymosWebhookSignatureHeader,
  paymosInvoicePaidWebhookSchema,
  paymosInvoiceWebhookDataSchema,
  paymosWebhookEnvelopeSchema,
  paymosWebhookEventSchema,
  safeParsePaymosWebhookEvent,
  signPaymosWebhook,
  toProblemDetails,
  verifyAndParsePaymosWebhook,
  verifyAndParsePaymosWebhookOrThrow,
  verifyPaymosWebhookSignature,
} from "../src/webhooks.js";

const SECRET_PRIMARY = "whsec_primary_secret_2026";
const SECRET_SECONDARY = "whsec_secondary_secret_2026";
const NOW = 1_700_000_000;

const VALID_INVOICE_BODY = JSON.stringify({
  event_id: "evt_wh_001",
  event_type: "invoice.paid",
  version: 1,
  occurred_at: NOW,
  data: {
    invoice_id: "inv_wh_001",
    status: "paid",
    is_final: true,
    is_test: false,
  },
});

async function makeSignedRequest(
  body: string,
  options?: {
    method?: string;
    secret?: string;
    timestamp?: number;
    headerName?: string;
    headerOverride?: string | null;
    contentType?: string | null;
    extraHeaders?: Record<string, string>;
  },
): Promise<Request> {
  const sigHeader =
    options?.headerOverride !== undefined
      ? options.headerOverride
      : await buildPaymosWebhookSignatureHeader({
          secret: options?.secret ?? SECRET_PRIMARY,
          timestamp: options?.timestamp ?? NOW,
          rawBody: body,
        });
  const headers = new Headers(options?.extraHeaders);
  if (options?.contentType === undefined) {
    headers.set("content-type", "application/json");
  } else if (options.contentType !== null) {
    headers.set("content-type", options.contentType);
  }
  if (sigHeader !== null) {
    headers.set(options?.headerName ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER, sigHeader);
  }
  const method = options?.method ?? "POST";
  return new Request("https://merchant.example/webhooks/paymos", {
    method,
    headers,
    ...(method !== "GET" && method !== "HEAD" ? { body } : {}),
  });
}

describe("Webhook signature header parsing & key rotation", () => {
  it("parses strict lowercase headers and rejects uppercase hex, comma spaces, extra '=', and unknown keys", () => {
    const validHex = "a".repeat(64);
    expect(parsePaymosWebhookSignatureHeader(`t=1700000000,v1=${validHex}`)).toEqual({
      timestamp: 1700000000,
      signatures: [validHex],
    });
    expect(parsePaymosWebhookSignatureHeader(`t=0,v1=${validHex}`)).toEqual({
      timestamp: 0,
      signatures: [validHex],
    });

    const malformed = [
      "",
      "   ",
      null,
      undefined,
      `t=1700000000,v1=${"A".repeat(64)}`, // uppercase hex rejected
      `t=1700000000, v1=${validHex}`, // whitespace after comma rejected (also blocks Web Headers ", " join)
      ` t=1700000000,v1=${validHex}`, // leading space rejected
      `t=1700000000,v1=${validHex} `, // trailing space rejected
      `t=1700000000,v1=${validHex},foo=bar`, // unknown key rejected
      `t=1700000000,v1=${validHex},v2=${validHex}`, // unknown version key rejected
      `t=1700000000,v1=abc=${"a".repeat(60)}`, // extra '=' inside value rejected
      `t=01700000000,v1=${validHex}`,
      `t=-1,v1=${validHex}`,
      `t=1700000000,t=1700000001,v1=${validHex}`,
      `t = 1700000000,v1=${validHex}`,
      `t=1700000000,v1 = ${validHex}`,
      `t=1700000000,v1=${"a".repeat(63)}`,
      `t=1700000000,v1=${"g".repeat(64)}`,
      "t=1700000000",
      `v1=${validHex}`,
      `t=1700000000,,v1=${validHex}`,
      `t=1700000000,v1=${validHex}\r\nX-Injected: 1`,
      `t=1700000000,${Array.from({ length: 17 }, () => `v1=${validHex}`).join(",")}`,
      "a".repeat(8_200),
    ];
    for (const bad of malformed) {
      expect(
        parsePaymosWebhookSignatureHeader(bad as string | null | undefined),
        `should reject: ${String(bad).slice(0, 60)}`,
      ).toBeNull();
    }

    // Two appended X-Webhook-Signature headers on Web Headers join as ", " and fail closed
    const splitHeaders = new Headers();
    splitHeaders.append(PAYMOS_WEBHOOK_SIGNATURE_HEADER, `t=1700000000,v1=${validHex}`);
    splitHeaders.append(PAYMOS_WEBHOOK_SIGNATURE_HEADER, `v1=${validHex}`);
    expect(
      parsePaymosWebhookSignatureHeader(splitHeaders.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER)),
    ).toBeNull();
  });

  it("supports dual-v1 header rotation with Node Buffer and plain header maps", async () => {
    const rawBuf = Buffer.from(VALID_INVOICE_BODY, "utf8");
    const dual = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      secondarySecret: SECRET_SECONDARY,
      timestamp: NOW,
      rawBody: rawBuf,
    });
    expect(dual.secondarySignature).toMatch(/^[0-9a-f]{64}$/);

    const res = await verifyAndParsePaymosWebhook({
      secret: SECRET_SECONDARY,
      headers: { "x-webhook-signature": dual.header },
      rawBody: rawBuf,
      nowSeconds: NOW,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.verification.matchedIndex).toBe(1);
      expect(res.verification.matchedSecretIndex).toBe(0);
      expect(res.event.event_id).toBe("evt_wh_001");
    }
  });

  it("supports secret-array rotation, fails closed on blank array entries, and caps rotation lists at 8", async () => {
    const rawBuf = Buffer.from(VALID_INVOICE_BODY, "utf8");
    const singleWithOld = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_SECONDARY,
      timestamp: NOW,
      rawBody: rawBuf,
    });
    const webHeaders = new Headers({ [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: singleWithOld });

    const res = await verifyAndParsePaymosWebhook({
      secret: [SECRET_PRIMARY, SECRET_SECONDARY],
      headers: webHeaders,
      rawBody: rawBuf,
      nowSeconds: NOW,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.verification.matchedIndex).toBe(0);
      expect(res.verification.matchedSecretIndex).toBe(1);
    }

    // Blank entry in secret array fails closed (never silently skipped)
    const blankItemRes = await verifyPaymosWebhookSignature({
      secret: [SECRET_SECONDARY, "   "],
      signatureHeader: singleWithOld,
      rawBody: rawBuf,
      nowSeconds: NOW,
    });
    expect(blankItemRes.valid).toBe(false);
    if (!blankItemRes.valid) expect(blankItemRes.reason).toBe("empty_secret");

    const tooMany = await verifyPaymosWebhookSignature({
      secret: Array.from({ length: 9 }, (_, i) => `whsec_rot_${i}`),
      signatureHeader: singleWithOld,
      rawBody: rawBuf,
      nowSeconds: NOW,
    });
    expect(tooMany.valid).toBe(false);
    if (!tooMany.valid) expect(tooMany.reason).toBe("empty_secret");
  });

  it("rejects duplicate signature headers (array length > 1 or duplicate mixed-case keys)", async () => {
    const header = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: VALID_INVOICE_BODY,
    });

    const singleArr = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      headers: { "x-webhook-signature": [header] },
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
    });
    expect(singleArr.valid).toBe(true);

    const dupArr = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      headers: { "x-webhook-signature": [header, header] },
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
    });
    expect(dupArr.valid).toBe(false);
    if (!dupArr.valid) expect(dupArr.reason).toBe("malformed_header");

    const dupCase = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      headers: {
        "x-webhook-signature": header,
        "X-Webhook-Signature": header,
      },
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
    });
    expect(dupCase.valid).toBe(false);
    if (!dupCase.valid) expect(dupCase.reason).toBe("malformed_header");
  });

  it("enforces replay window boundaries and checks request shape BEFORE empty_secret (zero oracle)", async () => {
    const header = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: VALID_INVOICE_BODY,
    });

    // Even when secret is undefined, verifyPaymosWebhookSignature reports missing/malformed/skew/oversized FIRST
    const missingUnconf = await verifyPaymosWebhookSignature({
      secret: undefined,
      signatureHeader: "",
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
    });
    expect(missingUnconf.valid).toBe(false);
    if (!missingUnconf.valid) expect(missingUnconf.reason).toBe("missing_signature");

    const malformedUnconf = await verifyPaymosWebhookSignature({
      secret: undefined,
      signatureHeader: "bad",
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
    });
    expect(malformedUnconf.valid).toBe(false);
    if (!malformedUnconf.valid) expect(malformedUnconf.reason).toBe("malformed_header");

    const skewedUnconf = await verifyPaymosWebhookSignature({
      secret: undefined,
      signatureHeader: header,
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW + 500,
    });
    expect(skewedUnconf.valid).toBe(false);
    if (!skewedUnconf.valid) expect(skewedUnconf.reason).toBe("timestamp_skew");

    const oversizedUnconf = await verifyPaymosWebhookSignature({
      secret: undefined,
      signatureHeader: header,
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW,
      maxBodyBytes: 8,
    });
    expect(oversizedUnconf.valid).toBe(false);
    if (!oversizedUnconf.valid) expect(oversizedUnconf.reason).toBe("payload_too_large");

    // Exact boundary (300s) passes
    expect(
      (
        await verifyPaymosWebhookSignature({
          secret: SECRET_PRIMARY,
          signatureHeader: header,
          rawBody: VALID_INVOICE_BODY,
          nowSeconds: NOW + 300,
          toleranceSeconds: 300,
        })
      ).valid,
    ).toBe(true);

    const past = await verifyAndParsePaymosWebhook({
      secret: SECRET_PRIMARY,
      signatureHeader: header,
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW + 301,
      toleranceSeconds: 300,
    });
    expect(past.ok).toBe(false);
    if (!past.ok) {
      expect(past.stage).toBe("signature");
      expect(past.reason).toBe("timestamp_skew");
      expect(past.problem.status).toBe(401);
      expect(past.problem.code).toBe("timestamp_skew");
    }

    const future = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      signatureHeader: header,
      rawBody: VALID_INVOICE_BODY,
      nowSeconds: NOW - 301,
      toleranceSeconds: 300,
    });
    expect(future.valid).toBe(false);
    if (!future.valid) expect(future.reason).toBe("timestamp_skew");

    for (const badTol of [-1, 86_401, 1.5, Number.NaN]) {
      const res = await verifyAndParsePaymosWebhook({
        secret: SECRET_PRIMARY,
        signatureHeader: header,
        rawBody: VALID_INVOICE_BODY,
        nowSeconds: NOW,
        toleranceSeconds: badTol,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.reason).toBe("invalid_tolerance");
        expect(res.problem.code).toBe("invalid_signature");
        expect(res.problem.status).toBe(401);
      }
    }
  });
});

describe("Prototype pollution, JSON nesting depth, lone surrogates, and secret scrubbing", () => {
  it("blocks __proto__, constructor, and prototype in JSON, direct Valibot schemas, ~standard, and array expandos", async () => {
    const payloads = [
      '{"__proto__":{"polluted":true},"event_id":"evt_p1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
      '{"event_id":"evt_p2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","__proto__":{"polluted":true}}}',
      '{"event_id":"evt_p3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","constructor":{"prototype":{"polluted":true}}}}',
      '{"event_id":"evt_p4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","prototype":{"polluted":true}}}',
    ];

    for (const raw of payloads) {
      const header = await buildPaymosWebhookSignatureHeader({
        secret: SECRET_PRIMARY,
        timestamp: NOW,
        rawBody: raw,
      });
      const res = await verifyAndParsePaymosWebhook({
        secret: SECRET_PRIMARY,
        signatureHeader: header,
        rawBody: raw,
        nowSeconds: NOW,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.stage).toBe("validation");
        expect(res.reason).toBe("unsafe_json_payload");
        expect(res.problem.status).toBe(400);
        expect(res.problem.code).toBe("unsafe_json_payload");
      }
    }

    // Direct v.safeParse & ~standard.validate on root __proto__, nested data.order.__proto__, envelope, and per-event schemas
    const rootWithProto: Record<string, unknown> = {
      event_id: "evt_p5",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_1" },
    };
    Object.defineProperty(rootWithProto, "__proto__", {
      value: { polluted: true },
      enumerable: true,
      configurable: true,
    });
    expect(v.safeParse(paymosWebhookEventSchema, rootWithProto).success).toBe(false);
    expect(v.safeParse(paymosWebhookEnvelopeSchema, rootWithProto).success).toBe(false);
    expect(v.safeParse(paymosInvoicePaidWebhookSchema, rootWithProto).success).toBe(false);
    const stdRes = paymosWebhookEventSchema["~standard"].validate(rootWithProto);
    expect("issues" in stdRes && (stdRes.issues?.length ?? 0) > 0).toBe(true);
    expect(safeParsePaymosWebhookEvent(rootWithProto).success).toBe(false);
    expect(() => parsePaymosWebhookEvent(rootWithProto)).toThrow();

    // Nested data.order.__proto__ (where inner schema is plain object())
    const orderWithProto: Record<string, unknown> = {
      external_id: "ord-1",
      amount: "10.00",
      currency: "USD",
    };
    Object.defineProperty(orderWithProto, "__proto__", {
      value: { polluted: true },
      enumerable: true,
      configurable: true,
    });
    const nestedEvent = {
      event_id: "evt_p6",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_1", order: orderWithProto },
    };
    expect(v.safeParse(paymosWebhookEventSchema, nestedEvent).success).toBe(false);
    expect(v.safeParse(paymosInvoiceWebhookDataSchema, nestedEvent.data).success).toBe(false);

    // Array expando property with __proto__ / constructor
    const poisonedProducts: unknown[] = [
      { title: "Pro", quantity: 1, unit_amount: "10.00" },
    ];
    Object.defineProperty(poisonedProducts, "__proto__", {
      value: { polluted: true },
      enumerable: true,
      configurable: true,
    });
    expect(hasUnsafeOwnKeys(poisonedProducts)).toBe(true);
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-expando",
        products: poisonedProducts,
      }).success,
    ).toBe(false);

    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("guards safeJsonParse() against excessive nesting depth while allowing brackets inside JSON strings", () => {
    const deepArrays = "[".repeat(500) + "]".repeat(500);
    const deepObjects = '{"a":'.repeat(100) + "1" + "}".repeat(100);
    expect(() => safeJsonParse(deepArrays)).toThrow(JsonNestingDepthError);
    expect(() => safeJsonParse(deepObjects)).toThrow(JsonNestingDepthError);

    const deepWebhookRes = parsePaymosWebhook(deepObjects);
    expect(deepWebhookRes.ok).toBe(false);
    if (!deepWebhookRes.ok) {
      expect(deepWebhookRes.reason).toBe("invalid_json");
      expect(deepWebhookRes.problem.status).toBe(400);
    }

    // Brackets inside JSON string literals must NOT trigger false depth errors
    const manyBracketsInString = JSON.stringify({ msg: "{".repeat(120) + "[".repeat(120) });
    expect(safeJsonParse(manyBracketsInString)).toEqual({
      msg: "{".repeat(120) + "[".repeat(120),
    });
  });

  it("handles valid JSON containing escaped lone UTF-16 surrogates (\\uD800) cleanly without throwing URIError", async () => {
    const rawSurrogateJson =
      '{"event_id":"evt_surr_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","payment":{"currency":"\\uD800xxxx","network":"TRC20","expected":"10.00"}}}';

    // 1. parsePaymosWebhook returns clean 400 validation_error (no uncaught URIError!)
    const parseRes = parsePaymosWebhook(rawSurrogateJson);
    expect(parseRes.ok).toBe(false);
    if (!parseRes.ok) {
      expect(parseRes.reason).toBe("validation_error");
      expect(parseRes.problem.status).toBe(400);
    }

    // 2. createPaymosWebhookHandler returns clean 400 RFC 9457 (never 500 or uncaught rejection!)
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      onEvent: () => undefined,
    });
    const res = await handler(await makeSignedRequest(rawSurrogateJson));
    expect(res.status).toBe(400);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.code).toBe("validation_error");
  });

  it("enforces maxBodyBytes, strict UTF-8, lone surrogates, BOM consistency, and non-object JSON roots", async () => {
    const oversized = "x".repeat(2_048);
    const header = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: oversized,
    });
    const overRes = await verifyAndParsePaymosWebhook({
      secret: SECRET_PRIMARY,
      signatureHeader: header,
      rawBody: oversized,
      nowSeconds: NOW,
      maxBodyBytes: 1_024,
    });
    expect(overRes.ok).toBe(false);
    if (!overRes.ok) {
      expect(overRes.reason).toBe("payload_too_large");
      expect(overRes.problem.status).toBe(413);
    }

    const utf8Res = parsePaymosWebhook(new Uint8Array([0xff, 0xfe, 0xfd]));
    expect(utf8Res.ok).toBe(false);
    if (!utf8Res.ok) expect(utf8Res.reason).toBe("invalid_utf8");

    const surrogateRes = parsePaymosWebhook(
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":"\uD800"}}',
    );
    expect(surrogateRes.ok).toBe(false);
    if (!surrogateRes.ok) expect(surrogateRes.reason).toBe("invalid_utf8");

    const bomStrRes = parsePaymosWebhook(`\uFEFF${VALID_INVOICE_BODY}`);
    const bomBytesRes = parsePaymosWebhook(
      new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(VALID_INVOICE_BODY)]),
    );
    expect(bomStrRes.ok).toBe(false);
    expect(bomBytesRes.ok).toBe(false);

    for (const root of ["null", "[]", '"hello"', "42"]) {
      const r = parsePaymosWebhook(root);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.reason).toBe("validation_error");
    }

    await expect(
      verifyAndParsePaymosWebhookOrThrow({
        secret: SECRET_PRIMARY,
        signatureHeader: "t=1700000000,v1=" + "0".repeat(64),
        rawBody: VALID_INVOICE_BODY,
        nowSeconds: NOW,
      }),
    ).rejects.toBeInstanceOf(PaymosWebhookError);
  });

  it("never echoes webhook secrets or raw secret-like inputs in ProblemDetails when validation fails", async () => {
    const poisonedBody = JSON.stringify({
      event_id: "evt_secret_test",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: {
        invoice_id: "inv_1",
        payment: {
          currency: "sk_live_superSecretLeak999",
          network: "TRC20",
          expected: "10.00",
        },
      },
    });
    const header = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: poisonedBody,
    });
    const res = await verifyAndParsePaymosWebhook({
      secret: SECRET_PRIMARY,
      signatureHeader: header,
      rawBody: poisonedBody,
      nowSeconds: NOW,
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      const serialized = JSON.stringify(res.problem);
      expect(serialized).not.toContain("sk_live_superSecretLeak999");
      expect(serialized).not.toContain(SECRET_PRIMARY);
      expect(res.problem.status).toBe(400);
      expect(res.problem.errors?.[0]?.field).toBe("data.payment.currency");
    }
  });
});

describe("Web Fetch createPaymosWebhookHandler() & InMemoryWebhookDedupeStore", () => {
  it("enforces HTTP 405 Method Not Allowed and HTTP 415 Unsupported Media Type with opt-out", async () => {
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      onEvent: () => undefined,
    });

    const getRes = await handler(await makeSignedRequest("", { method: "GET" }));
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("allow")).toBe("POST");
    expect(getRes.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(getRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(getRes.headers.get("cache-control")).toBe("no-store");

    // Missing or non-JSON Content-Type -> 415 unsupported_media_type
    for (const badCt of [null, "", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]) {
      const res = await handler(await makeSignedRequest(VALID_INVOICE_BODY, { contentType: badCt }));
      expect(res.status, `content-type=${String(badCt)}`).toBe(415);
      expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.code).toBe("unsupported_media_type");
    }

    // Valid JSON Content-Types (including charset params and structured +json) pass
    for (const okCt of [
      "application/json",
      "APPLICATION/JSON; charset=utf-8",
      "application/vnd.paymos+json; charset=utf-8",
    ]) {
      const body = JSON.stringify({
        event_id: `evt_ct_${okCt.length}`,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data: { invoice_id: "inv_1" },
      });
      const res = await handler(await makeSignedRequest(body, { contentType: okCt }));
      expect(res.status, `ok content-type=${okCt}`).toBe(200);
    }

    // Opt-out requireJsonContentType: false allows text/plain
    const relaxed = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      requireJsonContentType: false,
      onEvent: () => undefined,
    });
    expect(
      (await relaxed(await makeSignedRequest(VALID_INVOICE_BODY, { contentType: "text/plain" })))
        .status,
    ).toBe(200);
  });

  it("eliminates secret-presence oracles across ALL request shapes (configured vs unconfigured vs throwing secret)", async () => {
    const configured = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      maxBodyBytes: 512,
      onEvent: () => undefined,
    });
    const unconfigured = createPaymosWebhookHandler({
      secret: undefined,
      nowSeconds: NOW,
      maxBodyBytes: 512,
      onEvent: () => undefined,
    });
    const throwingSecret = createPaymosWebhookHandler({
      secret: async () => {
        throw new Error("KMS unavailable");
      },
      nowSeconds: NOW,
      maxBodyBytes: 512,
      onEvent: () => undefined,
    });

    const probes: Array<{ name: string; build: () => Promise<Request> }> = [
      {
        name: "missing signature",
        build: () => makeSignedRequest(VALID_INVOICE_BODY, { headerOverride: null }),
      },
      {
        name: "malformed header",
        build: () => makeSignedRequest(VALID_INVOICE_BODY, { headerOverride: "not-a-valid-sig" }),
      },
      {
        name: "expired timestamp",
        build: () => makeSignedRequest(VALID_INVOICE_BODY, { timestamp: NOW - 600 }),
      },
      {
        name: "oversized Content-Length",
        build: () =>
          makeSignedRequest(VALID_INVOICE_BODY, { extraHeaders: { "content-length": "99999" } }),
      },
      {
        name: "unsupported Content-Type",
        build: () => makeSignedRequest(VALID_INVOICE_BODY, { contentType: "text/plain" }),
      },
      {
        name: "fresh wrong signature",
        build: () => makeSignedRequest(VALID_INVOICE_BODY, { secret: "whsec_wrong_secret" }),
      },
    ];

    for (const probe of probes) {
      const rConf = await configured(await probe.build());
      const rUnconf = await unconfigured(await probe.build());
      const rThrow = await throwingSecret(await probe.build());

      expect(rUnconf.status, `${probe.name}: unconfigured status`).toBe(rConf.status);
      expect(rThrow.status, `${probe.name}: throwing status`).toBe(rConf.status);

      const bConf = await rConf.json();
      expect(await rUnconf.json(), `${probe.name}: unconfigured body`).toEqual(bConf);
      expect(await rThrow.json(), `${probe.name}: throwing body`).toEqual(bConf);
    }
  });

  it("rejects both declared Content-Length > maxBodyBytes and streaming bodies > maxBodyBytes with HTTP 413", async () => {
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      maxBodyBytes: 512,
      onEvent: () => undefined,
    });

    const declaredRes = await handler(
      await makeSignedRequest(VALID_INVOICE_BODY, {
        extraHeaders: { "content-length": "999999" },
      }),
    );
    expect(declaredRes.status).toBe(413);
    expect((await declaredRes.json()).code).toBe("payload_too_large");

    const bigBody = JSON.stringify({
      event_id: "evt_big",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_1", pad: "a".repeat(1024) },
    });
    const bigSig = await buildPaymosWebhookSignatureHeader({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: bigBody,
    });
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const bytes = new TextEncoder().encode(bigBody);
        controller.enqueue(bytes.subarray(0, 300));
        controller.enqueue(bytes.subarray(300));
        controller.close();
      },
    });
    const streamingReq = new Request("https://merchant.example/webhooks/paymos", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: bigSig,
      },
      body: stream,
      // @ts-expect-error - Node undici fetch requires duplex for streaming Request bodies
      duplex: "half",
    });
    const streamRes = await handler(streamingReq);
    expect(streamRes.status).toBe(413);
    expect((await streamRes.json()).code).toBe("payload_too_large");
  });

  it("releases dedupe lock on handler throw or non-2xx Response, deduplicates replays, and never leaks errors", async () => {
    let calls = 0;
    const store = new InMemoryWebhookDedupeStore({ maxEntries: 10 });
    const observed: unknown[] = [];

    const handler = createPaymosWebhookHandler({
      secret: [SECRET_PRIMARY, SECRET_SECONDARY],
      nowSeconds: NOW,
      dedupeStore: store,
      onHandlerError: (err) => {
        observed.push(err);
        throw new Error("observer failure must be isolated");
      },
      async onEvent() {
        calls += 1;
        if (calls === 1) {
          throw new Error(`DB exploded with ${SECRET_PRIMARY} and sk_live_secret_xyz`);
        }
        if (calls === 2) {
          return new Response("upstream busy", { status: 503 });
        }
      },
    });

    const r1 = await handler(await makeSignedRequest(VALID_INVOICE_BODY));
    expect(r1.status).toBe(500);
    const t1 = await r1.text();
    expect(t1).not.toContain("DB exploded");
    expect(t1).not.toContain(SECRET_PRIMARY);
    expect(t1).not.toContain("sk_live_secret_xyz");
    expect(observed).toHaveLength(1);
    expect(store.inFlightCount).toBe(0);

    const r2 = await handler(await makeSignedRequest(VALID_INVOICE_BODY));
    expect(r2.status).toBe(503);
    expect(store.inFlightCount).toBe(0);
    expect(store.processedCount).toBe(0);

    const r3 = await handler(await makeSignedRequest(VALID_INVOICE_BODY));
    expect(r3.status).toBe(200);
    expect(await r3.json()).toEqual({ received: true });
    expect(store.processedCount).toBe(1);

    const r4 = await handler(await makeSignedRequest(VALID_INVOICE_BODY));
    expect(r4.status).toBe(200);
    expect(await r4.json()).toEqual({ received: true, duplicate: true });
    expect(calls).toBe(3);
  });

  it("returns retryable 503 Retry-After: 5 for concurrent in_flight and overloaded dedupe store", async () => {
    const store = new InMemoryWebhookDedupeStore({ maxEntries: 1 });
    let releaseFirst!: () => void;
    const firstBlocked = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      dedupeStore: store,
      async onEvent() {
        await firstBlocked;
      },
    });

    const reqA = await makeSignedRequest(VALID_INVOICE_BODY);
    const reqB = await makeSignedRequest(VALID_INVOICE_BODY);
    const otherBody = JSON.stringify({
      event_id: "evt_wh_002",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: "inv_wh_002" },
    });
    const reqC = await makeSignedRequest(otherBody);

    const pendingA = handler(reqA);
    await Promise.resolve();
    await Promise.resolve();

    const inFlightRes = await handler(reqB);
    expect(inFlightRes.status).toBe(503);
    expect(inFlightRes.headers.get("retry-after")).toBe("5");
    expect((await inFlightRes.json()).code).toBe("event_in_flight");

    const overloadedRes = await handler(reqC);
    expect(overloadedRes.status).toBe(503);
    expect(overloadedRes.headers.get("retry-after")).toBe("5");
    expect((await overloadedRes.json()).code).toBe("webhook_overloaded");

    releaseFirst();
    expect((await pendingA).status).toBe(200);
  });

  it("supports deterministic TTL expiry and FIFO processed eviction in InMemoryWebhookDedupeStore", () => {
    let nowMs = 1_000_000;
    const store = new InMemoryWebhookDedupeStore({
      maxEntries: 2,
      inFlightTtlMs: 5_000,
      ttlMs: 10_000,
      clock: () => nowMs,
    });

    expect(store.tryStart("evt_1")).toBe("acquired");
    expect(store.tryStart("evt_1")).toBe("in_flight");
    nowMs += 5_000;
    expect(store.tryStart("evt_1")).toBe("acquired");
    store.markProcessed("evt_1");
    expect(store.tryStart("evt_1")).toBe("processed");

    nowMs += 10_000;
    expect(store.tryStart("evt_1")).toBe("acquired");
    store.markProcessed("evt_1");

    expect(store.tryStart("evt_2")).toBe("acquired");
    store.markProcessed("evt_2");
    expect(store.size).toBe(2);

    expect(store.tryStart("evt_3")).toBe("acquired");
    expect(store.size).toBe(2);

    expect(() => new InMemoryWebhookDedupeStore({ maxEntries: 0 })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => new InMemoryWebhookDedupeStore({ ttlMs: 0 })).toThrow(PaymosConfigurationError);
  });

  it("supports custom Valibot schema, custom headerName, dedupeStore: false, and startup validation", async () => {
    const customSchema = v.object({
      event_id: v.string(),
      event_type: v.literal("invoice.paid"),
    });
    let seen = 0;
    const customHandler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      signatureHeader: "X-Custom-Signature",
      dedupeStore: false,
      schema: customSchema,
      onEvent(ev) {
        if (ev.event_id === "evt_wh_001") seen += 1;
      },
    });

    expect(
      (
        await customHandler(
          await makeSignedRequest(VALID_INVOICE_BODY, { headerName: "X-Custom-Signature" }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await customHandler(
          await makeSignedRequest(VALID_INVOICE_BODY, { headerName: "X-Custom-Signature" }),
        )
      ).status,
    ).toBe(200);
    expect(seen).toBe(2);

    expect(() =>
      createPaymosWebhookHandler({
        secret: SECRET_PRIMARY,
        maxBodyBytes: 0,
        onEvent: () => undefined,
      }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      createPaymosWebhookHandler({
        secret: SECRET_PRIMARY,
        signatureHeader: "Bad Header\r\n",
        onEvent: () => undefined,
      }),
    ).toThrow(PaymosConfigurationError);
    expect(toProblemDetails(new PaymosWebhookError("invalid_signature")).status).toBe(401);
  });
});
