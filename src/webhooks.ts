import { safeParse, type BaseIssue, type GenericSchema } from "valibot";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./constants.js";
import {
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookError,
  buildWebhookProblemResponse,
  createProblemResponse,
  formatValibotProblemDetails,
  toAsciiLowerCase,
  toProblemDetails,
  type PaymosProblemDetails,
  type PaymosWebhookErrorCode,
} from "./errors.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "./json.js";
import {
  parsePaymosWebhookSignatureHeader,
  paymosWebhookEventTypeSchema,
  paymosWebhookSignatureHeaderSchema,
  type ParsedPaymosWebhookSignatureHeader,
} from "./primitives.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  hmacSha256Bytes,
  importHmacKey,
  isStringOrBytes,
  toBytes,
  verifyHmacSha256WithKey,
} from "./signing.js";
import { isWellFormedUtf8String, utf8ByteLength } from "./utf8.js";
import {
  isPaymosRefundWebhookEvent,
  parsePaymosWebhookEvent,
  paymosInvoiceAwaitingPaymentWebhookSchema,
  paymosInvoiceCancelledWebhookSchema,
  paymosInvoiceConfirmingWebhookSchema,
  paymosInvoiceExpiredWebhookSchema,
  paymosInvoicePaidLateWebhookSchema,
  paymosInvoicePaidOverWebhookSchema,
  paymosInvoicePaidWebhookSchema,
  paymosInvoiceUnderpaidWaitingWebhookSchema,
  paymosInvoiceUnderpaidWebhookSchema,
  paymosInvoiceWebhookDataSchema,
  paymosPaymentChannelDepositConfirmedWebhookSchema,
  paymosPaymentChannelDepositConfirmingWebhookSchema,
  paymosPaymentChannelDepositReorgedWebhookSchema,
  paymosPaymentChannelDepositWebhookDataSchema,
  paymosRefundWebhookDataSchema,
  paymosWebhookEnvelopeSchema,
  paymosWebhookEventSchema,
  paymosWebhookVersionSchema,
  paymosWithdrawalCancelledWebhookSchema,
  paymosWithdrawalCompletedWebhookSchema,
  paymosWithdrawalCompletionRewoundWebhookSchema,
  paymosWithdrawalCreatedWebhookSchema,
  paymosWithdrawalFailedWebhookSchema,
  paymosWithdrawalProcessingWebhookSchema,
  paymosWithdrawalWebhookDataSchema,
  safeParsePaymosWebhookEvent,
  type PaymosInvoiceWebhookData,
  type PaymosPaymentChannelDepositWebhookData,
  type PaymosRefundWebhookData,
  type PaymosWebhookEnvelope,
  type PaymosWebhookEvent,
  type PaymosWebhookEventInput,
  type PaymosWebhookVariantSchema,
  type PaymosWithdrawalWebhookData,
} from "./webhook-schemas.js";

export {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookError,
  createProblemResponse,
  formatValibotProblemDetails,
  isPaymosRefundWebhookEvent,
  parsePaymosWebhookEvent,
  parsePaymosWebhookSignatureHeader,
  paymosInvoiceAwaitingPaymentWebhookSchema,
  paymosInvoiceCancelledWebhookSchema,
  paymosInvoiceConfirmingWebhookSchema,
  paymosInvoiceExpiredWebhookSchema,
  paymosInvoicePaidLateWebhookSchema,
  paymosInvoicePaidOverWebhookSchema,
  paymosInvoicePaidWebhookSchema,
  paymosInvoiceUnderpaidWaitingWebhookSchema,
  paymosInvoiceUnderpaidWebhookSchema,
  paymosInvoiceWebhookDataSchema,
  paymosPaymentChannelDepositConfirmedWebhookSchema,
  paymosPaymentChannelDepositConfirmingWebhookSchema,
  paymosPaymentChannelDepositReorgedWebhookSchema,
  paymosPaymentChannelDepositWebhookDataSchema,
  paymosRefundWebhookDataSchema,
  paymosWebhookEnvelopeSchema,
  paymosWebhookEventSchema,
  paymosWebhookEventTypeSchema,
  paymosWebhookSignatureHeaderSchema,
  paymosWebhookVersionSchema,
  paymosWithdrawalCancelledWebhookSchema,
  paymosWithdrawalCompletedWebhookSchema,
  paymosWithdrawalCompletionRewoundWebhookSchema,
  paymosWithdrawalCreatedWebhookSchema,
  paymosWithdrawalFailedWebhookSchema,
  paymosWithdrawalProcessingWebhookSchema,
  paymosWithdrawalWebhookDataSchema,
  safeParsePaymosWebhookEvent,
  toProblemDetails,
  type ParsedPaymosWebhookSignatureHeader,
  type PaymosInvoiceWebhookData,
  type PaymosPaymentChannelDepositWebhookData,
  type PaymosProblemDetails,
  type PaymosRefundWebhookData,
  type PaymosWebhookEnvelope,
  type PaymosWebhookErrorCode,
  type PaymosWebhookEvent,
  type PaymosWebhookEventInput,
  type PaymosWebhookVariantSchema,
  type PaymosWithdrawalWebhookData,
};

const MAX_ROTATION_SECRETS = 8;
const DEFAULT_IN_FLIGHT_TTL_MS = 300_000; // 5 minutes
const DEFAULT_PROCESSED_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_DEDUPE_ENTRIES = 10_000;
const DUMMY_TIMING_HMAC_KEY = "paymos_dummy_constant_time_hmac_key_00";
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type PaymosWebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export type PaymosWebhookSecretInput = string | readonly string[] | null | undefined;

export interface SignPaymosWebhookInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly secondarySecret?: string | undefined;
}

export interface SignedPaymosWebhookResult {
  readonly timestamp: number;
  readonly signature: string;
  readonly secondarySignature?: string;
  readonly header: string;
}

export interface VerifyPaymosWebhookSignatureInput {
  /** Single `whsec_*` secret or array of active rotation secrets (1..8, every item non-blank). */
  readonly secret: PaymosWebhookSecretInput;
  /** Raw `X-Webhook-Signature` header string. Optional when `headers` is supplied. */
  readonly signatureHeader?: string | null | undefined;
  /** Web Standard `Headers` or Node/plain header map (`IncomingHttpHeaders`). */
  readonly headers?: PaymosWebhookHeadersInput | null | undefined;
  /** Custom header name when reading from `headers`. Defaults to `"X-Webhook-Signature"`. */
  readonly headerName?: string | undefined;
  /** Exact raw request body (`string`, `Uint8Array`, or Node `Buffer`). */
  readonly rawBody: string | Uint8Array;
  /** Deterministic reference Unix timestamp in seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  readonly nowSeconds?: number | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Maximum allowed raw body size in bytes. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
}

export type PaymosWebhookVerificationFailureReason =
  | "empty_secret"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type PaymosWebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: PaymosWebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export type PaymosWebhookParseFailureReason =
  | "invalid_body"
  | "payload_too_large"
  | "invalid_utf8"
  | "invalid_json"
  | "unsafe_json_payload"
  | "validation_error";

export type PaymosWebhookParseResult<TEvent = PaymosWebhookEvent> =
  | {
      readonly ok: true;
      readonly event: TEvent;
    }
  | {
      readonly ok: false;
      readonly reason: PaymosWebhookParseFailureReason;
      readonly message: string;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
      readonly issues?: readonly BaseIssue<unknown>[];
    };

export interface ParsePaymosWebhookOptions<TEvent = PaymosWebhookEvent> {
  readonly schema?: GenericSchema<unknown, TEvent> | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly secrets?: readonly string[] | undefined;
}

export interface VerifyAndParsePaymosWebhookInput<TEvent = PaymosWebhookEvent>
  extends VerifyPaymosWebhookSignatureInput {
  readonly schema?: GenericSchema<unknown, TEvent> | undefined;
}

export type VerifyAndParsePaymosWebhookResult<TEvent = PaymosWebhookEvent> =
  | {
      readonly ok: true;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: true }>;
      readonly event: TEvent;
    }
  | {
      readonly ok: false;
      readonly stage: "signature";
      readonly reason: PaymosWebhookVerificationFailureReason;
      readonly message: string;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: false }>;
    }
  | {
      readonly ok: false;
      readonly stage: "validation";
      readonly reason: PaymosWebhookParseFailureReason;
      readonly message: string;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: true }>;
      readonly issues?: readonly BaseIssue<unknown>[];
    };

/**
 * Strictly normalizes a single secret or rotation array of secrets (1..8 items).
 * Fails closed (`null`) if ANY item is non-string or blank/whitespace-only so misconfigured
 * secret arrays never silently drop entries.
 */
function normalizeSecrets(secret: PaymosWebhookSecretInput): readonly string[] | null {
  if (typeof secret === "string") {
    return secret.trim() === "" ? null : [secret];
  }
  if (!Array.isArray(secret) || secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
    return null;
  }
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const item of secret) {
    if (typeof item !== "string" || item.trim() === "") {
      return null;
    }
    if (!seen.has(item)) {
      seen.add(item);
      unique.push(item);
    }
  }
  return unique.length > 0 ? unique : null;
}

function getRawBodyByteLength(rawBody: string | Uint8Array): number {
  return typeof rawBody === "string" ? utf8ByteLength(rawBody) : rawBody.byteLength;
}

function isJsonContentType(headerValue: string | null): boolean {
  if (typeof headerValue !== "string" || headerValue.trim() === "") {
    return false;
  }
  const semiIdx = headerValue.indexOf(";");
  const essence = toAsciiLowerCase(
    (semiIdx === -1 ? headerValue : headerValue.slice(0, semiIdx)).trim(),
  );
  return essence === "application/json" || STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence);
}

type HeaderResolution =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: "missing_signature" | "malformed_header" };

function resolveSignatureHeader(input: {
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: PaymosWebhookHeadersInput | null | undefined;
  readonly headerName?: string | undefined;
}): HeaderResolution {
  const headerName = input.headerName ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (typeof headerName !== "string" || !RFC7230_TOKEN_RE.test(headerName)) {
    return { ok: false, reason: "malformed_header" };
  }

  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: input.signatureHeader };
  }

  const { headers } = input;
  if (headers === undefined || headers === null) {
    return { ok: false, reason: "missing_signature" };
  }

  if (headers instanceof Headers) {
    const val = headers.get(headerName);
    if (val === null || val.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: val };
  }

  if (typeof headers !== "object" || Array.isArray(headers)) {
    return { ok: false, reason: "malformed_header" };
  }

  const targetLower = toAsciiLowerCase(headerName);
  let foundValue: string | readonly string[] | undefined;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return { ok: false, reason: "malformed_header" };
      }
      foundValue = headers[key];
    }
  }

  if (foundValue === undefined) {
    return { ok: false, reason: "missing_signature" };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) {
      return { ok: false, reason: "missing_signature" };
    }
    if (foundValue.length > 1) {
      return { ok: false, reason: "malformed_header" };
    }
    const single = foundValue[0];
    if (typeof single !== "string" || single.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: single };
  }
  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }
  return { ok: true, value: foundValue };
}

function mapSignatureReasonToErrorCode(
  reason: PaymosWebhookVerificationFailureReason,
): PaymosWebhookErrorCode {
  switch (reason) {
    case "missing_signature":
      return "missing_signature";
    case "malformed_header":
      return "malformed_header";
    case "timestamp_skew":
      return "timestamp_skew";
    case "payload_too_large":
      return "payload_too_large";
    // Mask internal secret/clock/tolerance/body-type errors as generic invalid_signature
    // so HTTP callers never receive secret-presence or configuration oracles.
    case "empty_secret":
    case "invalid_tolerance":
    case "invalid_timestamp":
    case "invalid_body":
    case "signature_mismatch":
      return "invalid_signature";
  }
}

function mapParseReasonToErrorCode(reason: PaymosWebhookParseFailureReason): PaymosWebhookErrorCode {
  switch (reason) {
    case "payload_too_large":
      return "payload_too_large";
    case "invalid_utf8":
      return "invalid_utf8";
    case "invalid_json":
      return "invalid_json";
    case "unsafe_json_payload":
      return "unsafe_json_payload";
    case "invalid_body":
    case "validation_error":
      return "validation_error";
  }
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}` using Web Crypto.
 */
export async function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): Promise<string> {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError("Webhook timestamp must be a non-negative integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }

  const payload = concatBytes(toBytes(`${timestamp}.`), toBytes(rawBody));
  const digest = await hmacSha256Bytes(secret, payload);
  return bytesToHex(digest);
}

/**
 * Signs a Paymos webhook payload and builds the `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 * Supports dual-`v1` secret rotation via `secondarySecret`.
 */
export async function signPaymosWebhook(
  input: SignPaymosWebhookInput,
): Promise<SignedPaymosWebhookResult> {
  const signature = await signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let secondarySignature: string | undefined;

  if (input.secondarySecret !== undefined && input.secondarySecret.trim() !== "") {
    secondarySignature = await signPaymosWebhookPayload(
      input.secondarySecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondarySignature}`);
  }

  return secondarySignature !== undefined
    ? {
        timestamp: input.timestamp,
        signature,
        secondarySignature,
        header: parts.join(","),
      }
    : {
        timestamp: input.timestamp,
        signature,
        header: parts.join(","),
      };
}

/**
 * Convenience helper returning just the formatted `X-Webhook-Signature` header string.
 */
export async function buildPaymosWebhookSignatureHeader(
  input: SignPaymosWebhookInput,
): Promise<string> {
  const signed = await signPaymosWebhook(input);
  return signed.header;
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`)
 * fail-closed using native Web Crypto constant-time HMAC verification (`crypto.subtle.verify`) across
 * every `(secret, candidateSignature)` pair without short-circuiting.
 *
 * Request-shape checks (body bounds, tolerance, timestamp, header presence/syntax, and replay window)
 * execute BEFORE checking secret configuration so missing secrets never create a response oracle.
 */
export async function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): Promise<PaymosWebhookVerificationResult> {
  if (!isStringOrBytes(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "maxBodyBytes must be a positive safe integer.",
    };
  }

  if (getRawBodyByteLength(input.rawBody) > maxBodyBytes) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook rawBody exceeds the maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  const headerResolution = resolveSignatureHeader(input);
  if (!headerResolution.ok) {
    return {
      valid: false,
      reason: headerResolution.reason,
      message:
        headerResolution.reason === "missing_signature"
          ? `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`
          : `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(headerResolution.value);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const candidateBuffers: (Uint8Array<ArrayBuffer> | null)[] = parsed.signatures.map((hex) =>
    hex.length === 64 ? hexToBytes(hex) : null,
  );

  // Check secret configuration AFTER request-shape & replay-window validation.
  // When unconfigured, perform a dummy constant-time HMAC verify so timing and HTTP responses
  // are completely indistinguishable from an ordinary signature mismatch (zero secret-presence oracle).
  const secrets = normalizeSecrets(input.secret);
  if (!secrets) {
    const dummyKey = await importHmacKey(DUMMY_TIMING_HMAC_KEY, ["verify"]);
    for (const candidateBytes of candidateBuffers) {
      if (candidateBytes && candidateBytes.byteLength === 32) {
        await verifyHmacSha256WithKey(dummyKey, candidateBytes, payload);
      }
    }
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  let matchedIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSignature = "";

  // Check every (secret, candidate) pair via constant-time Web Crypto HMAC verification
  // without early-exit to avoid secret-index or signature-index timing leaks.
  for (let secretIndex = 0; secretIndex < secrets.length; secretIndex += 1) {
    const key = await importHmacKey(secrets[secretIndex]!, ["verify"]);
    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBytes = candidateBuffers[sigIndex];
      if (!candidateBytes || candidateBytes.byteLength !== 32) {
        continue;
      }
      const isMatch = await verifyHmacSha256WithKey(key, candidateBytes, payload);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
        matchedSignature = parsed.signatures[sigIndex]!;
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Decodes and validates a raw Paymos webhook body against {@link paymosWebhookEventSchema}
 * (or a custom Valibot v1 schema).
 *
 * Enforces `maxBodyBytes` (default `1 MiB`), strict UTF-8 decoding (rejecting lone surrogates and
 * invalid byte sequences), O(N) nesting-depth & prototype-pollution-safe JSON parsing (rejecting
 * `__proto__`, `constructor`, and `prototype`), and redacted RFC 9457 Problem Details formatting.
 */
export function parsePaymosWebhook<TEvent = PaymosWebhookEvent>(
  rawBody: string | Uint8Array,
  options?: ParsePaymosWebhookOptions<TEvent>,
): PaymosWebhookParseResult<TEvent> {
  const fail = (
    reason: PaymosWebhookParseFailureReason,
    message: string,
    extra?: {
      readonly issues?: readonly BaseIssue<unknown>[] | undefined;
      readonly problem?: PaymosProblemDetails | undefined;
    },
  ): Extract<PaymosWebhookParseResult<TEvent>, { ok: false }> => {
    const errorCode = mapParseReasonToErrorCode(reason);
    const problem =
      extra?.problem ??
      new PaymosWebhookError(errorCode, message, { secrets: options?.secrets }).toProblemDetails();
    const error = new PaymosWebhookError(errorCode, message, {
      secrets: options?.secrets,
      validationErrors: problem.errors,
    });
    return extra?.issues
      ? { ok: false, reason, message: error.message, error, problem, issues: extra.issues }
      : { ok: false, reason, message: error.message, error, problem };
  };

  if (!isStringOrBytes(rawBody)) {
    return fail("invalid_body", "Webhook rawBody must be a string or Uint8Array.");
  }

  const maxBodyBytes = options?.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return fail("invalid_body", "maxBodyBytes must be a positive safe integer.");
  }

  if (getRawBodyByteLength(rawBody) > maxBodyBytes) {
    return fail(
      "payload_too_large",
      `Webhook rawBody exceeds the maximum allowed size (${maxBodyBytes} bytes).`,
    );
  }

  let jsonText: string;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      return fail(
        "invalid_utf8",
        "Webhook body contains invalid UTF-8 (unpaired surrogate code units).",
      );
    }
    jsonText = rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(rawBody);
    } catch {
      return fail("invalid_utf8", "Webhook body contains invalid UTF-8 byte sequences.");
    }
  }

  let parsedJson: unknown;
  try {
    parsedJson = safeJsonParse(jsonText);
  } catch (parseErr) {
    if (parseErr instanceof UnsafeJsonKeyError) {
      return fail(
        "unsafe_json_payload",
        "Webhook JSON payload contains forbidden prototype-polluting keys.",
      );
    }
    if (parseErr instanceof JsonNestingDepthError) {
      return fail("invalid_json", "Webhook JSON payload exceeds maximum allowed nesting depth.");
    }
    return fail("invalid_json", "Webhook body is not valid JSON.");
  }

  if (parsedJson === null || typeof parsedJson !== "object" || Array.isArray(parsedJson)) {
    return fail("validation_error", "Webhook JSON payload must be a JSON object.");
  }

  if (hasUnsafeOwnKeys(parsedJson)) {
    return fail(
      "unsafe_json_payload",
      "Webhook JSON payload contains forbidden prototype-polluting keys.",
    );
  }

  const schema = (options?.schema ?? paymosWebhookEventSchema) as GenericSchema<unknown, TEvent>;
  try {
    const result = safeParse(schema, parsedJson);
    if (!result.success) {
      const problem = formatValibotProblemDetails(result.issues, {
        detail: "Webhook payload failed schema validation.",
        secrets: options?.secrets,
      });
      const summary =
        problem.errors && problem.errors.length > 0
          ? problem.errors
              .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
              .join("; ")
          : problem.detail;
      return fail("validation_error", summary, { issues: result.issues, problem });
    }

    return {
      ok: true,
      event: result.output,
    };
  } catch {
    return fail("validation_error", "Webhook payload failed schema validation.");
  }
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over exact raw bytes first, then strictly decodes
 * UTF-8, runs prototype-pollution-safe JSON parsing, and validates with Valibot v1 in one fail-closed call.
 */
export async function verifyAndParsePaymosWebhook<TEvent = PaymosWebhookEvent>(
  input: VerifyAndParsePaymosWebhookInput<TEvent>,
): Promise<VerifyAndParsePaymosWebhookResult<TEvent>> {
  const verification = await verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    const { reason } = verification;
    const errorCode = mapSignatureReasonToErrorCode(reason);
    const error = new PaymosWebhookError(errorCode);
    const problem = error.toProblemDetails();
    return {
      ok: false,
      stage: "signature",
      reason,
      message: error.message,
      error,
      problem,
      verification,
    };
  }

  const normalizedSecrets = normalizeSecrets(input.secret) ?? [];
  const parsed = parsePaymosWebhook(input.rawBody, {
    schema: input.schema,
    maxBodyBytes: input.maxBodyBytes,
    secrets: normalizedSecrets,
  });

  if (!parsed.ok) {
    return parsed.issues
      ? {
          ok: false,
          stage: "validation",
          reason: parsed.reason,
          message: parsed.message,
          error: parsed.error,
          problem: parsed.problem,
          verification,
          issues: parsed.issues,
        }
      : {
          ok: false,
          stage: "validation",
          reason: parsed.reason,
          message: parsed.message,
          error: parsed.error,
          problem: parsed.problem,
          verification,
        };
  }

  return {
    ok: true,
    verification,
    event: parsed.event,
  };
}

/**
 * Throwing convenience wrapper around {@link verifyAndParsePaymosWebhook}.
 * Throws a client-safe RFC 9457 {@link PaymosWebhookError} on any signature or validation failure.
 */
export async function verifyAndParsePaymosWebhookOrThrow<TEvent = PaymosWebhookEvent>(
  input: VerifyAndParsePaymosWebhookInput<TEvent>,
): Promise<{
  readonly verification: Extract<PaymosWebhookVerificationResult, { valid: true }>;
  readonly event: TEvent;
}> {
  const result = await verifyAndParsePaymosWebhook(input);
  if (!result.ok) {
    throw result.error;
  }
  return {
    verification: result.verification,
    event: result.event,
  };
}

// ---------------------------------------------------------------------------
// Bounded Race-Safe Webhook Deduplication Store (keyed on signed event.event_id)
// ---------------------------------------------------------------------------

export type PaymosWebhookDedupeStartResult =
  | "acquired"
  | "in_flight"
  | "processed"
  | "overloaded";

export interface PaymosWebhookDedupeStore {
  tryStart(
    eventId: string,
  ): PaymosWebhookDedupeStartResult | Promise<PaymosWebhookDedupeStartResult>;
  markProcessed(eventId: string): void | Promise<void>;
  release(eventId: string): void | Promise<void>;
}

export interface InMemoryWebhookDedupeStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly ttlMs?: number | undefined;
  readonly inFlightTtlMs?: number | undefined;
  readonly clock?: (() => number) | undefined;
}

/**
 * Race-safe, retry-safe, strictly bounded in-memory webhook deduplication store keyed on verified `event_id`.
 * For multi-instance production deployments, supply a shared Redis/Postgres `PaymosWebhookDedupeStore`.
 */
export class InMemoryWebhookDedupeStore implements PaymosWebhookDedupeStore {
  readonly #inFlight = new Map<string, number>();
  readonly #processed = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;

  constructor(options: InMemoryWebhookDedupeStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new PaymosConfigurationError("InMemoryWebhookDedupeStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new PaymosConfigurationError("InMemoryWebhookDedupeStore clock must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUPE_ENTRIES;
    this.#ttlMs = options.ttlMs ?? DEFAULT_PROCESSED_TTL_MS;
    this.#inFlightTtlMs = options.inFlightTtlMs ?? DEFAULT_IN_FLIGHT_TTL_MS;
    this.#clock = options.clock ?? Date.now;

    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new PaymosConfigurationError("maxEntries must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new PaymosConfigurationError("ttlMs must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new PaymosConfigurationError("inFlightTtlMs must be a positive integer.");
    }
  }

  #pruneMapHead(map: Map<string, number>, nowMs: number): void {
    for (const [id, expiresAtMs] of map) {
      if (expiresAtMs <= nowMs) {
        map.delete(id);
      } else {
        break;
      }
    }
  }

  #pruneExpired(nowMs: number): void {
    this.#pruneMapHead(this.#inFlight, nowMs);
    this.#pruneMapHead(this.#processed, nowMs);
  }

  #evictProcessedToMakeRoom(): void {
    while (
      this.#inFlight.size + this.#processed.size >= this.#maxEntries &&
      this.#processed.size > 0
    ) {
      const oldestKey = this.#processed.keys().next().value;
      if (oldestKey === undefined) break;
      this.#processed.delete(oldestKey);
    }
  }

  tryStart(eventId: string): PaymosWebhookDedupeStartResult {
    const nowMs = this.#clock();
    this.#pruneExpired(nowMs);

    if (this.#processed.has(eventId)) {
      return "processed";
    }
    if (this.#inFlight.has(eventId)) {
      return "in_flight";
    }

    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictProcessedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      return "overloaded";
    }

    this.#inFlight.set(eventId, nowMs + this.#inFlightTtlMs);
    return "acquired";
  }

  markProcessed(eventId: string): void {
    const nowMs = this.#clock();
    this.#inFlight.delete(eventId);
    this.#pruneExpired(nowMs);
    this.#processed.delete(eventId);
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictProcessedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size < this.#maxEntries) {
      this.#processed.set(eventId, nowMs + this.#ttlMs);
    }
  }

  release(eventId: string): void {
    this.#inFlight.delete(eventId);
  }

  get size(): number {
    return this.#inFlight.size + this.#processed.size;
  }

  get inFlightCount(): number {
    return this.#inFlight.size;
  }

  get processedCount(): number {
    return this.#processed.size;
  }
}

// ---------------------------------------------------------------------------
// Standard Web Fetch Webhook Handler (Node 20+, Bun, Deno, Cloudflare Workers, Next.js, Hono)
// ---------------------------------------------------------------------------

class PayloadTooLargeError extends Error {
  constructor() {
    super("Webhook payload exceeds the maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

async function cancelBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

async function readBoundedRawBytes(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  const buffer = new Uint8Array(await request.arrayBuffer());
  if (buffer.byteLength > maxBodyBytes) {
    throw new PayloadTooLargeError();
  }
  return buffer;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly matchedSecretIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookHandlerContext {
  readonly request: Request;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
}

export type PaymosWebhookSecretResolver =
  | PaymosWebhookSecretInput
  | ((request: Request) => PaymosWebhookSecretInput | Promise<PaymosWebhookSecretInput>);

export interface CreatePaymosWebhookHandlerOptions<TEvent = PaymosWebhookEvent> {
  /** Paymos webhook signing secret (`whsec_*`), array of rotation secrets, or async resolver. */
  readonly secret: PaymosWebhookSecretResolver;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Header carrying the Paymos signature. Defaults to `"X-Webhook-Signature"`. */
  readonly signatureHeader?: string | undefined;
  /** Maximum raw request body size in bytes before returning HTTP `413`. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
  /** Require a JSON `Content-Type` header (`application/json` or `application/*+json`). Defaults to `true`. */
  readonly requireJsonContentType?: boolean | undefined;
  /** Optional deterministic clock returning Unix seconds (or fixed number) for tests. */
  readonly nowSeconds?: number | (() => number) | undefined;
  /** Optional custom Valibot schema (defaults to {@link paymosWebhookEventSchema}). */
  readonly schema?: GenericSchema<unknown, TEvent> | undefined;
  /** Optional key extractor when using a custom schema whose event ID lives at a custom field. */
  readonly getEventId?: ((event: TEvent) => string | undefined) | undefined;
  /**
   * Event deduplication store keyed on verified `event.event_id` (never the unsigned `X-Webhook-Id` header).
   * Defaults to a bounded `InMemoryWebhookDedupeStore`. Pass `false` to disable built-in deduplication.
   */
  readonly dedupeStore?: PaymosWebhookDedupeStore | false | undefined;
  /**
   * Invoked ONLY after raw-body HMAC verification, UTF-8/prototype-safe JSON parsing, Valibot validation,
   * and deduplication succeed.
   */
  readonly onEvent: (
    event: TEvent,
    context: PaymosWebhookHandlerContext,
  ) => Response | void | Promise<Response | void>;
  /**
   * Optional server-side observability hook invoked when `onEvent` or the dedupe store throws.
   * Never affects the client-safe RFC 9457 error response returned to the caller.
   */
  readonly onHandlerError?: ((error: unknown, event: TEvent) => void) | undefined;
}

function defaultExtractEventId(event: unknown): string | undefined {
  if (event !== null && typeof event === "object" && "event_id" in event) {
    const id = (event as { readonly event_id?: unknown }).event_id;
    return typeof id === "string" && id.trim() !== "" ? id : undefined;
  }
  return undefined;
}

/**
 * Creates a standards-based Web Fetch `(request: Request) => Promise<Response>` handler for Paymos webhooks.
 * Works across Node.js 20+, Bun, Deno, Cloudflare Workers, Next.js App Router, and Hono with zero Node-only deps.
 *
 * Processing order eliminates secret-presence oracles:
 * `405 Method` -> `415 Content-Type` -> `413 Content-Length` -> `401 missing_signature` ->
 * `401 malformed_header` -> `401 timestamp_skew` -> bounded body read -> resolve secret & constant-time HMAC.
 *
 * All error responses conform to RFC 9457 (`application/problem+json; charset=utf-8`), include
 * `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, and never leak raw exception messages.
 */
export function createPaymosWebhookHandler<TEvent = PaymosWebhookEvent>(
  options: CreatePaymosWebhookHandlerOptions<TEvent>,
): (request: Request) => Promise<Response> {
  if (!options || typeof options !== "object" || typeof options.onEvent !== "function") {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() requires an onEvent(event, context) callback.",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `createPaymosWebhookHandler() toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  let headerName: string = PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (options.signatureHeader !== undefined) {
    if (
      typeof options.signatureHeader !== "string" ||
      !RFC7230_TOKEN_RE.test(options.signatureHeader)
    ) {
      throw new PaymosConfigurationError(
        "createPaymosWebhookHandler() signatureHeader must be a valid RFC 7230 header token.",
      );
    }
    headerName = options.signatureHeader;
  }

  const requireJsonContentType = options.requireJsonContentType ?? true;
  const dedupeStore: PaymosWebhookDedupeStore | null =
    options.dedupeStore === false
      ? null
      : (options.dedupeStore ?? new InMemoryWebhookDedupeStore());
  const getEventId = options.getEventId ?? defaultExtractEventId;

  return async (request: Request): Promise<Response> => {
    // 1. Enforce POST-only before touching headers/body/secrets.
    if (request.method.toUpperCase() !== "POST") {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("method_not_allowed", {
        extraHeaders: { allow: "POST" },
      });
    }

    // 2. Enforce JSON Content-Type (415 Unsupported Media Type) by default.
    if (requireJsonContentType && !isJsonContentType(request.headers.get("content-type"))) {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("unsupported_media_type");
    }

    // 3. Reject declared Content-Length > maxBodyBytes before reading body.
    const declaredLength = request.headers.get("content-length");
    if (
      declaredLength !== null &&
      /^\d+$/.test(declaredLength.trim()) &&
      Number(declaredLength.trim()) > maxBodyBytes
    ) {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("payload_too_large");
    }

    // 4. Reject missing/malformed signature header or out-of-window timestamp before reading body
    //    or resolving secrets (eliminates secret-presence oracles on malformed/replayed requests).
    const signatureHeader = request.headers.get(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("missing_signature");
    }

    const parsedHeader = parsePaymosWebhookSignatureHeader(signatureHeader);
    if (!parsedHeader) {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("malformed_header");
    }

    let nowSeconds: number;
    if (typeof options.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds();
      } catch {
        await cancelBodySafely(request);
        return buildWebhookProblemResponse("invalid_signature");
      }
    } else {
      nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    }

    if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("invalid_signature");
    }

    if (Math.abs(nowSeconds - parsedHeader.timestamp) > toleranceSeconds) {
      await cancelBodySafely(request);
      return buildWebhookProblemResponse("timestamp_skew");
    }

    // 5. Read exact raw bytes within streaming maxBodyBytes bound.
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (readErr) {
      if (readErr instanceof PayloadTooLargeError) {
        return buildWebhookProblemResponse("payload_too_large");
      }
      return buildWebhookProblemResponse("validation_error");
    }

    // 6. Resolve signing secret(s) AFTER all cheap request-shape & replay-window checks.
    //    Passing resolvedSecret directly into verifyAndParsePaymosWebhook guarantees identical
    //    constant-time dummy verification + 401 invalid_signature whether unconfigured or mismatched.
    let resolvedSecret: PaymosWebhookSecretInput;
    try {
      resolvedSecret =
        typeof options.secret === "function" ? await options.secret(request) : options.secret;
    } catch {
      resolvedSecret = undefined;
    }

    // 7. Verify HMAC-SHA256 + decode UTF-8 + prototype-safe JSON + Valibot v1 schema validation.
    let verified: VerifyAndParsePaymosWebhookResult<TEvent>;
    try {
      verified = await verifyAndParsePaymosWebhook({
        secret: resolvedSecret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
        maxBodyBytes,
        schema: options.schema,
      });
    } catch {
      return buildWebhookProblemResponse("webhook_handler_error");
    }

    if (!verified.ok) {
      return createProblemResponse(verified.problem);
    }

    const { event, verification } = verified;

    // 8. Deduplicate on signed event.event_id (never unsigned X-Webhook-Id header).
    const eventId = getEventId(event);
    let claimed = false;
    if (dedupeStore && eventId !== undefined) {
      let startState: PaymosWebhookDedupeStartResult;
      try {
        startState = await dedupeStore.tryStart(eventId);
      } catch (storeErr) {
        try {
          options.onHandlerError?.(storeErr, event);
        } catch {
          // Ignore observer errors.
        }
        return buildWebhookProblemResponse("webhook_handler_error");
      }

      if (startState === "processed") {
        return new Response(JSON.stringify({ received: true, duplicate: true }), {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-content-type-options": "nosniff",
            "cache-control": "no-store",
          },
        });
      }
      if (startState === "in_flight") {
        return buildWebhookProblemResponse("event_in_flight", {
          extraHeaders: { "retry-after": "5" },
        });
      }
      if (startState === "overloaded") {
        return buildWebhookProblemResponse("webhook_overloaded", {
          extraHeaders: { "retry-after": "5" },
        });
      }
      if (startState !== "acquired") {
        try {
          options.onHandlerError?.(
            new PaymosError("Webhook dedupe store returned an unexpected tryStart() state."),
            event,
          );
        } catch {
          // Ignore observer errors.
        }
        return buildWebhookProblemResponse("webhook_handler_error");
      }
      claimed = true;
    }

    // 9. Invoke user handler with strict release-on-failure / release-on-non-2xx semantics.
    const context: PaymosWebhookHandlerContext = {
      request,
      rawBytes,
      verification: {
        timestamp: verification.timestamp,
        matchedSignature: verification.matchedSignature,
        matchedIndex: verification.matchedIndex,
        matchedSecretIndex: verification.matchedSecretIndex,
        signatureCount: verification.signatureCount,
        skewSeconds: verification.skewSeconds,
      },
    };

    let handlerResponse: Response | void;
    try {
      handlerResponse = await options.onEvent(event, context);
    } catch (handlerErr) {
      if (dedupeStore && claimed && eventId !== undefined) {
        await Promise.resolve(dedupeStore.release(eventId)).catch(() => undefined);
      }
      try {
        options.onHandlerError?.(handlerErr, event);
      } catch {
        // Ignore observer errors.
      }
      return buildWebhookProblemResponse("webhook_handler_error");
    }

    if (
      handlerResponse instanceof Response &&
      (handlerResponse.status < 200 || handlerResponse.status >= 300)
    ) {
      if (dedupeStore && claimed && eventId !== undefined) {
        await Promise.resolve(dedupeStore.release(eventId)).catch(() => undefined);
      }
      return handlerResponse;
    }

    if (dedupeStore && claimed && eventId !== undefined) {
      try {
        await dedupeStore.markProcessed(eventId);
      } catch (markErr) {
        try {
          options.onHandlerError?.(markErr, event);
        } catch {
          // Ignore observer errors.
        }
      }
    }

    if (handlerResponse instanceof Response) {
      return handlerResponse;
    }

    return new Response(JSON.stringify({ received: true }), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      },
    });
  };
}
