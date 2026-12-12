import {
  check,
  minValue,
  number,
  object,
  picklist,
  pipe,
  regex,
  safeInteger,
  string,
  type InferInput,
  type InferOutput,
} from "valibot";
import {
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_REFUND_MODES,
  PAYMOS_REFUND_STATUSES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  isPaymosDepositOnlyNetwork,
} from "./constants.js";
import { toAsciiLowerCase } from "./errors.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const SIGNED_DECIMAL_AMOUNT_RE = /^-?(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const URL_WHITESPACE_OR_CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\s]/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const PRINTABLE_ASCII_NO_SPACE_RE = /^[\x21-\x7e]+$/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const IPV4_STRICT_DECIMAL_RE = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const PUBLIC_DNS_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const RFC3339_TIMESTAMP_RE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))$/;

const MAX_DECIMAL_LENGTH = 40;
const MAX_SIGNED_DECIMAL_LENGTH = 41;
const MAX_ISO_TIMESTAMP_LENGTH = 64;
const MAX_URL_LENGTH = 2_048;
const MAX_CURSOR_LENGTH = 2_048;
const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

function daysInUtcMonth(year: number, month: number): number {
  switch (month) {
    case 2: {
      const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
      return isLeap ? 29 : 28;
    }
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

export function isValidIsoTimestamp(value: string): boolean {
  if (value.length === 0 || value.length > MAX_ISO_TIMESTAMP_LENGTH) {
    return false;
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    return false;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInUtcMonth(year, month)) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;

  if (match[7] === undefined) {
    const offsetHour = Number(match[9]);
    const offsetMinute = Number(match[10]);
    if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) {
      return false;
    }
  }

  return !Number.isNaN(Date.parse(value));
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0) return true; // 0.0.0.0/8 (this host)
  if (a === 10) return true; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (RFC 6598 CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (RFC 5737 TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 (6to4 Relay Anycast)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (Benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (RFC 5737 TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (RFC 5737 TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false;
}

function parseIpv6Groups(rawInner: string): number[] | null {
  if (rawInner.length === 0 || rawInner.includes("%")) {
    return null;
  }

  let normalized = rawInner;
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(normalized.slice(lastColon + 1));
    if (!ipv4Match) return null;
    const octets = [
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    ];
    if (octets.some((o) => o > 255)) return null;
    const high = ((octets[0]! << 8) | octets[1]!).toString(16);
    const low = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = normalized.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentList = (part: string): number[] | null => {
    if (part === "") return [];
    const tokens = part.split(":");
    const result: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
        return null;
      }
      result.push(Number.parseInt(token, 16));
    }
    return result;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSegmentList(doubleColonParts[0]!);
  const right = parseSegmentList(doubleColonParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isPrivateOrReservedHostname(hostname: string): boolean {
  const rawHost = toAsciiLowerCase(hostname);
  if (rawHost.length === 0) return true;

  // Reject leading dot or consecutive dots BEFORE stripping a single trailing DNS root dot
  // (blocks ".example.com", "example.com..", "0177.0.0.1..", "0x7f.0.0.1..", "127.1..").
  if (rawHost.startsWith(".") || rawHost.includes("..")) {
    return true;
  }

  const hasTrailingDot = rawHost.endsWith(".");
  const host = hasTrailingDot ? rawHost.slice(0, -1) : rawHost;
  if (host.length === 0) return true;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }

  // IPv6 literal
  if (host.startsWith("[") && host.endsWith("]")) {
    if (hasTrailingDot) return true;
    const groups = parseIpv6Groups(host.slice(1, -1));
    if (!groups) return true;

    const g0 = groups[0]!;
    const g1 = groups[1]!;
    const g2 = groups[2]!;
    const g3 = groups[3]!;
    const g4 = groups[4]!;
    const g5 = groups[5]!;

    // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6 — unconditionally rejected)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true;
    // ::ffff:0:0:0/96 (IPv4-translated RFC 2765)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
    // 64:ff9b::/96 (NAT64 well-known) and 64:ff9b:1::/48 (NAT64 local-use)
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return true;
    }
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
    // 100::/64 (Discard-Only RFC 6666)
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
    // 2001::/23 (IETF protocol assignments: Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID)
    if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return true;
    // 2001:db8::/32 (Documentation RFC 3849)
    if (g0 === 0x2001 && g1 === 0x0db8) return true;
    // 2002::/16 (6to4)
    if (g0 === 0x2002) return true;
    // fc00::/7 (ULA), fe80::/10 (Link-local), fec0::/10 (Site-local), ff00::/8 (Multicast)
    if ((g0 & 0xfe00) === 0xfc00) return true;
    if ((g0 & 0xffc0) === 0xfe80) return true;
    if ((g0 & 0xffc0) === 0xfec0) return true;
    if ((g0 & 0xff00) === 0xff00) return true;

    return false;
  }

  // Strict decimal dotted-quad IPv4 (reject trailing dots on IP literals like "127.0.0.1.")
  const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(host);
  if (ipv4Match) {
    if (hasTrailingDot) return true;
    return isPrivateOrReservedIpv4Octets(
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    );
  }

  // Must be a multi-label public DNS hostname with a valid alphabetic or punycode TLD.
  // Rejects single-label intranet hostnames ("metadata", "redis") AND numeric/octal/hex IPv4
  // trailing-dot bypasses ("0177.0.0.1.", "0x7f.0.0.1.", "127.1.", "2130706433.").
  const labels = host.split(".");
  if (labels.length < 2) {
    return true;
  }
  const tld = labels[labels.length - 1]!;
  if (!PUBLIC_DNS_TLD_RE.test(tld)) {
    return true;
  }

  return false;
}

function hasInvalidRawAuthorityPort(rawAuthority: string): boolean {
  let portPart: string | null = null;
  if (rawAuthority.startsWith("[")) {
    const closeBracket = rawAuthority.indexOf("]");
    if (closeBracket === -1) return true;
    const afterBracket = rawAuthority.slice(closeBracket + 1);
    if (afterBracket.length === 0) return false;
    if (!afterBracket.startsWith(":")) return true;
    portPart = afterBracket.slice(1);
  } else {
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx === -1) return false;
    // Reject multiple colons outside IPv6 brackets
    if (rawAuthority.indexOf(":", colonIdx + 1) !== -1) return true;
    portPart = rawAuthority.slice(colonIdx + 1);
  }

  // Reject empty port ("example.com:/"), non-digit port, port 0 ("example.com:0" / ":00"), or >65535
  if (portPart.length === 0 || !/^\d+$/.test(portPart)) {
    return true;
  }
  const portNum = Number(portPart);
  return !Number.isSafeInteger(portNum) || portNum < 1 || portNum > 65_535;
}

export interface PaymosSafeHttpsUrlOptions {
  /**
   * When `true`, allows private/loopback/local hostnames (for example `localhost` in dev setups).
   * Defaults to `false` (strict SSRF-safe public HTTPS URLs only).
   */
  readonly allowPrivateHosts?: boolean | undefined;
}

function validateSafeHttpsUrl(value: string, allowPrivateHosts: boolean): boolean {
  if (value.length === 0 || value.length > MAX_URL_LENGTH) return false;
  if (!isWellFormedUtf8String(value)) return false;
  if (URL_WHITESPACE_OR_CONTROL_RE.test(value)) return false;
  if (value.includes("\\")) return false;
  if (toAsciiLowerCase(value.slice(0, 8)) !== "https://") return false;

  const afterScheme = value.slice(8);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.length === 0 || rawAuthority.includes("@")) return false;
  if (hasInvalidRawAuthorityPort(rawAuthority)) return false;

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.hostname.length === 0) return false;
  if (parsed.port === "0") return false;
  if (!allowPrivateHosts && isPrivateOrReservedHostname(parsed.hostname)) return false;
  return true;
}

/**
 * Factory creating a strict HTTPS-only URL schema.
 * Rejects `http:`, `javascript:`, `data:`, embedded userinfo (`@` / `:@`), empty or `0` ports,
 * backslashes, whitespace, C0/DEL/C1 controls, `\u2028`/`\u2029`, lone surrogates, and (by default)
 * localhost/loopback/private/RFC-6890/IPv6-special SSRF targets.
 */
export function createPaymosSafeHttpsUrlSchema(options: PaymosSafeHttpsUrlOptions = {}) {
  const allowPrivateHosts = options.allowPrivateHosts === true;
  return pipe(
    string("URL must be a string."),
    check(
      (value) => validateSafeHttpsUrl(value, allowPrivateHosts),
      allowPrivateHosts
        ? "URL must be a valid HTTPS URL without embedded credentials, invalid ports, backslashes, whitespace, or control characters."
        : "URL must be a valid public HTTPS URL without embedded credentials, private/reserved hosts, invalid ports, backslashes, whitespace, or control characters.",
    ),
  );
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`).
 * Fails closed on empty/oversized headers, whitespace around commas or `=`, extra `=`, unknown keys
 * outside `t`/`v1`, duplicate/leading-zero/non-integer `t=`, non-64-lowercase-hex `v1=`, or missing `v1=`.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    // Reject empty segments and ANY whitespace around commas (also blocks Web Headers.get() ", " joins).
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const separator = rawPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    const key = rawPart.slice(0, separator);
    const value = rawPart.slice(separator + 1);
    if (key === "" || value === "" || value.includes("=") || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp < 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      // Strictly reject unknown keys outside canonical 't' and 'v1'.
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

function createPrefixedIdSchema(prefix: string, label: string) {
  const pattern = new RegExp(`^${prefix}_[A-Za-z0-9_-]{1,64}$`);
  return pipe(
    string(`${label} must be a string.`),
    regex(
      pattern,
      `${label} must start with '${prefix}_' followed by 1 to 64 URL-safe identifier characters.`,
    ),
  );
}

function createUtf8BoundedTextSchema(options: {
  readonly label: string;
  readonly maxScalars: number;
  readonly allowEmpty?: boolean;
  readonly allowMultiline?: boolean;
}) {
  const disallowedControlRe = options.allowMultiline
    ? /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/
    : CONTROL_CHARS_RE;
  const maxCodeUnits = options.maxScalars * 2;

  return pipe(
    string(`${options.label} must be a string.`),
    check(
      (value) => value.length <= maxCodeUnits,
      `${options.label} must be at most ${options.maxScalars} characters.`,
    ),
    check(
      (value) => isWellFormedUtf8String(value),
      `${options.label} must be valid UTF-8 without lone surrogate code units.`,
    ),
    check(
      (value) => !disallowedControlRe.test(value),
      `${options.label} must not contain control characters.`,
    ),
    check(
      (value) => options.allowEmpty === true || value.trim().length > 0,
      `${options.label} must not be empty or whitespace-only.`,
    ),
    check(
      (value) => countUnicodeScalars(value) <= options.maxScalars,
      `${options.label} must be at most ${options.maxScalars} characters.`,
    ),
  );
}

// ── Prefixed Paymos Object Identifier Schemas ────────────────────────────────

export const paymosProjectIdSchema = createPrefixedIdSchema("prj", "project_id");
export const paymosInvoiceIdSchema = createPrefixedIdSchema("inv", "invoice_id");
export const paymosWithdrawalIdSchema = createPrefixedIdSchema("wdr", "withdrawal_id");
export const paymosPaymentChannelIdSchema = createPrefixedIdSchema("pc", "payment_channel_id");
export const paymosPaymentChannelDepositIdSchema = createPrefixedIdSchema(
  "pcd",
  "payment_channel_deposit_id",
);
export const paymosEventIdSchema = createPrefixedIdSchema("evt", "event_id");
export const paymosPriceIdSchema = createPrefixedIdSchema("price", "price_id");

// ── API Key, Secret & Signature Header Schemas ───────────────────────────────

/** Paymos API key schema (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`, bounded <= 264 chars). */
export const paymosApiKeySchema = pipe(
  string("Paymos API key must be a string."),
  regex(
    /^(?:pk|rk)_(?:live|test)_[A-Za-z0-9_-]{1,256}$/,
    "Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by 1 to 256 URL-safe key characters.",
  ),
);

/** Paymos Payment API key schema (`pk_live_*`, `pk_test_*`). */
export const paymosPaymentApiKeySchema = pipe(
  string("Paymos Payment API key must be a string."),
  regex(
    /^pk_(?:live|test)_[A-Za-z0-9_-]{1,256}$/,
    "Paymos Payment API key must start with pk_live_ or pk_test_ followed by 1 to 256 URL-safe key characters.",
  ),
);

/** Paymos Payout API key schema (`rk_live_*`, `rk_test_*`). */
export const paymosPayoutApiKeySchema = pipe(
  string("Paymos Payout API key must be a string."),
  regex(
    /^rk_(?:live|test)_[A-Za-z0-9_-]{1,256}$/,
    "Paymos Payout API key must start with rk_live_ or rk_test_ followed by 1 to 256 URL-safe key characters.",
  ),
);

/** Paymos API signing secret schema (`sk_live_*`, `sk_test_*`, bounded <= 520 chars). */
export const paymosApiSecretSchema = pipe(
  string("Paymos API secret must be a string."),
  regex(
    /^sk_(?:live|test)_[A-Za-z0-9_+/=-]{1,512}$/,
    "Paymos API secret must start with sk_live_ or sk_test_ followed by 1 to 512 secret characters.",
  ),
);

/** Paymos webhook signing secret schema (`whsec_*`, bounded <= 518 chars). */
export const paymosWebhookSecretSchema = pipe(
  string("Paymos webhook signing secret must be a string."),
  regex(
    /^whsec_[A-Za-z0-9_+/=-]{1,512}$/,
    "Paymos webhook signing secret must start with 'whsec_' followed by 1 to 512 secret characters.",
  ),
);

/** Validates the Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`). */
export const paymosWebhookSignatureHeaderSchema = pipe(
  string("X-Webhook-Signature header must be a string."),
  check(
    (value) => parsePaymosWebhookSignatureHeader(value) !== null,
    "Invalid X-Webhook-Signature header. Expected 't={unix_seconds},v1={64_lowercase_hex}' with a single canonical timestamp and 1..16 valid v1 signatures.",
  ),
);

/** Valibot schema for signed Paymos Merchant API request headers (`Authorization` + `X-Request-Timestamp`). */
export const paymosRequestHeadersSchema = object({
  Authorization: pipe(
    string("Authorization header must be a string."),
    regex(
      /^HMAC-SHA256 (?:pk|rk)_(?:live|test)_[A-Za-z0-9_-]{1,256}:[A-Za-z0-9+/]{43}=$/,
      "Authorization header must follow 'HMAC-SHA256 {api_key}:{44_char_base64_signature}'.",
    ),
  ),
  [PAYMOS_TIMESTAMP_HEADER]: pipe(
    string("X-Request-Timestamp header must be a string."),
    regex(
      /^(?:0|[1-9][0-9]{0,15})$/,
      "X-Request-Timestamp must be a canonical Unix timestamp string.",
    ),
  ),
});

// ── Decimal Amount Schemas ───────────────────────────────────────────────────

/**
 * Strict positive decimal amount string: 1..20 integer digits, 0..18 fractional digits, > 0.
 * Rejects zero, negative values, leading `+`, NaN, Infinity, scientific notation, leading zeros (except `0.x`), and whitespace.
 */
export const paymosDecimalAmountSchema = pipe(
  string("Amount must be a decimal string."),
  check(
    (value) => value.length <= MAX_DECIMAL_LENGTH && DECIMAL_AMOUNT_RE.test(value),
    'Amount must be a positive decimal string with 1..20 integer digits and 0..18 fractional digits (for example "10.00").',
  ),
  check(
    (value) =>
      value.length > MAX_DECIMAL_LENGTH ||
      !DECIMAL_AMOUNT_RE.test(value) ||
      NON_ZERO_DIGIT_RE.test(value),
    "Amount must be strictly greater than zero.",
  ),
);

/**
 * Non-negative decimal amount string: 1..20 integer digits, 0..18 fractional digits.
 * Allows `"0"` / `"0.00"` (used for unit prices, fees, paid/remaining totals, and zero balances).
 */
export const paymosNonNegativeAmountSchema = pipe(
  string("Amount must be a decimal string."),
  check(
    (value) => value.length <= MAX_DECIMAL_LENGTH && DECIMAL_AMOUNT_RE.test(value),
    'Amount must be a non-negative decimal string with 1..20 integer digits and 0..18 fractional digits (for example "0.00" or "10.00").',
  ),
);

/**
 * Signed decimal amount string: optional leading `-`, 1..20 integer digits, 0..18 fractional digits.
 * Allows positive, zero, and negative overdraft balances while rejecting `-0` / `-0.00`.
 */
export const paymosSignedAmountSchema = pipe(
  string("Amount must be a signed decimal string."),
  check(
    (value) => value.length <= MAX_SIGNED_DECIMAL_LENGTH && SIGNED_DECIMAL_AMOUNT_RE.test(value),
    'Amount must be a signed decimal string with optional leading "-", 1..20 integer digits, and 0..18 fractional digits (for example "-10.50", "0.00", or "125.50").',
  ),
  check(
    (value) =>
      value.length > MAX_SIGNED_DECIMAL_LENGTH ||
      !SIGNED_DECIMAL_AMOUNT_RE.test(value) ||
      !(value.startsWith("-") && !NON_ZERO_DIGIT_RE.test(value)),
    "Negative zero is not a valid canonical decimal amount.",
  ),
);

// ── Asset, Network & Currency Schemas ────────────────────────────────────────

/** Supported Paymos stablecoins (4): `USDT`, `USDC`, `USD1`, `DAI`. */
export const paymosStablecoinSchema = picklist(
  PAYMOS_STABLECOINS,
  `Invalid stablecoin. Supported stablecoins (4): ${PAYMOS_STABLECOINS.join(", ")}.`,
);

/** Supported Paymos gold-backed asset (1): `XAUT`. */
export const paymosGoldBackedAssetSchema = picklist(
  PAYMOS_GOLD_BACKED_ASSETS,
  "Invalid gold-backed asset. Supported gold-backed asset: XAUT.",
);

/** Supported Paymos crypto assets (5): 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. */
export const paymosCryptoAssetSchema = picklist(
  PAYMOS_CRYPTO_ASSETS,
  `Invalid Paymos crypto asset. Supported assets: 4 stablecoins (${PAYMOS_STABLECOINS.join(", ")}) and gold-backed XAUT.`,
);

/** Alias for {@link paymosCryptoAssetSchema} (4 stablecoins and gold-backed `XAUT`). */
export const paymosTokenSchema = paymosCryptoAssetSchema;

/** Supported Paymos fiat pricing currencies (exact 45 ISO-4217 codes). */
export const paymosFiatCurrencySchema = picklist(
  PAYMOS_FIAT_CURRENCIES,
  "Invalid Paymos fiat currency. Expected one of the 45 supported ISO-4217 currency codes.",
);

/** Any supported Paymos invoice currency (5 crypto assets or 45 fiat currencies). */
export const paymosCurrencySchema = picklist(
  PAYMOS_CURRENCIES,
  "Invalid Paymos currency. Expected one of the 5 crypto assets or 45 supported ISO-4217 fiat currencies.",
);

/** Supported Paymos deposit networks (13 mainnet networks). */
export const paymosDepositNetworkSchema = picklist(
  PAYMOS_DEPOSIT_NETWORKS,
  `Invalid deposit network. Supported deposit networks (13): ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`,
);

/**
 * Supported Paymos withdrawal networks (11 mainnet networks).
 * Explicitly rejects deposit-only `NEAR` and `SUI` with a clear diagnostic message.
 */
export const paymosWithdrawalNetworkSchema = picklist(PAYMOS_WITHDRAWAL_NETWORKS, (issue) => {
  if (typeof issue.input === "string" && isPaymosDepositOnlyNetwork(issue.input)) {
    return `Network '${issue.input}' is deposit-only on Paymos and cannot be used for withdrawals. Supported withdrawal networks (11): ${PAYMOS_WITHDRAWAL_NETWORKS.join(", ")}.`;
  }
  return `Invalid withdrawal network. Supported withdrawal networks (11): ${PAYMOS_WITHDRAWAL_NETWORKS.join(", ")} (NEAR and SUI are deposit-only).`;
});

// ── Text, Timestamp, Address & URL Schemas ───────────────────────────────────

/** Merchant idempotency key for invoices and payment channels (1..128 UTF-8 chars, non-empty trimmed, no control chars). */
export const paymosExternalOrderIdSchema = createUtf8BoundedTextSchema({
  label: "external_order_id",
  maxScalars: 128,
});

/**
 * Invoice response external ID schema allowing `""` for widget/terminal invoices created without an
 * `external_order_id`, while enforcing valid UTF-8, no control chars, and <= 128 scalars.
 */
export const paymosResponseExternalOrderIdSchema = createUtf8BoundedTextSchema({
  label: "external_id",
  maxScalars: 128,
  allowEmpty: true,
});

/** Merchant idempotency key for withdrawals and refunds (1..200 UTF-8 chars, non-empty trimmed, no control chars). */
export const paymosWithdrawalExternalOrderIdSchema = createUtf8BoundedTextSchema({
  label: "external_order_id",
  maxScalars: 200,
});

/** Optional merchant customer label on invoices (1..200 UTF-8 chars, non-empty trimmed, no control chars). */
export const paymosClientIdSchema = createUtf8BoundedTextSchema({
  label: "client_id",
  maxScalars: 200,
});

/** Non-empty pagination cursor string without control characters (1..2048 chars). */
export const paymosCursorSchema = pipe(
  string("cursor must be a string."),
  check(
    (value) =>
      value.length <= MAX_CURSOR_LENGTH &&
      isWellFormedUtf8String(value) &&
      !CONTROL_CHARS_RE.test(value) &&
      value.trim().length > 0,
    "cursor must be a non-empty string without control characters.",
  ),
);

/** Strict public HTTPS-only URL schema (rejects non-HTTPS, credentials, invalid ports, control chars, backslashes, and private/reserved hosts). */
export const paymosSafeHttpsUrlSchema = createPaymosSafeHttpsUrlSchema();

/** Non-negative safe integer Unix timestamp in seconds. */
export const paymosUnixTimestampSchema = pipe(
  number("Timestamp must be a number."),
  safeInteger("Timestamp must be a safe integer."),
  minValue(0, "Timestamp must be non-negative."),
);

/** Strict ISO 8601 / RFC 3339 timestamp with real calendar validation, <= 9 fractional digits, and explicit timezone (`Z` or `±HH:MM`). */
export const paymosIsoTimestampSchema = pipe(
  string("Timestamp must be a string."),
  check(
    isValidIsoTimestamp,
    "Timestamp must be a valid RFC 3339 date-time with a timezone (for example '2026-12-09T00:00:00Z').",
  ),
);

/** Non-empty printable ASCII wallet or contract address string (1..256 chars, no whitespace or control chars). */
export const paymosWalletAddressSchema = pipe(
  string("Address must be a string."),
  check(
    (value) => value.length > 0 && value.length <= 256 && PRINTABLE_ASCII_NO_SPACE_RE.test(value),
    "Address must be a non-empty printable ASCII string of 1 to 256 characters without whitespace or control characters.",
  ),
);

// ── Status & Mode Picklist Schemas ───────────────────────────────────────────

export const paymosInvoiceStatusSchema = picklist(
  PAYMOS_INVOICE_STATUSES,
  "Invalid Paymos invoice status.",
);
export const paymosWithdrawalStatusSchema = picklist(
  PAYMOS_WITHDRAWAL_STATUSES,
  "Invalid Paymos withdrawal status.",
);
export const paymosRefundStatusSchema = picklist(
  PAYMOS_REFUND_STATUSES,
  "Invalid Paymos refund status.",
);
export const paymosRefundModeSchema = picklist(
  PAYMOS_REFUND_MODES,
  "Invalid Paymos refund mode. Expected 'full' or 'overpayment'.",
);
export const paymosSimulateInvoiceStageSchema = picklist(
  PAYMOS_SIMULATE_INVOICE_STAGES,
  "Invalid sandbox invoice simulation stage.",
);
export const paymosSimulateRefundStatusSchema = picklist(
  PAYMOS_SIMULATE_REFUND_STATUSES,
  "Invalid sandbox refund simulation status.",
);
export const paymosPaymentChannelStatusSchema = picklist(
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  "Invalid payment channel status.",
);
export const paymosPaymentChannelNetworkStatusSchema = picklist(
  PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES,
  "Invalid payment channel network status.",
);
export const paymosPaymentChannelDepositStatusSchema = picklist(
  PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES,
  "Invalid payment channel deposit status.",
);
export const paymosSimulateDepositStageSchema = picklist(
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  "Invalid sandbox deposit simulation stage.",
);
export const paymosWebhookEventTypeSchema = picklist(
  PAYMOS_WEBHOOK_EVENTS,
  "Invalid Paymos webhook event type.",
);

// ── Inferred Types ───────────────────────────────────────────────────────────

export type PaymosProjectId = InferOutput<typeof paymosProjectIdSchema>;
export type PaymosInvoiceId = InferOutput<typeof paymosInvoiceIdSchema>;
export type PaymosWithdrawalId = InferOutput<typeof paymosWithdrawalIdSchema>;
export type PaymosPaymentChannelId = InferOutput<typeof paymosPaymentChannelIdSchema>;
export type PaymosPaymentChannelDepositId = InferOutput<typeof paymosPaymentChannelDepositIdSchema>;
export type PaymosEventId = InferOutput<typeof paymosEventIdSchema>;
export type PaymosPriceId = InferOutput<typeof paymosPriceIdSchema>;

export type PaymosApiKey = InferOutput<typeof paymosApiKeySchema>;
export type PaymosPaymentApiKey = InferOutput<typeof paymosPaymentApiKeySchema>;
export type PaymosPayoutApiKey = InferOutput<typeof paymosPayoutApiKeySchema>;
export type PaymosApiSecret = InferOutput<typeof paymosApiSecretSchema>;
export type PaymosWebhookSecret = InferOutput<typeof paymosWebhookSecretSchema>;
export type PaymosWebhookSignatureHeader = InferOutput<typeof paymosWebhookSignatureHeaderSchema>;
export type PaymosRequestHeaders = InferOutput<typeof paymosRequestHeadersSchema>;

export type PaymosDecimalAmount = InferOutput<typeof paymosDecimalAmountSchema>;
export type PaymosNonNegativeAmount = InferOutput<typeof paymosNonNegativeAmountSchema>;
export type PaymosSignedAmount = InferOutput<typeof paymosSignedAmountSchema>;
export type PaymosSafeHttpsUrl = InferOutput<typeof paymosSafeHttpsUrlSchema>;
export type PaymosIsoTimestamp = InferOutput<typeof paymosIsoTimestampSchema>;
export type PaymosUnixTimestamp = InferOutput<typeof paymosUnixTimestampSchema>;
export type PaymosExternalOrderId = InferOutput<typeof paymosExternalOrderIdSchema>;
export type PaymosWithdrawalExternalOrderId = InferOutput<
  typeof paymosWithdrawalExternalOrderIdSchema
>;
export type PaymosClientId = InferOutput<typeof paymosClientIdSchema>;
export type PaymosWalletAddress = InferOutput<typeof paymosWalletAddressSchema>;

export type PaymosRequestHeadersInput = InferInput<typeof paymosRequestHeadersSchema>;
