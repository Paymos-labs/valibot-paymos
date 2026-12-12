# @paymos/valibot

Official **[Valibot v1](https://valibot.dev)** modular schemas, RFC 9457 Problem Details error formatting, Web Crypto HMAC-SHA256 signing, and fail-closed webhook verification for **[Paymos](https://paymos.io)** — dual ESM + CJS, `"sideEffects": false` tree-shakeable, Standard Schema v1 (`~standard`) ready, and zero runtime dependencies beyond your peer `valibot@^1.0.0`.

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), settled into a unified double-entry merchant ledger per asset.

- Website: [paymos.io](https://paymos.io)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDKs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Supported Currencies: [paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Error Codes: [paymos.io/docs/errors/codes](https://paymos.io/docs/errors/codes)
- Pricing: [paymos.io/pricing](https://paymos.io/pricing) — `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants), zero Paymos withdrawal commission with subsidised network fees

## Features

- **Modular Tree-Shakeable Valibot v1 (`valibot@^1.0.0`):** Built with named Valibot v1 primitives (`pipe`, `strictObject`, `object`, `looseObject`, `picklist`, `variant`, `forward`, `safeInteger`, `InferInput`, `InferOutput`) and `"sideEffects": false` so bundlers ship only the schemas you import. Every schema natively implements **Standard Schema v1** (`~standard`).
- **Three Clean Subpath Exports:**
  - `@paymos/valibot` — Full package (schemas, RFC 9457 Problem Details helpers, Web Crypto signing, and webhook verification).
  - `@paymos/valibot/schemas` — Pure browser- and edge-safe schemas and Problem Details formatters with zero Node.js built-in imports.
  - `@paymos/valibot/webhooks` — Standalone Web Crypto HMAC-SHA256 webhook verification, Valibot v1 validation, prototype-pollution-safe JSON parsing, bounded deduplication, and a Web Fetch `createPaymosWebhookHandler()`.
- **Exact Paymos Merchant API v1 Contracts:** Validates all 45 ISO-4217 fiat currencies, 5 crypto assets (4 stablecoins and gold-backed `XAUT`), 13 mainnet deposit networks, 11 withdrawal networks (explicitly rejecting deposit-only `NEAR` and `SUI`), server-calculated invoice refunds (strictly rejecting client-supplied `amount`, `currency`, `network`, `destination_address`, `address`, and `parts`), Payment Channels, confirmed-deposit feeds, unified signed balances, pagination factories, and all **18 canonical Paymos webhook event types**.
- **Hardened Money, URL & Secret-Safe RFC 9457 Errors:** Strict exact decimal amount strings (`1..20` integer digits, `0..18` fractional digits — never floating-point money), public SSRF-safe HTTPS URLs, `formatValibotProblemDetails()` that never echoes `issue.input` or secrets (`pk_*`, `rk_*`, `sk_*`, `whsec_*`, `HMAC-SHA256 ...`), and `toProblemDetails()` with zero secret-presence oracles.
- **Universal Runtime Support:** Zero Node-only crypto dependencies (`globalThis.crypto.subtle`), working across Node.js 20+, Bun, Deno, Cloudflare Workers, Next.js App Router, Hono, and modern browsers. Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) use the single canonical API origin `https://api.paymos.io`.

## Installation

```bash
npm install @paymos/valibot valibot
```

Requires `valibot@^1.0.0` and Node.js `>=20.0.0` (or any Web Crypto runtime such as Bun, Deno, Cloudflare Workers, or modern browsers for `@paymos/valibot/schemas`).

## Quick Start

### 1. Validate Requests with Tree-Shakeable Schemas (`@paymos/valibot/schemas`)

```ts
import * as v from "valibot";
import {
  createInvoiceInputSchema,
  createWithdrawalInputSchema,
  createRefundInputSchema,
  formatValibotProblemDetails,
} from "@paymos/valibot/schemas";

// Fiat-priced invoice (network must be omitted so the payer selects asset + network at checkout)
const invoiceInput = v.parse(createInvoiceInputSchema, {
  project_id: "prj_1",
  amount: "47.00",
  currency: "USD",
  external_order_id: "order-2026-001",
  products: [
    {
      title: "Studio Pro",
      description: "One-month access",
      quantity: 1,
      unit_amount: "47.00",
    },
  ],
});

// Crypto-priced invoice locked to a deposit network (all 13 networks supported, including NEAR & SUI)
const xautInvoice = v.parse(createInvoiceInputSchema, {
  project_id: "prj_1",
  amount: "0.50",
  currency: "XAUT",
  network: "ERC20",
  external_order_id: "order-xaut-001",
});

// Withdrawal (11 networks supported; NEAR and SUI are deposit-only and rejected with a clear message)
const withdrawalCheck = v.safeParse(createWithdrawalInputSchema, {
  destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
  network: "TRC20",
  currency: "USDT",
  amount: "25.00",
  external_order_id: "payout-2026-001",
});

if (!withdrawalCheck.success) {
  // Secret-safe RFC 9457 Problem Details (never echoes raw issue.input or secrets)
  const problem = formatValibotProblemDetails(withdrawalCheck.issues);
  console.error(problem);
}

// Server-calculated invoice refund (strictly rejects client-supplied amount or destination_address)
const refundInput = v.parse(createRefundInputSchema, {
  invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
  mode: "overpayment",
  external_order_id: "refund-2026-001",
});
```

### 2. Verify & Validate Webhooks in One Fail-Closed Call (`@paymos/valibot/webhooks`)

```ts
import {
  createProblemResponse,
  isPaymosRefundWebhookEvent,
  verifyAndParsePaymosWebhook,
} from "@paymos/valibot/webhooks";

export async function handlePaymosWebhook(request: Request, webhookSecrets: readonly string[]) {
  const rawBody = new Uint8Array(await request.arrayBuffer());

  // Supports both Web Headers / Node IncomingHttpHeaders and secret array rotation
  const result = await verifyAndParsePaymosWebhook({
    secret: webhookSecrets,
    headers: request.headers,
    rawBody,
    toleranceSeconds: 300, // default (0..86400)
    maxBodyBytes: 1_048_576, // default (1 MiB)
  });

  if (!result.ok) {
    // Returns RFC 9457 application/problem+json; charset=utf-8 with nosniff & no-store
    return createProblemResponse(result.problem);
  }

  const { event } = result;
  // Always deduplicate deliveries on signed event.event_id (never the unsigned X-Webhook-Id header)
  switch (event.event_type) {
    case "invoice.paid":
    case "invoice.paid_over":
      console.log("Invoice settled:", event.data.invoice_id);
      break;
    case "payment_channel.deposit.confirmed":
      console.log("Channel deposit confirmed:", event.data.id, event.data.gross);
      break;
    case "withdrawal.completed":
      if (isPaymosRefundWebhookEvent(event)) {
        console.log("Refund completed for invoice:", event.data.invoice_id);
      } else {
        console.log("Withdrawal completed:", event.data.withdrawal_id);
      }
      break;
  }

  return new Response(null, { status: 204 });
}
```

### 3. Standards-Based Web Fetch Webhook Handler (Next.js App Router, Hono, Workers, Bun, Node)

```ts
import { createPaymosWebhookHandler } from "@paymos/valibot/webhooks";

export const POST = createPaymosWebhookHandler({
  secret: process.env.PAYMOS_WEBHOOK_SECRET,
  toleranceSeconds: 300,
  async onEvent(event) {
    if (event.event_type === "invoice.paid") {
      // Fulfill order using verified event.event_id for idempotency
      console.log("Fulfill invoice:", event.data.invoice_id);
    }
  },
});
```

### 4. Sign Canonical Paymos Merchant API Requests

Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) use `https://api.paymos.io`.

```ts
import { buildCanonicalQuery, signPaymosRequest } from "@paymos/valibot";

const query = buildCanonicalQuery({
  project_id: "prj/a",
  limit: 50,
  status: ["paid_over", "paid"],
});
// => "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"

const signed = await signPaymosRequest({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  timestamp: Math.floor(Date.now() / 1000),
  method: "GET",
  path: "/v1/invoices",
  query,
});
// signed.headers => { Authorization: "HMAC-SHA256 ...", "X-Request-Timestamp": "..." }
```

## Exported Modules & Subpaths

| Subpath | Purpose | Runtime Dependencies |
|---|---|---|
| `@paymos/valibot` | Full package: schemas, RFC 9457 helpers, request signing, webhook verification & handler | Peer `valibot@^1.0.0`, Web Crypto API |
| `@paymos/valibot/schemas` | Browser/edge-safe schemas, constants, webhook event parsers, and RFC 9457 formatters | Peer `valibot@^1.0.0` only (zero Node built-ins) |
| `@paymos/valibot/webhooks` | Standalone webhook verification, Valibot parsing, dedupe store, and Web Fetch handler | Peer `valibot@^1.0.0`, Web Crypto & Fetch APIs |

### Key Exports

- **Constants:** `PAYMOS_API_BASE_URL`, `PAYMOS_TIMESTAMP_HEADER`, `PAYMOS_WEBHOOK_SIGNATURE_HEADER`, `PAYMOS_STABLECOINS` (4), `PAYMOS_GOLD_BACKED_ASSETS` (`XAUT`), `PAYMOS_CRYPTO_ASSETS` / `PAYMOS_TOKENS` (5), `PAYMOS_DEPOSIT_NETWORKS` (13), `PAYMOS_WITHDRAWAL_NETWORKS` (11), `PAYMOS_DEPOSIT_ONLY_NETWORKS` (`NEAR`, `SUI`), `PAYMOS_FIAT_CURRENCIES` (45 ISO-4217 codes), `PAYMOS_INVOICE_STATUSES` (9), `PAYMOS_WITHDRAWAL_STATUSES` (7), `PAYMOS_REFUND_STATUSES` (7), `PAYMOS_WEBHOOK_EVENTS` (18), `PAYMOS_WEBHOOK_EVENT_SET`.
- **Identifiers & Primitives:** `paymosProjectIdSchema` (`prj_`), `paymosInvoiceIdSchema` (`inv_`), `paymosWithdrawalIdSchema` (`wdr_`), `paymosPaymentChannelIdSchema` (`pc_`), `paymosPaymentChannelDepositIdSchema` (`pcd_`), `paymosEventIdSchema` (`evt_`), `paymosPriceIdSchema` (`price_`), `paymosApiKeySchema`, `paymosPaymentApiKeySchema`, `paymosPayoutApiKeySchema`, `paymosApiSecretSchema`, `paymosWebhookSecretSchema`, `paymosWebhookSignatureHeaderSchema`, `paymosRequestHeadersSchema`, `paymosTokenSchema`, `paymosStablecoinSchema`, `paymosGoldBackedAssetSchema`, `paymosDepositNetworkSchema`, `paymosWithdrawalNetworkSchema`, `paymosFiatCurrencySchema`, `paymosCurrencySchema`, `paymosDecimalAmountSchema`, `paymosNonNegativeAmountSchema`, `paymosSignedAmountSchema`, `paymosUnixTimestampSchema`, `paymosIsoTimestampSchema`, `paymosSafeHttpsUrlSchema`, `createPaymosSafeHttpsUrlSchema`, `paymosWalletAddressSchema`.
- **Request & Response Schemas:** `createInvoiceInputSchema`, `listInvoicesQuerySchema`, `confirmInvoicePaymentInputSchema`, `cancelInvoiceInputSchema`, `simulatePaymentInputSchema`, `paymosInvoiceSchema`, `paymosInvoiceListResponseSchema`, `createPaymentChannelInputSchema`, `listPaymentChannelsQuerySchema`, `paymosPaymentChannelSchema`, `paymosPaymentChannelDepositSchema`, `paymosPaymentChannelDepositFeedResponseSchema`, `createWithdrawalInputSchema`, `cancelWithdrawalInputSchema`, `listWithdrawalsQuerySchema`, `paymosWithdrawalSchema`, `createRefundInputSchema`, `simulateRefundInputSchema`, `listRefundsQuerySchema`, `paymosRefundSchema`, `paymosBalanceSchema`, `paymosBalancesResponseSchema`, `paymosProblemDetailsSchema`, `paymosServerTimeSchema`, `paymosPaginatedResponseSchema(itemSchema)`.
- **Webhooks & Errors:** `paymosWebhookEventTypeSchema`, `paymosWebhookEnvelopeSchema`, `paymosWebhookEventSchema` (18-event `variant("event_type", [...])`), all 18 per-event schemas, `isPaymosRefundWebhookEvent`, `parsePaymosWebhookEvent`, `safeParsePaymosWebhookEvent`, `verifyPaymosWebhookSignature`, `parsePaymosWebhook`, `verifyAndParsePaymosWebhook`, `verifyAndParsePaymosWebhookOrThrow`, `createPaymosWebhookHandler`, `InMemoryWebhookDedupeStore`, `formatValibotProblemDetails`, `PaymosWebhookError`, `PaymosValidationError`, `toProblemDetails`, `createProblemResponse`, `redactSecrets`, `scrubControlChars`, `safeJsonParse`.

## License

MIT — Copyright (c) 2026 Paymos Labs
