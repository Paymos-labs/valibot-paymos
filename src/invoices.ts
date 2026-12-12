import {
  array,
  boolean,
  check,
  forward,
  maxLength,
  maxValue,
  minLength,
  minValue,
  nullable,
  nullish,
  number,
  object,
  optional,
  picklist,
  pipe,
  safeInteger,
  strictObject,
  string,
  union,
  type InferInput,
  type InferOutput,
} from "valibot";
import { isPaymosCryptoAsset } from "./constants.js";
import { withSafeKeysPreCheck } from "./json.js";
import {
  paymosClientIdSchema,
  paymosCryptoAssetSchema,
  paymosCurrencySchema,
  paymosCursorSchema,
  paymosDecimalAmountSchema,
  paymosDepositNetworkSchema,
  paymosExternalOrderIdSchema,
  paymosInvoiceIdSchema,
  paymosInvoiceStatusSchema,
  paymosNonNegativeAmountSchema,
  paymosPriceIdSchema,
  paymosProjectIdSchema,
  paymosResponseExternalOrderIdSchema,
  paymosSafeHttpsUrlSchema,
  paymosSimulateInvoiceStageSchema,
  paymosUnixTimestampSchema,
  paymosWalletAddressSchema,
} from "./primitives.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const MULTILINE_CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;

const MAX_PRODUCT_TITLE_RAW_LENGTH = 400;
const MAX_PRODUCT_DESCRIPTION_RAW_LENGTH = 4_000;
const MAX_CANCEL_REASON_RAW_LENGTH = 1_000;

const productTitleSchema = pipe(
  string("Product title must be a string."),
  check(
    (value) => value.length <= MAX_PRODUCT_TITLE_RAW_LENGTH,
    "Product title must be at most 200 characters.",
  ),
  check((value) => isWellFormedUtf8String(value), "Product title must be valid UTF-8."),
  check(
    (value) => !CONTROL_CHARS_RE.test(value),
    "Product title must not contain control characters.",
  ),
  check((value) => value.trim().length > 0, "Product title must not be empty or whitespace-only."),
  check(
    (value) => countUnicodeScalars(value.trim()) <= 200,
    "Product title must be at most 200 characters.",
  ),
);

const productDescriptionSchema = pipe(
  string("Product description must be a string."),
  check(
    (value) => value.length <= MAX_PRODUCT_DESCRIPTION_RAW_LENGTH,
    "Product description must be at most 2000 characters.",
  ),
  check((value) => isWellFormedUtf8String(value), "Product description must be valid UTF-8."),
  check(
    (value) => !MULTILINE_CONTROL_CHARS_RE.test(value),
    "Product description must not contain disallowed control characters.",
  ),
  check(
    (value) => countUnicodeScalars(value.trim()) <= 2_000,
    "Product description must be at most 2000 characters.",
  ),
);

const cancelReasonSchema = pipe(
  string("Cancellation reason must be a string."),
  check(
    (value) => value.length <= MAX_CANCEL_REASON_RAW_LENGTH,
    "Cancellation reason must contain 1 to 500 characters.",
  ),
  check(
    (value) => isWellFormedUtf8String(value) && !CONTROL_CHARS_RE.test(value),
    "Cancellation reason must be valid UTF-8 without control characters.",
  ),
  check(
    (value) => value.trim().length > 0 && countUnicodeScalars(value) <= 500,
    "Cancellation reason must contain 1 to 500 characters.",
  ),
);

function hasUniqueItems(values: readonly string[]): boolean {
  const seen = new Set<string>();
  for (const item of values) {
    if (seen.has(item)) return false;
    seen.add(item);
  }
  return true;
}

/** Line item displayed on checkout (`1..50` items on invoice creation). */
export const paymosInvoiceProductInputSchema = strictObject({
  title: productTitleSchema,
  description: nullish(productDescriptionSchema),
  quantity: pipe(number(), safeInteger(), minValue(1), maxValue(2_147_483_647)),
  unit_amount: paymosNonNegativeAmountSchema,
});

/** Forward-compatible line item schema for invoice responses. */
export const paymosInvoiceProductSchema = object({
  title: productTitleSchema,
  description: nullish(productDescriptionSchema),
  quantity: pipe(number(), safeInteger(), minValue(1), maxValue(2_147_483_647)),
  unit_amount: paymosNonNegativeAmountSchema,
});

const rawCreateInvoiceInputSchema = pipe(
  strictObject({
    project_id: paymosProjectIdSchema,
    amount: paymosDecimalAmountSchema,
    currency: paymosCurrencySchema,
    external_order_id: paymosExternalOrderIdSchema,
    network: nullish(paymosDepositNetworkSchema),
    customer_fee_percent: nullish(pipe(number(), safeInteger(), minValue(0), maxValue(100))),
    client_id: nullish(paymosClientIdSchema),
    products: nullish(
      pipe(
        array(paymosInvoiceProductInputSchema),
        minLength(1, "products must contain at least 1 item when provided."),
        maxLength(50, "products must contain at most 50 items."),
      ),
    ),
  }),
  forward(
    check(
      (data) =>
        data.network === undefined || data.network === null || isPaymosCryptoAsset(data.currency),
      "network is only allowed for crypto currencies (USDT, USDC, USD1, DAI, XAUT); omit network when pricing an invoice in a fiat currency.",
    ),
    ["network"],
  ),
);

/**
 * Strict input schema for `POST /v1/invoices`.
 * Enforces that `network` may only be set for crypto currencies (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`)
 * using one of the 13 supported deposit networks, and MUST be omitted or null for fiat-priced invoices.
 */
export const createInvoiceInputSchema = withSafeKeysPreCheck(
  rawCreateInvoiceInputSchema,
  "Input must not contain forbidden object keys.",
);

/** Strict input schema for Host-to-Host `POST /v1/invoices/{id}/confirm-payment`. */
export const confirmInvoicePaymentInputSchema = withSafeKeysPreCheck(
  strictObject({
    currency: paymosCryptoAssetSchema,
    network: paymosDepositNetworkSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Strict input schema for `POST /v1/invoices/{id}/cancel`. */
export const cancelInvoiceInputSchema = withSafeKeysPreCheck(
  strictObject({
    reason: cancelReasonSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Strict input schema for `POST /v1/sandbox/invoices/{id}/simulate-payment`. */
export const simulatePaymentInputSchema = withSafeKeysPreCheck(
  strictObject({
    stage: paymosSimulateInvoiceStageSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Alias for {@link simulatePaymentInputSchema}. */
export const simulateInvoicePaymentInputSchema = simulatePaymentInputSchema;

/**
 * Order summary on invoice responses (`InvoiceContract.cs`).
 * Allows `external_id: ""` for widget/terminal invoices without an `external_order_id` and includes
 * optional `price_id` for fixed-price widget invoices.
 */
export const paymosInvoiceOrderSchema = object({
  external_id: paymosResponseExternalOrderIdSchema,
  client_id: nullish(paymosClientIdSchema),
  price_id: nullish(paymosPriceIdSchema),
  amount: paymosDecimalAmountSchema,
  currency: paymosCurrencySchema,
  network: nullish(paymosDepositNetworkSchema),
  products: nullish(array(paymosInvoiceProductSchema)),
});

export const paymosInvoiceTransferSchema = object({
  tx_hash: pipe(string(), minLength(1)),
  amount: paymosDecimalAmountSchema,
  status: picklist(["confirming", "confirmed"] as const),
  created_at: paymosUnixTimestampSchema,
  confirmed_at: nullish(paymosUnixTimestampSchema),
  required_confirmations: nullish(pipe(number(), safeInteger(), minValue(0))),
  estimated_confirmation_at: nullish(paymosUnixTimestampSchema),
  explorer_url: nullish(paymosSafeHttpsUrlSchema),
});

export const paymosInvoicePaymentSchema = object({
  currency: paymosCryptoAssetSchema,
  network: paymosDepositNetworkSchema,
  chain_id: nullish(pipe(number(), safeInteger())),
  contract_address: nullish(pipe(string(), minLength(1))),
  expected: paymosDecimalAmountSchema,
  address: nullish(paymosWalletAddressSchema),
  exchange_rate: nullish(paymosDecimalAmountSchema),
  paid: nullish(paymosNonNegativeAmountSchema),
  remaining: nullish(paymosNonNegativeAmountSchema),
  fee: nullish(paymosNonNegativeAmountSchema),
  net: nullish(paymosNonNegativeAmountSchema),
  transfers: nullish(array(paymosInvoiceTransferSchema)),
});

/** Response schema for `POST /v1/invoices`, `GET /v1/invoices/{id}`, cancel, and confirm-payment. */
export const paymosInvoiceSchema = object({
  invoice_id: paymosInvoiceIdSchema,
  project_id: paymosProjectIdSchema,
  status: paymosInvoiceStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  payment_url: paymosSafeHttpsUrlSchema,
  order: paymosInvoiceOrderSchema,
  payment: nullish(paymosInvoicePaymentSchema),
  created_at: paymosUnixTimestampSchema,
  updated_at: paymosUnixTimestampSchema,
  expires_at: nullish(paymosUnixTimestampSchema),
  completed_at: nullish(paymosUnixTimestampSchema),
  paid_late_at: nullish(paymosUnixTimestampSchema),
});

export const paymosInvoiceListItemSchema = object({
  invoice_id: paymosInvoiceIdSchema,
  project_id: paymosProjectIdSchema,
  external_order_id: paymosResponseExternalOrderIdSchema,
  client_id: nullish(paymosClientIdSchema),
  status: paymosInvoiceStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  amount: paymosDecimalAmountSchema,
  currency: paymosCurrencySchema,
  network: nullish(paymosDepositNetworkSchema),
  created_at: paymosUnixTimestampSchema,
  expires_at: nullish(paymosUnixTimestampSchema),
  completed_at: nullish(paymosUnixTimestampSchema),
  paid_late_at: nullish(paymosUnixTimestampSchema),
});

const rawListInvoicesQuerySchema = pipe(
  strictObject({
    project_id: optional(paymosProjectIdSchema),
    limit: optional(pipe(number(), safeInteger(), minValue(1), maxValue(100))),
    cursor: optional(paymosCursorSchema),
    status: optional(
      union([
        paymosInvoiceStatusSchema,
        pipe(array(paymosInvoiceStatusSchema), minLength(1)),
      ]),
    ),
    external_order_id: optional(paymosExternalOrderIdSchema),
    created_from: optional(paymosUnixTimestampSchema),
    created_to: optional(paymosUnixTimestampSchema),
  }),
  forward(
    check(
      (query) => !Array.isArray(query.status) || hasUniqueItems(query.status),
      "Duplicate status filters are not allowed.",
    ),
    ["status"],
  ),
  forward(
    check(
      (query) =>
        query.created_from === undefined ||
        query.created_to === undefined ||
        query.created_from < query.created_to,
      "created_to must be greater than created_from.",
    ),
    ["created_to"],
  ),
);

/** Strict query parameter schema for `GET /v1/invoices`. */
export const listInvoicesQuerySchema = withSafeKeysPreCheck(
  rawListInvoicesQuerySchema,
  "Query must not contain forbidden object keys.",
);

/** Cursor-paginated response schema for `GET /v1/invoices`. */
export const paymosInvoiceListResponseSchema = object({
  items: array(paymosInvoiceListItemSchema),
  next_cursor: nullable(pipe(string(), minLength(1))),
});

export type PaymosInvoiceProduct = InferOutput<typeof paymosInvoiceProductSchema>;
export type PaymosInvoiceProductInput = InferInput<typeof paymosInvoiceProductInputSchema>;
export type CreateInvoiceInput = InferInput<typeof createInvoiceInputSchema>;
export type CreateInvoiceParsedInput = InferOutput<typeof createInvoiceInputSchema>;
export type ConfirmInvoicePaymentInput = InferInput<typeof confirmInvoicePaymentInputSchema>;
export type CancelInvoiceInput = InferInput<typeof cancelInvoiceInputSchema>;
export type SimulatePaymentInput = InferInput<typeof simulatePaymentInputSchema>;
export type PaymosInvoiceOrder = InferOutput<typeof paymosInvoiceOrderSchema>;
export type PaymosInvoiceTransfer = InferOutput<typeof paymosInvoiceTransferSchema>;
export type PaymosInvoicePayment = InferOutput<typeof paymosInvoicePaymentSchema>;
export type PaymosInvoice = InferOutput<typeof paymosInvoiceSchema>;
export type PaymosInvoiceListItem = InferOutput<typeof paymosInvoiceListItemSchema>;
export type ListInvoicesQuery = InferInput<typeof listInvoicesQuerySchema>;
export type PaymosInvoiceListResponse = InferOutput<typeof paymosInvoiceListResponseSchema>;
