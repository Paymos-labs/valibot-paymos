import {
  array,
  boolean,
  check,
  forward,
  literal,
  maxValue,
  minLength,
  minValue,
  nullable,
  nullish,
  number,
  object,
  optional,
  pipe,
  safeInteger,
  strictObject,
  string,
  union,
  type InferInput,
  type InferOutput,
} from "valibot";
import { withSafeKeysPreCheck } from "./json.js";
import {
  paymosCryptoAssetSchema,
  paymosCursorSchema,
  paymosDecimalAmountSchema,
  paymosDepositNetworkSchema,
  paymosInvoiceIdSchema,
  paymosIsoTimestampSchema,
  paymosNonNegativeAmountSchema,
  paymosProjectIdSchema,
  paymosRefundModeSchema,
  paymosRefundStatusSchema,
  paymosSafeHttpsUrlSchema,
  paymosSimulateRefundStatusSchema,
  paymosUnixTimestampSchema,
  paymosWalletAddressSchema,
  paymosWithdrawalExternalOrderIdSchema,
  paymosWithdrawalIdSchema,
} from "./primitives.js";

function hasUniqueItems(values: readonly string[]): boolean {
  const seen = new Set<string>();
  for (const item of values) {
    if (seen.has(item)) return false;
    seen.add(item);
  }
  return true;
}

/**
 * Strict input schema for `POST /v1/refunds` (Payment key `pk_*`).
 * Refund amount and destination are server-calculated from the invoice's first deposit;
 * unknown fields such as `amount`, `currency`, `network`, `destination_address`, `address`, or `parts`
 * are strictly rejected via `strictObject()`.
 */
export const createRefundInputSchema = withSafeKeysPreCheck(
  strictObject({
    invoice_id: paymosInvoiceIdSchema,
    mode: paymosRefundModeSchema,
    external_order_id: paymosWithdrawalExternalOrderIdSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Strict input schema for `POST /v1/sandbox/refunds/{id}/simulate`. */
export const simulateRefundInputSchema = withSafeKeysPreCheck(
  strictObject({
    status: paymosSimulateRefundStatusSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Response schema for `POST /v1/refunds`, `GET /v1/refunds/{id}`, and `GET /v1/refunds` items. */
export const paymosRefundSchema = object({
  withdrawal_id: paymosWithdrawalIdSchema,
  invoice_id: paymosInvoiceIdSchema,
  project_id: paymosProjectIdSchema,
  type: literal("refund"),
  mode: paymosRefundModeSchema,
  external_order_id: paymosWithdrawalExternalOrderIdSchema,
  status: paymosRefundStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  amount: paymosDecimalAmountSchema,
  fee: nullish(paymosNonNegativeAmountSchema),
  currency: paymosCryptoAssetSchema,
  network: paymosDepositNetworkSchema,
  destination_address: paymosWalletAddressSchema,
  first_sender: paymosWalletAddressSchema,
  tx_hash: nullish(pipe(string(), minLength(1))),
  explorer_url: nullish(paymosSafeHttpsUrlSchema),
  created_at: paymosUnixTimestampSchema,
  completed_at: nullish(paymosUnixTimestampSchema),
  failed_at: nullish(paymosUnixTimestampSchema),
  cancelled_at: nullish(paymosUnixTimestampSchema),
});

const rawListRefundsQuerySchema = pipe(
  strictObject({
    invoice_id: optional(paymosInvoiceIdSchema),
    status: optional(
      union([
        paymosRefundStatusSchema,
        pipe(array(paymosRefundStatusSchema), minLength(1)),
      ]),
    ),
    created_from: optional(paymosIsoTimestampSchema),
    created_to: optional(paymosIsoTimestampSchema),
    cursor: optional(paymosCursorSchema),
    limit: optional(pipe(number(), safeInteger(), minValue(1), maxValue(100))),
  }),
  forward(
    check(
      (query) => !Array.isArray(query.status) || hasUniqueItems(query.status),
      "Duplicate status filters are not allowed.",
    ),
    ["status"],
  ),
  forward(
    check((query) => {
      if (query.created_from === undefined || query.created_to === undefined) return true;
      return Date.parse(query.created_from) < Date.parse(query.created_to);
    }, "created_to must be later than created_from."),
    ["created_to"],
  ),
);

/** Strict query parameter schema for `GET /v1/refunds` (`created_from`/`created_to` use RFC 3339 timestamps). */
export const listRefundsQuerySchema = withSafeKeysPreCheck(
  rawListRefundsQuerySchema,
  "Query must not contain forbidden object keys.",
);

/** Cursor-paginated response schema for `GET /v1/refunds`. */
export const paymosRefundListResponseSchema = object({
  items: array(paymosRefundSchema),
  next_cursor: nullable(pipe(string(), minLength(1))),
});

export type CreateRefundInput = InferInput<typeof createRefundInputSchema>;
export type SimulateRefundInput = InferInput<typeof simulateRefundInputSchema>;
export type PaymosRefund = InferOutput<typeof paymosRefundSchema>;
export type ListRefundsQuery = InferInput<typeof listRefundsQuerySchema>;
export type PaymosRefundListResponse = InferOutput<typeof paymosRefundListResponseSchema>;
