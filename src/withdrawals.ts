import {
  array,
  boolean,
  check,
  forward,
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
  paymosNonNegativeAmountSchema,
  paymosSafeHttpsUrlSchema,
  paymosUnixTimestampSchema,
  paymosWalletAddressSchema,
  paymosWithdrawalExternalOrderIdSchema,
  paymosWithdrawalIdSchema,
  paymosWithdrawalNetworkSchema,
  paymosWithdrawalStatusSchema,
} from "./primitives.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const MAX_CANCEL_REASON_RAW_LENGTH = 1_000;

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

/**
 * Strict input schema for `POST /v1/withdrawals` (Payout key `rk_*`).
 * Strictly enforces the 11 Paymos withdrawal networks and rejects deposit-only `NEAR` and `SUI`.
 */
export const createWithdrawalInputSchema = withSafeKeysPreCheck(
  strictObject({
    destination_address: paymosWalletAddressSchema,
    network: paymosWithdrawalNetworkSchema,
    currency: paymosCryptoAssetSchema,
    amount: paymosDecimalAmountSchema,
    external_order_id: paymosWithdrawalExternalOrderIdSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Strict input schema for `POST /v1/withdrawals/{id}/cancel`. */
export const cancelWithdrawalInputSchema = withSafeKeysPreCheck(
  strictObject({
    reason: cancelReasonSchema,
  }),
  "Input must not contain forbidden object keys.",
);

/** Response schema for `POST /v1/withdrawals`, `GET /v1/withdrawals/{id}`, cancel, and sandbox simulation. */
export const paymosWithdrawalSchema = object({
  withdrawal_id: paymosWithdrawalIdSchema,
  external_order_id: paymosWithdrawalExternalOrderIdSchema,
  status: paymosWithdrawalStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  amount: paymosDecimalAmountSchema,
  fee: nullish(paymosNonNegativeAmountSchema),
  currency: paymosCryptoAssetSchema,
  network: paymosWithdrawalNetworkSchema,
  destination_address: paymosWalletAddressSchema,
  tx_hash: nullish(pipe(string(), minLength(1))),
  explorer_url: nullish(paymosSafeHttpsUrlSchema),
  created_at: paymosUnixTimestampSchema,
  completed_at: nullish(paymosUnixTimestampSchema),
  failed_at: nullish(paymosUnixTimestampSchema),
  cancelled_at: nullish(paymosUnixTimestampSchema),
});

/** List item response schema for `GET /v1/withdrawals` (omits `tx_hash` and `explorer_url`). */
export const paymosWithdrawalListItemSchema = object({
  withdrawal_id: paymosWithdrawalIdSchema,
  external_order_id: paymosWithdrawalExternalOrderIdSchema,
  status: paymosWithdrawalStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  amount: paymosDecimalAmountSchema,
  fee: nullish(paymosNonNegativeAmountSchema),
  currency: paymosCryptoAssetSchema,
  network: paymosWithdrawalNetworkSchema,
  destination_address: paymosWalletAddressSchema,
  created_at: paymosUnixTimestampSchema,
  completed_at: nullish(paymosUnixTimestampSchema),
  failed_at: nullish(paymosUnixTimestampSchema),
  cancelled_at: nullish(paymosUnixTimestampSchema),
});

const rawListWithdrawalsQuerySchema = pipe(
  strictObject({
    limit: optional(pipe(number(), safeInteger(), minValue(1), maxValue(100))),
    cursor: optional(paymosCursorSchema),
    status: optional(
      union([
        paymosWithdrawalStatusSchema,
        pipe(array(paymosWithdrawalStatusSchema), minLength(1)),
      ]),
    ),
    external_order_id: optional(paymosWithdrawalExternalOrderIdSchema),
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

/** Strict query parameter schema for `GET /v1/withdrawals`. */
export const listWithdrawalsQuerySchema = withSafeKeysPreCheck(
  rawListWithdrawalsQuerySchema,
  "Query must not contain forbidden object keys.",
);

/** Cursor-paginated response schema for `GET /v1/withdrawals`. */
export const paymosWithdrawalListResponseSchema = object({
  items: array(paymosWithdrawalListItemSchema),
  next_cursor: nullable(pipe(string(), minLength(1))),
});

export type CreateWithdrawalInput = InferInput<typeof createWithdrawalInputSchema>;
export type CancelWithdrawalInput = InferInput<typeof cancelWithdrawalInputSchema>;
export type PaymosWithdrawal = InferOutput<typeof paymosWithdrawalSchema>;
export type PaymosWithdrawalListItem = InferOutput<typeof paymosWithdrawalListItemSchema>;
export type ListWithdrawalsQuery = InferInput<typeof listWithdrawalsQuerySchema>;
export type PaymosWithdrawalListResponse = InferOutput<typeof paymosWithdrawalListResponseSchema>;
