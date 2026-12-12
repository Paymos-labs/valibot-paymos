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
  paymosDepositNetworkSchema,
  paymosExternalOrderIdSchema,
  paymosNonNegativeAmountSchema,
  paymosPaymentChannelDepositIdSchema,
  paymosPaymentChannelDepositStatusSchema,
  paymosPaymentChannelIdSchema,
  paymosPaymentChannelNetworkStatusSchema,
  paymosPaymentChannelStatusSchema,
  paymosProjectIdSchema,
  paymosSafeHttpsUrlSchema,
  paymosSimulateDepositStageSchema,
  paymosUnixTimestampSchema,
  paymosWalletAddressSchema,
} from "./primitives.js";

function hasUniqueItems(values: readonly string[]): boolean {
  const seen = new Set<string>();
  for (const item of values) {
    if (seen.has(item)) return false;
    seen.add(item);
  }
  return true;
}

/** Strict input schema for idempotent `POST /v1/payment-channels`. */
export const createPaymentChannelInputSchema = withSafeKeysPreCheck(
  strictObject({
    project_id: paymosProjectIdSchema,
    external_id: paymosExternalOrderIdSchema,
  }),
  "Input must not contain forbidden object keys.",
);

export const paymosPaymentChannelTokenSchema = object({
  symbol: paymosCryptoAssetSchema,
  minimum_deposit: nullish(paymosDecimalAmountSchema),
});

export const paymosPaymentChannelNetworkSchema = object({
  network: paymosDepositNetworkSchema,
  status: paymosPaymentChannelNetworkStatusSchema,
  address: nullish(paymosWalletAddressSchema),
  tokens: array(paymosPaymentChannelTokenSchema),
});

/** Response schema for `POST/GET /v1/payment-channels`, block, and unblock. */
export const paymosPaymentChannelSchema = object({
  id: paymosPaymentChannelIdSchema,
  project_id: paymosProjectIdSchema,
  external_id: paymosExternalOrderIdSchema,
  status: paymosPaymentChannelStatusSchema,
  is_accepting_payments: boolean(),
  is_fully_provisioned: boolean(),
  is_test: boolean(),
  applied_fee_percent: pipe(number(), minValue(0), maxValue(100)),
  customer_fee_percent: pipe(number(), minValue(0), maxValue(100)),
  networks: array(paymosPaymentChannelNetworkSchema),
  created_at: paymosUnixTimestampSchema,
  updated_at: paymosUnixTimestampSchema,
});

const rawListPaymentChannelsQuerySchema = pipe(
  strictObject({
    project_id: optional(paymosProjectIdSchema),
    external_id: optional(paymosExternalOrderIdSchema),
    status: optional(
      union([
        paymosPaymentChannelStatusSchema,
        pipe(array(paymosPaymentChannelStatusSchema), minLength(1)),
      ]),
    ),
    limit: optional(pipe(number(), safeInteger(), minValue(1), maxValue(100))),
    cursor: optional(paymosCursorSchema),
  }),
  forward(
    check(
      (query) => !Array.isArray(query.status) || hasUniqueItems(query.status),
      "Duplicate status filters are not allowed.",
    ),
    ["status"],
  ),
);

/** Strict query parameter schema for `GET /v1/payment-channels`. */
export const listPaymentChannelsQuerySchema = withSafeKeysPreCheck(
  rawListPaymentChannelsQuerySchema,
  "Query must not contain forbidden object keys.",
);

/** Cursor-paginated response schema for `GET /v1/payment-channels`. */
export const paymosPaymentChannelListResponseSchema = object({
  items: array(paymosPaymentChannelSchema),
  next_cursor: nullable(pipe(string(), minLength(1))),
});

/** Strict input schema for `POST /v1/sandbox/payment-channels/{id}/simulate-deposit`. */
export const simulatePaymentChannelDepositInputSchema = withSafeKeysPreCheck(
  strictObject({
    amount: paymosDecimalAmountSchema,
    currency: paymosCryptoAssetSchema,
    network: paymosDepositNetworkSchema,
    stage: nullish(paymosSimulateDepositStageSchema),
  }),
  "Input must not contain forbidden object keys.",
);

/** Response schema for `GET /v1/payment-channel-deposits/{id}` and confirmed-deposit feed items. */
export const paymosPaymentChannelDepositSchema = object({
  id: paymosPaymentChannelDepositIdSchema,
  payment_channel_id: paymosPaymentChannelIdSchema,
  project_id: paymosProjectIdSchema,
  payment_channel_external_id: paymosExternalOrderIdSchema,
  status: paymosPaymentChannelDepositStatusSchema,
  is_final: boolean(),
  is_test: boolean(),
  currency: paymosCryptoAssetSchema,
  network: paymosDepositNetworkSchema,
  chain_id: nullish(pipe(number(), safeInteger())),
  contract_address: nullish(pipe(string(), minLength(1))),
  gross: paymosDecimalAmountSchema,
  fee: paymosNonNegativeAmountSchema,
  net: paymosNonNegativeAmountSchema,
  applied_fee_percent: nullish(pipe(number(), minValue(0), maxValue(100))),
  customer_fee_percent: nullish(pipe(number(), minValue(0), maxValue(100))),
  tx_hash: pipe(string(), minLength(1)),
  transfer_id: nullish(pipe(string(), minLength(1))),
  source_address: nullish(paymosWalletAddressSchema),
  destination_address: paymosWalletAddressSchema,
  block_height: nullish(pipe(number(), safeInteger(), minValue(0))),
  first_included_block_timestamp: nullish(paymosUnixTimestampSchema),
  explorer_url: nullish(paymosSafeHttpsUrlSchema),
  created_at: paymosUnixTimestampSchema,
  updated_at: paymosUnixTimestampSchema,
  confirmed_at: nullish(paymosUnixTimestampSchema),
});

export const paymosPaymentChannelDepositFeedBlockageSchema = object({
  deposit_id: paymosPaymentChannelDepositIdSchema,
  reason: pipe(string(), minLength(1)),
});

/** Strict query parameter schema for `GET /v1/payment-channel-deposits`. */
export const paymentChannelDepositFeedQuerySchema = withSafeKeysPreCheck(
  strictObject({
    project_id: optional(paymosProjectIdSchema),
    payment_channel_id: optional(paymosPaymentChannelIdSchema),
    confirmed_from: optional(paymosUnixTimestampSchema),
    limit: optional(pipe(number(), safeInteger(), minValue(1), maxValue(100))),
    cursor: optional(paymosCursorSchema),
  }),
  "Query must not contain forbidden object keys.",
);

/**
 * Confirmed-deposit feed response schema (`GET /v1/payment-channel-deposits`).
 * `next_cursor` is always a non-null string because the feed cursor advances continuously.
 */
export const paymosPaymentChannelDepositFeedResponseSchema = object({
  items: array(paymosPaymentChannelDepositSchema),
  next_cursor: pipe(string(), minLength(1)),
  blocked: nullish(paymosPaymentChannelDepositFeedBlockageSchema),
});

export type CreatePaymentChannelInput = InferInput<typeof createPaymentChannelInputSchema>;
export type PaymosPaymentChannelToken = InferOutput<typeof paymosPaymentChannelTokenSchema>;
export type PaymosPaymentChannelNetwork = InferOutput<typeof paymosPaymentChannelNetworkSchema>;
export type PaymosPaymentChannel = InferOutput<typeof paymosPaymentChannelSchema>;
export type ListPaymentChannelsQuery = InferInput<typeof listPaymentChannelsQuerySchema>;
export type PaymosPaymentChannelListResponse = InferOutput<
  typeof paymosPaymentChannelListResponseSchema
>;
export type SimulatePaymentChannelDepositInput = InferInput<
  typeof simulatePaymentChannelDepositInputSchema
>;
export type PaymosPaymentChannelDeposit = InferOutput<typeof paymosPaymentChannelDepositSchema>;
export type PaymosPaymentChannelDepositFeedBlockage = InferOutput<
  typeof paymosPaymentChannelDepositFeedBlockageSchema
>;
export type PaymentChannelDepositFeedQuery = InferInput<
  typeof paymentChannelDepositFeedQuerySchema
>;
export type PaymosPaymentChannelDepositFeedResponse = InferOutput<
  typeof paymosPaymentChannelDepositFeedResponseSchema
>;
