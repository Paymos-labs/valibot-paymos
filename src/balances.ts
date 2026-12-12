import {
  array,
  maxValue,
  minLength,
  minValue,
  nullable,
  nullish,
  number,
  object,
  pipe,
  safeInteger,
  string,
  type GenericSchema,
  type InferOutput,
} from "valibot";
import {
  paymosCryptoAssetSchema,
  paymosSignedAmountSchema,
  paymosUnixTimestampSchema,
} from "./primitives.js";

/** Single unified merchant asset balance item from `GET /v1/balances` (supports signed overdraft balances). */
export const paymosBalanceSchema = object({
  currency: paymosCryptoAssetSchema,
  available: paymosSignedAmountSchema,
});

/** Response schema for `GET /v1/balances` (Payout key `rk_*`). */
export const paymosBalancesResponseSchema = array(paymosBalanceSchema);

/** Field-level error item inside a multi-field RFC 9457 Paymos Problem Details response. */
export const paymosProblemErrorItemSchema = object({
  code: pipe(string(), minLength(1)),
  field: nullish(pipe(string(), minLength(1))),
  message: pipe(string(), minLength(1)),
});

/**
 * RFC 9457 `application/problem+json` error schema returned by Paymos Merchant API v1.
 * Covers both single-field (`field`) and multi-field (`errors[]`) validation responses.
 */
export const paymosProblemDetailsSchema = object({
  type: pipe(string(), minLength(1)),
  title: pipe(string(), minLength(1)),
  status: pipe(number(), safeInteger(), minValue(400), maxValue(599)),
  detail: pipe(string(), minLength(1)),
  code: pipe(string(), minLength(1)),
  field: nullish(pipe(string(), minLength(1))),
  errors: nullish(pipe(array(paymosProblemErrorItemSchema), minLength(1))),
  trace_id: nullish(pipe(string(), minLength(1))),
});

/** Response schema for unauthenticated `GET /v1/time`. */
export const paymosServerTimeSchema = object({
  server_time: paymosUnixTimestampSchema,
});

/**
 * Generic factory producing a cursor-paginated Paymos Merchant API response schema
 * (`{ items: TItem[], next_cursor: string | null }`).
 */
export function paymosPaginatedResponseSchema<const TItemSchema extends GenericSchema>(
  itemSchema: TItemSchema,
) {
  return object({
    items: array(itemSchema),
    next_cursor: nullable(pipe(string(), minLength(1))),
  });
}

export type PaymosBalance = InferOutput<typeof paymosBalanceSchema>;
export type PaymosBalancesResponse = InferOutput<typeof paymosBalancesResponseSchema>;
export type PaymosProblemErrorItemOutput = InferOutput<typeof paymosProblemErrorItemSchema>;
export type PaymosProblemDetailsOutput = InferOutput<typeof paymosProblemDetailsSchema>;
export type PaymosServerTime = InferOutput<typeof paymosServerTimeSchema>;
