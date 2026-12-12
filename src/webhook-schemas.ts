import {
  boolean,
  literal,
  looseObject,
  maxValue,
  minLength,
  minValue,
  nullish,
  number,
  object,
  optional,
  pipe,
  record,
  safeInteger,
  safeParse,
  string,
  unknown,
  variant,
  type BaseIssue,
  type BaseSchema,
  type GenericSchema,
  type InferInput,
  type InferOutput,
  type LiteralSchema,
  type ObjectSchema,
  type SafeParseResult,
} from "valibot";
import {
  PAYMOS_INVOICE_WEBHOOK_EVENTS,
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
} from "./constants.js";
import { PaymosValidationError, type FormatValibotProblemDetailsOptions } from "./errors.js";
import { paymosInvoiceOrderSchema, paymosInvoicePaymentSchema } from "./invoices.js";
import { withSafeKeysPreCheck } from "./json.js";
import {
  paymosCryptoAssetSchema,
  paymosDecimalAmountSchema,
  paymosDepositNetworkSchema,
  paymosEventIdSchema,
  paymosExternalOrderIdSchema,
  paymosInvoiceIdSchema,
  paymosInvoiceStatusSchema,
  paymosNonNegativeAmountSchema,
  paymosPaymentChannelDepositIdSchema,
  paymosPaymentChannelDepositStatusSchema,
  paymosPaymentChannelIdSchema,
  paymosProjectIdSchema,
  paymosRefundModeSchema,
  paymosSafeHttpsUrlSchema,
  paymosUnixTimestampSchema,
  paymosWalletAddressSchema,
  paymosWithdrawalExternalOrderIdSchema,
  paymosWithdrawalIdSchema,
  paymosWithdrawalStatusSchema,
} from "./primitives.js";

const UNSAFE_WEBHOOK_KEY_MESSAGE =
  "Webhook payload must not contain forbidden prototype-polluting keys.";

/** Positive integer webhook payload schema version (`>= 1`). */
export const paymosWebhookVersionSchema = pipe(number(), safeInteger(), minValue(1));

/**
 * Versioned Paymos webhook envelope schema.
 * Rejects prototype-polluting keys BEFORE object stripping, and always deduplicates deliveries on
 * verified `event_id` (never the unsigned `X-Webhook-Id` header).
 */
export const paymosWebhookEnvelopeSchema = withSafeKeysPreCheck(
  object({
    event_id: paymosEventIdSchema,
    event_type: pipe(string(), minLength(1)),
    version: paymosWebhookVersionSchema,
    occurred_at: paymosUnixTimestampSchema,
    data: record(string(), unknown()),
  }),
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

/**
 * Invoice webhook `data` snapshot schema.
 * Uses `looseObject()` to preserve forward-compatible additive fields while rejecting prototype-polluting
 * keys anywhere in `data`, `data.order`, `data.payment`, or array expandos before stripping.
 */
export const paymosInvoiceWebhookDataSchema = withSafeKeysPreCheck(
  looseObject({
    invoice_id: paymosInvoiceIdSchema,
    project_id: optional(paymosProjectIdSchema),
    status: optional(paymosInvoiceStatusSchema),
    is_final: optional(boolean()),
    is_test: optional(boolean()),
    payment_url: optional(paymosSafeHttpsUrlSchema),
    order: optional(paymosInvoiceOrderSchema),
    payment: nullish(paymosInvoicePaymentSchema),
    created_at: optional(paymosUnixTimestampSchema),
    updated_at: optional(paymosUnixTimestampSchema),
    expires_at: nullish(paymosUnixTimestampSchema),
    completed_at: nullish(paymosUnixTimestampSchema),
    paid_late_at: nullish(paymosUnixTimestampSchema),
  }),
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

/**
 * Withdrawal webhook `data` snapshot schema.
 * Covers both ordinary withdrawals and invoice refunds (`type: "refund"`, `invoice_id`, `mode`, `first_sender`).
 */
export const paymosWithdrawalWebhookDataSchema = withSafeKeysPreCheck(
  looseObject({
    withdrawal_id: paymosWithdrawalIdSchema,
    external_order_id: optional(paymosWithdrawalExternalOrderIdSchema),
    status: optional(paymosWithdrawalStatusSchema),
    is_final: optional(boolean()),
    is_test: optional(boolean()),
    amount: optional(paymosDecimalAmountSchema),
    fee: nullish(paymosNonNegativeAmountSchema),
    currency: optional(paymosCryptoAssetSchema),
    network: optional(paymosDepositNetworkSchema),
    destination_address: optional(paymosWalletAddressSchema),
    tx_hash: nullish(pipe(string(), minLength(1))),
    explorer_url: nullish(paymosSafeHttpsUrlSchema),
    created_at: optional(paymosUnixTimestampSchema),
    completed_at: nullish(paymosUnixTimestampSchema),
    failed_at: nullish(paymosUnixTimestampSchema),
    cancelled_at: nullish(paymosUnixTimestampSchema),
    type: optional(literal("refund")),
    invoice_id: optional(paymosInvoiceIdSchema),
    project_id: optional(paymosProjectIdSchema),
    mode: optional(paymosRefundModeSchema),
    first_sender: optional(paymosWalletAddressSchema),
  }),
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

/**
 * Refund-specific `withdrawal.*` webhook `data` schema requiring `invoice_id` and `first_sender`.
 */
export const paymosRefundWebhookDataSchema = withSafeKeysPreCheck(
  looseObject({
    withdrawal_id: paymosWithdrawalIdSchema,
    external_order_id: optional(paymosWithdrawalExternalOrderIdSchema),
    status: optional(paymosWithdrawalStatusSchema),
    is_final: optional(boolean()),
    is_test: optional(boolean()),
    amount: optional(paymosDecimalAmountSchema),
    fee: nullish(paymosNonNegativeAmountSchema),
    currency: optional(paymosCryptoAssetSchema),
    network: optional(paymosDepositNetworkSchema),
    destination_address: optional(paymosWalletAddressSchema),
    tx_hash: nullish(pipe(string(), minLength(1))),
    explorer_url: nullish(paymosSafeHttpsUrlSchema),
    created_at: optional(paymosUnixTimestampSchema),
    completed_at: nullish(paymosUnixTimestampSchema),
    failed_at: nullish(paymosUnixTimestampSchema),
    cancelled_at: nullish(paymosUnixTimestampSchema),
    type: optional(literal("refund")),
    invoice_id: paymosInvoiceIdSchema,
    project_id: optional(paymosProjectIdSchema),
    mode: optional(paymosRefundModeSchema),
    first_sender: paymosWalletAddressSchema,
  }),
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

/**
 * Payment-channel deposit webhook `data` snapshot schema.
 * Credit merchant balances only on `payment_channel.deposit.confirmed` with `is_final: true`.
 */
export const paymosPaymentChannelDepositWebhookDataSchema = withSafeKeysPreCheck(
  looseObject({
    id: paymosPaymentChannelDepositIdSchema,
    payment_channel_id: optional(paymosPaymentChannelIdSchema),
    project_id: optional(paymosProjectIdSchema),
    payment_channel_external_id: optional(paymosExternalOrderIdSchema),
    status: optional(paymosPaymentChannelDepositStatusSchema),
    is_final: optional(boolean()),
    is_test: optional(boolean()),
    currency: optional(paymosCryptoAssetSchema),
    network: optional(paymosDepositNetworkSchema),
    chain_id: nullish(pipe(number(), safeInteger())),
    contract_address: nullish(pipe(string(), minLength(1))),
    gross: optional(paymosDecimalAmountSchema),
    fee: optional(paymosNonNegativeAmountSchema),
    net: optional(paymosNonNegativeAmountSchema),
    applied_fee_percent: nullish(pipe(number(), minValue(0), maxValue(100))),
    customer_fee_percent: nullish(pipe(number(), minValue(0), maxValue(100))),
    tx_hash: optional(pipe(string(), minLength(1))),
    transfer_id: nullish(pipe(string(), minLength(1))),
    source_address: nullish(paymosWalletAddressSchema),
    destination_address: optional(paymosWalletAddressSchema),
    block_height: nullish(pipe(number(), safeInteger(), minValue(0))),
    first_included_block_timestamp: nullish(paymosUnixTimestampSchema),
    explorer_url: nullish(paymosSafeHttpsUrlSchema),
    created_at: optional(paymosUnixTimestampSchema),
    updated_at: optional(paymosUnixTimestampSchema),
    confirmed_at: nullish(paymosUnixTimestampSchema),
  }),
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

export type PaymosWebhookVariantObjectSchema<
  TEventType extends string,
  TDataSchema extends GenericSchema,
> = ObjectSchema<
  {
    readonly event_id: typeof paymosEventIdSchema;
    readonly event_type: LiteralSchema<TEventType, undefined>;
    readonly version: typeof paymosWebhookVersionSchema;
    readonly occurred_at: typeof paymosUnixTimestampSchema;
    readonly data: TDataSchema;
  },
  undefined
>;

export type PaymosWebhookVariantSchema<
  TEventType extends string,
  TDataSchema extends GenericSchema,
> = BaseSchema<
  InferInput<PaymosWebhookVariantObjectSchema<TEventType, TDataSchema>>,
  InferOutput<PaymosWebhookVariantObjectSchema<TEventType, TDataSchema>>,
  BaseIssue<unknown>
>;

function createRawWebhookEventVariant<
  const TEventType extends string,
  const TDataSchema extends GenericSchema,
>(
  eventType: TEventType,
  dataSchema: TDataSchema,
): PaymosWebhookVariantObjectSchema<TEventType, TDataSchema> {
  return object({
    event_id: paymosEventIdSchema,
    event_type: literal(eventType),
    version: paymosWebhookVersionSchema,
    occurred_at: paymosUnixTimestampSchema,
    data: dataSchema,
  });
}

function wrapVariant<
  const TEventType extends string,
  const TDataSchema extends GenericSchema,
>(
  raw: PaymosWebhookVariantObjectSchema<TEventType, TDataSchema>,
): PaymosWebhookVariantSchema<TEventType, TDataSchema> {
  return withSafeKeysPreCheck(raw, UNSAFE_WEBHOOK_KEY_MESSAGE);
}

// ── Internal raw variant options for v.variant("event_type", [...]) ──────────

const rawInvoiceAwaitingPayment = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[0],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoiceConfirming = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[1],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoiceUnderpaidWaiting = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[2],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoicePaid = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[3],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoicePaidOver = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[4],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoiceUnderpaid = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[5],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoiceExpired = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[6],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoiceCancelled = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[7],
  paymosInvoiceWebhookDataSchema,
);
const rawInvoicePaidLate = createRawWebhookEventVariant(
  PAYMOS_INVOICE_WEBHOOK_EVENTS[8],
  paymosInvoiceWebhookDataSchema,
);

const rawWithdrawalCreated = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[0],
  paymosWithdrawalWebhookDataSchema,
);
const rawWithdrawalProcessing = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[1],
  paymosWithdrawalWebhookDataSchema,
);
const rawWithdrawalCompleted = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[2],
  paymosWithdrawalWebhookDataSchema,
);
const rawWithdrawalFailed = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[3],
  paymosWithdrawalWebhookDataSchema,
);
const rawWithdrawalCancelled = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[4],
  paymosWithdrawalWebhookDataSchema,
);
const rawWithdrawalCompletionRewound = createRawWebhookEventVariant(
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS[5],
  paymosWithdrawalWebhookDataSchema,
);

const rawDepositConfirming = createRawWebhookEventVariant(
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS[0],
  paymosPaymentChannelDepositWebhookDataSchema,
);
const rawDepositReorged = createRawWebhookEventVariant(
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS[1],
  paymosPaymentChannelDepositWebhookDataSchema,
);
const rawDepositConfirmed = createRawWebhookEventVariant(
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS[2],
  paymosPaymentChannelDepositWebhookDataSchema,
);

// ── Exported per-event schemas (all pre-guarded against prototype pollution) ─

export const paymosInvoiceAwaitingPaymentWebhookSchema = wrapVariant(rawInvoiceAwaitingPayment);
export const paymosInvoiceConfirmingWebhookSchema = wrapVariant(rawInvoiceConfirming);
export const paymosInvoiceUnderpaidWaitingWebhookSchema = wrapVariant(rawInvoiceUnderpaidWaiting);
export const paymosInvoicePaidWebhookSchema = wrapVariant(rawInvoicePaid);
export const paymosInvoicePaidOverWebhookSchema = wrapVariant(rawInvoicePaidOver);
export const paymosInvoiceUnderpaidWebhookSchema = wrapVariant(rawInvoiceUnderpaid);
export const paymosInvoiceExpiredWebhookSchema = wrapVariant(rawInvoiceExpired);
export const paymosInvoiceCancelledWebhookSchema = wrapVariant(rawInvoiceCancelled);
export const paymosInvoicePaidLateWebhookSchema = wrapVariant(rawInvoicePaidLate);

export const paymosWithdrawalCreatedWebhookSchema = wrapVariant(rawWithdrawalCreated);
export const paymosWithdrawalProcessingWebhookSchema = wrapVariant(rawWithdrawalProcessing);
export const paymosWithdrawalCompletedWebhookSchema = wrapVariant(rawWithdrawalCompleted);
export const paymosWithdrawalFailedWebhookSchema = wrapVariant(rawWithdrawalFailed);
export const paymosWithdrawalCancelledWebhookSchema = wrapVariant(rawWithdrawalCancelled);
export const paymosWithdrawalCompletionRewoundWebhookSchema = wrapVariant(
  rawWithdrawalCompletionRewound,
);

export const paymosPaymentChannelDepositConfirmingWebhookSchema = wrapVariant(rawDepositConfirming);
export const paymosPaymentChannelDepositReorgedWebhookSchema = wrapVariant(rawDepositReorged);
export const paymosPaymentChannelDepositConfirmedWebhookSchema = wrapVariant(rawDepositConfirmed);

export type PaymosWebhookEnvelope = InferOutput<typeof paymosWebhookEnvelopeSchema>;
export type PaymosInvoiceWebhookData = InferOutput<typeof paymosInvoiceWebhookDataSchema>;
export type PaymosWithdrawalWebhookData = InferOutput<typeof paymosWithdrawalWebhookDataSchema>;
export type PaymosRefundWebhookData = InferOutput<typeof paymosRefundWebhookDataSchema>;
export type PaymosPaymentChannelDepositWebhookData = InferOutput<
  typeof paymosPaymentChannelDepositWebhookDataSchema
>;

export type PaymosWebhookEventInput =
  | InferInput<typeof paymosInvoiceAwaitingPaymentWebhookSchema>
  | InferInput<typeof paymosInvoiceConfirmingWebhookSchema>
  | InferInput<typeof paymosInvoiceUnderpaidWaitingWebhookSchema>
  | InferInput<typeof paymosInvoicePaidWebhookSchema>
  | InferInput<typeof paymosInvoicePaidOverWebhookSchema>
  | InferInput<typeof paymosInvoiceUnderpaidWebhookSchema>
  | InferInput<typeof paymosInvoiceExpiredWebhookSchema>
  | InferInput<typeof paymosInvoiceCancelledWebhookSchema>
  | InferInput<typeof paymosInvoicePaidLateWebhookSchema>
  | InferInput<typeof paymosWithdrawalCreatedWebhookSchema>
  | InferInput<typeof paymosWithdrawalProcessingWebhookSchema>
  | InferInput<typeof paymosWithdrawalCompletedWebhookSchema>
  | InferInput<typeof paymosWithdrawalFailedWebhookSchema>
  | InferInput<typeof paymosWithdrawalCancelledWebhookSchema>
  | InferInput<typeof paymosWithdrawalCompletionRewoundWebhookSchema>
  | InferInput<typeof paymosPaymentChannelDepositConfirmingWebhookSchema>
  | InferInput<typeof paymosPaymentChannelDepositReorgedWebhookSchema>
  | InferInput<typeof paymosPaymentChannelDepositConfirmedWebhookSchema>;

export type PaymosWebhookEvent =
  | InferOutput<typeof paymosInvoiceAwaitingPaymentWebhookSchema>
  | InferOutput<typeof paymosInvoiceConfirmingWebhookSchema>
  | InferOutput<typeof paymosInvoiceUnderpaidWaitingWebhookSchema>
  | InferOutput<typeof paymosInvoicePaidWebhookSchema>
  | InferOutput<typeof paymosInvoicePaidOverWebhookSchema>
  | InferOutput<typeof paymosInvoiceUnderpaidWebhookSchema>
  | InferOutput<typeof paymosInvoiceExpiredWebhookSchema>
  | InferOutput<typeof paymosInvoiceCancelledWebhookSchema>
  | InferOutput<typeof paymosInvoicePaidLateWebhookSchema>
  | InferOutput<typeof paymosWithdrawalCreatedWebhookSchema>
  | InferOutput<typeof paymosWithdrawalProcessingWebhookSchema>
  | InferOutput<typeof paymosWithdrawalCompletedWebhookSchema>
  | InferOutput<typeof paymosWithdrawalFailedWebhookSchema>
  | InferOutput<typeof paymosWithdrawalCancelledWebhookSchema>
  | InferOutput<typeof paymosWithdrawalCompletionRewoundWebhookSchema>
  | InferOutput<typeof paymosPaymentChannelDepositConfirmingWebhookSchema>
  | InferOutput<typeof paymosPaymentChannelDepositReorgedWebhookSchema>
  | InferOutput<typeof paymosPaymentChannelDepositConfirmedWebhookSchema>;

/**
 * Discriminated Valibot v1 `variant("event_type", [...])` over all 18 canonical Paymos webhook event types.
 * Pre-guarded against prototype-polluting keys (`__proto__`, `constructor`, `prototype`) anywhere in the
 * object/array graph BEFORE object stripping runs. Narrows `event.data` automatically on `event.event_type`.
 */
export const paymosWebhookEventSchema: BaseSchema<
  PaymosWebhookEventInput,
  PaymosWebhookEvent,
  BaseIssue<unknown>
> = withSafeKeysPreCheck(
  variant("event_type", [
    rawInvoiceAwaitingPayment,
    rawInvoiceConfirming,
    rawInvoiceUnderpaidWaiting,
    rawInvoicePaid,
    rawInvoicePaidOver,
    rawInvoiceUnderpaid,
    rawInvoiceExpired,
    rawInvoiceCancelled,
    rawInvoicePaidLate,
    rawWithdrawalCreated,
    rawWithdrawalProcessing,
    rawWithdrawalCompleted,
    rawWithdrawalFailed,
    rawWithdrawalCancelled,
    rawWithdrawalCompletionRewound,
    rawDepositConfirming,
    rawDepositReorged,
    rawDepositConfirmed,
  ]) as unknown as BaseSchema<PaymosWebhookEventInput, PaymosWebhookEvent, BaseIssue<unknown>>,
  UNSAFE_WEBHOOK_KEY_MESSAGE,
);

/**
 * Type guard identifying a `withdrawal.*` webhook event that represents an invoice refund.
 */
export function isPaymosRefundWebhookEvent(
  event: PaymosWebhookEvent,
): event is Extract<PaymosWebhookEvent, { data: PaymosWithdrawalWebhookData }> & {
  data: PaymosRefundWebhookData;
} {
  return (
    event.event_type.startsWith("withdrawal.") &&
    (event.data as PaymosWithdrawalWebhookData).invoice_id !== undefined &&
    (event.data as PaymosWithdrawalWebhookData).first_sender !== undefined
  );
}

/**
 * Safely parses an unknown decoded webhook payload against {@link paymosWebhookEventSchema},
 * rejecting prototype-polluting keys without throwing.
 */
export function safeParsePaymosWebhookEvent(
  payload: unknown,
): SafeParseResult<typeof paymosWebhookEventSchema> {
  return safeParse(paymosWebhookEventSchema, payload);
}

/**
 * Parses an unknown decoded webhook payload against {@link paymosWebhookEventSchema},
 * throwing a sanitized {@link PaymosValidationError} (RFC 9457) on failure.
 */
export function parsePaymosWebhookEvent(
  payload: unknown,
  options?: FormatValibotProblemDetailsOptions,
): PaymosWebhookEvent {
  const result = safeParse(paymosWebhookEventSchema, payload);
  if (!result.success) {
    throw new PaymosValidationError(result.issues, options);
  }
  return result.output;
}
