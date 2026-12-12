import * as v from "valibot";
import { describe, expect, it } from "vitest";
import {
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_REFUND_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TOKENS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  cancelInvoiceInputSchema,
  cancelWithdrawalInputSchema,
  confirmInvoicePaymentInputSchema,
  countUnicodeScalars,
  createInvoiceInputSchema,
  createPaymentChannelInputSchema,
  createPaymosSafeHttpsUrlSchema,
  createRefundInputSchema,
  createWithdrawalInputSchema,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
  listInvoicesQuerySchema,
  listPaymentChannelsQuerySchema,
  listRefundsQuerySchema,
  listWithdrawalsQuerySchema,
  paymentChannelDepositFeedQuerySchema,
  paymosApiKeySchema,
  paymosApiSecretSchema,
  paymosBalanceSchema,
  paymosBalancesResponseSchema,
  paymosCryptoAssetSchema,
  paymosDecimalAmountSchema,
  paymosDepositNetworkSchema,
  paymosEventIdSchema,
  paymosExternalOrderIdSchema,
  paymosFiatCurrencySchema,
  paymosGoldBackedAssetSchema,
  paymosInvoiceIdSchema,
  paymosInvoiceListResponseSchema,
  paymosInvoicePaymentSchema,
  paymosInvoiceSchema,
  paymosIsoTimestampSchema,
  paymosNonNegativeAmountSchema,
  paymosPaginatedResponseSchema,
  paymosPaymentApiKeySchema,
  paymosPaymentChannelDepositFeedResponseSchema,
  paymosPaymentChannelDepositIdSchema,
  paymosPaymentChannelDepositSchema,
  paymosPaymentChannelIdSchema,
  paymosPaymentChannelSchema,
  paymosPayoutApiKeySchema,
  paymosPriceIdSchema,
  paymosProblemDetailsSchema,
  paymosProjectIdSchema,
  paymosRefundSchema,
  paymosRequestHeadersSchema,
  paymosSafeHttpsUrlSchema,
  paymosServerTimeSchema,
  paymosSignedAmountSchema,
  paymosStablecoinSchema,
  paymosTokenSchema,
  paymosWalletAddressSchema,
  paymosWebhookEventSchema,
  paymosWebhookSecretSchema,
  paymosWebhookSignatureHeaderSchema,
  paymosWithdrawalIdSchema,
  paymosWithdrawalNetworkSchema,
  paymosWithdrawalSchema,
  simulatePaymentChannelDepositInputSchema,
  simulatePaymentInputSchema,
  simulateRefundInputSchema,
} from "../src/schemas.js";

describe("Paymos product catalog constants & type guards", () => {
  it("pins 4 stablecoins plus 1 gold-backed asset XAUT (never grouping XAUT as a stablecoin)", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toEqual(["USDT", "USDC", "USD1", "DAI", "XAUT"]);
    expect(PAYMOS_TOKENS).toEqual(PAYMOS_CRYPTO_ASSETS);

    const goldBackedAsset = "XAUT";
    expect(isPaymosStablecoin("USDT")).toBe(true);
    expect(isPaymosStablecoin(goldBackedAsset)).toBe(false);
    expect(isPaymosCryptoAsset(goldBackedAsset)).toBe(true);
    expect(isPaymosCryptoAsset("BTC")).toBe(false);
  });

  it("pins 13 mainnet deposit networks and 11 withdrawal networks (NEAR and SUI deposit-only)", () => {
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("TRC20");
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("PLASMA");
    expect(PAYMOS_DEPOSIT_NETWORKS).not.toContain("tron");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);

    for (const net of PAYMOS_DEPOSIT_ONLY_NETWORKS) {
      expect(isPaymosDepositNetwork(net)).toBe(true);
      expect(isPaymosDepositOnlyNetwork(net)).toBe(true);
      expect(isPaymosWithdrawalNetwork(net)).toBe(false);
    }
    expect(isPaymosWithdrawalNetwork("TRC20")).toBe(true);
  });

  it("pins exact 45 ISO-4217 fiat currencies, 50 total currencies, statuses, and 18 webhook events", () => {
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(new Set(PAYMOS_FIAT_CURRENCIES).size).toBe(45);
    expect(PAYMOS_CURRENCIES).toHaveLength(50);
    for (const fiat of PAYMOS_FIAT_CURRENCIES) {
      expect(fiat).toMatch(/^[A-Z]{3}$/);
      expect(isPaymosFiatCurrency(fiat)).toBe(true);
    }
    expect(PAYMOS_FIAT_CURRENCIES).not.toContain("VEF");
    expect(PAYMOS_FIAT_CURRENCIES).not.toContain("VES");
    expect(isPaymosFiatCurrency("USDT")).toBe(false);

    expect(PAYMOS_INVOICE_STATUSES).toHaveLength(9);
    expect(PAYMOS_WITHDRAWAL_STATUSES).toHaveLength(7);
    expect(PAYMOS_REFUND_STATUSES).toHaveLength(7);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(PAYMOS_WEBHOOK_EVENT_SET.size).toBe(18);
  });
});

describe("Primitive & identifier Valibot v1 schemas", () => {
  it("validates all 7 prefixed Paymos object identifier schemas", () => {
    expect(v.safeParse(paymosProjectIdSchema, "prj_6aF8s2Kq9bR4").success).toBe(true);
    expect(v.safeParse(paymosInvoiceIdSchema, "inv_74BPZFhr9qy9Uz2fbRkdJX").success).toBe(true);
    expect(v.safeParse(paymosWithdrawalIdSchema, "wdr_6Qm2fK8xR4vN7cT1").success).toBe(true);
    expect(v.safeParse(paymosPaymentChannelIdSchema, "pc_123456").success).toBe(true);
    expect(v.safeParse(paymosPaymentChannelDepositIdSchema, "pcd_abcDEF_01").success).toBe(true);
    expect(v.safeParse(paymosEventIdSchema, "evt_123").success).toBe(true);
    expect(v.safeParse(paymosPriceIdSchema, "price_pro_monthly_01").success).toBe(true);

    expect(v.safeParse(paymosInvoiceIdSchema, "wdr_123").success).toBe(false);
    expect(v.safeParse(paymosPriceIdSchema, "prc_123").success).toBe(false);
    expect(v.safeParse(paymosPriceIdSchema, "price_").success).toBe(false);
    expect(v.safeParse(paymosEventIdSchema, "evt_with space").success).toBe(false);
    expect(v.safeParse(paymosProjectIdSchema, `prj_${"a".repeat(65)}`).success).toBe(false);
  });

  it("validates positive paymosDecimalAmountSchema without duplicate misleading issues", () => {
    for (const val of [
      "1",
      "10.00",
      "0.01",
      "0.000000000000000001",
      "99999999999999999999",
      "99999999999999999999.999999999999999999",
      "123456.789000",
    ]) {
      expect(v.safeParse(paymosDecimalAmountSchema, val).success, `valid: ${val}`).toBe(true);
    }

    // Non-numeric strings emit ONLY the format issue (never a bogus "greater than zero" issue)
    const abcRes = v.safeParse(paymosDecimalAmountSchema, "abc");
    expect(abcRes.success).toBe(false);
    if (!abcRes.success) {
      expect(abcRes.issues).toHaveLength(1);
      expect(abcRes.issues[0]?.message).toContain("positive decimal string");
    }

    // Zero emits ONLY the strictly-greater-than-zero issue
    const zeroRes = v.safeParse(paymosDecimalAmountSchema, "0.00");
    expect(zeroRes.success).toBe(false);
    if (!zeroRes.success) {
      expect(zeroRes.issues).toHaveLength(1);
      expect(zeroRes.issues[0]?.message).toContain("strictly greater than zero");
    }

    for (const val of [
      "",
      "0",
      "0.0",
      "0.000000000000000000",
      "-1",
      "-0.01",
      "+10.00",
      "NaN",
      "Infinity",
      "-Infinity",
      "1e5",
      "1E-2",
      " 10.00",
      "10.00 ",
      "10.00\n",
      "010.00",
      "00.50",
      "10.",
      ".50",
      "1,000.00",
      "100000000000000000000",
      "0.0000000000000000001",
      10,
      null,
      undefined,
    ] as unknown[]) {
      expect(v.safeParse(paymosDecimalAmountSchema, val).success, `invalid: ${String(val)}`).toBe(
        false,
      );
    }
  });

  it("validates non-negative and signed decimal amount schemas without duplicate issues", () => {
    expect(v.safeParse(paymosNonNegativeAmountSchema, "0").success).toBe(true);
    expect(v.safeParse(paymosNonNegativeAmountSchema, "0.00").success).toBe(true);
    expect(v.safeParse(paymosNonNegativeAmountSchema, "-0.01").success).toBe(false);

    // "-abc" emits ONLY format error, never bogus "Negative zero" error
    const negAbcRes = v.safeParse(paymosSignedAmountSchema, "-abc");
    expect(negAbcRes.success).toBe(false);
    if (!negAbcRes.success) {
      expect(negAbcRes.issues).toHaveLength(1);
      expect(negAbcRes.issues[0]?.message).toContain("signed decimal string");
    }

    const negZeroRes = v.safeParse(paymosSignedAmountSchema, "-0.00");
    expect(negZeroRes.success).toBe(false);
    if (!negZeroRes.success) {
      expect(negZeroRes.issues).toHaveLength(1);
      expect(negZeroRes.issues[0]?.message).toContain("Negative zero");
    }

    for (const val of ["-10.50", "-0.000000000000000001", "0", "0.00", "125.50"]) {
      expect(v.safeParse(paymosSignedAmountSchema, val).success, `signed valid: ${val}`).toBe(true);
    }
    for (const val of ["-0", "-0.0", "-0.00", "+10.50", "-010.50", "-1e5", " -10.50"]) {
      expect(v.safeParse(paymosSignedAmountSchema, val).success, `signed invalid: ${val}`).toBe(
        false,
      );
    }
  });

  it("distinguishes stablecoins from gold-backed XAUT and validates 45 fiat currencies", () => {
    for (const coin of ["USDT", "USDC", "USD1", "DAI"]) {
      expect(v.safeParse(paymosStablecoinSchema, coin).success).toBe(true);
      expect(v.safeParse(paymosTokenSchema, coin).success).toBe(true);
    }
    expect(v.safeParse(paymosStablecoinSchema, "XAUT").success).toBe(false);
    expect(v.safeParse(paymosGoldBackedAssetSchema, "XAUT").success).toBe(true);
    expect(v.safeParse(paymosCryptoAssetSchema, "XAUT").success).toBe(true);
    expect(v.safeParse(paymosTokenSchema, "XAUT").success).toBe(true);
    expect(v.safeParse(paymosTokenSchema, "BTC").success).toBe(false);

    expect(v.safeParse(paymosFiatCurrencySchema, "USD").success).toBe(true);
    expect(v.safeParse(paymosFiatCurrencySchema, "EUR").success).toBe(true);
    expect(v.safeParse(paymosFiatCurrencySchema, "TWD").success).toBe(true);
    expect(v.safeParse(paymosFiatCurrencySchema, "USDT").success).toBe(false);
  });

  it("allows NEAR and SUI on deposits but explicitly rejects them on withdrawals", () => {
    for (const net of PAYMOS_DEPOSIT_NETWORKS) {
      expect(v.safeParse(paymosDepositNetworkSchema, net).success).toBe(true);
    }
    for (const net of PAYMOS_WITHDRAWAL_NETWORKS) {
      expect(v.safeParse(paymosWithdrawalNetworkSchema, net).success).toBe(true);
    }
    for (const depositOnly of ["NEAR", "SUI"] as const) {
      const res = v.safeParse(paymosWithdrawalNetworkSchema, depositOnly);
      expect(res.success).toBe(false);
      if (!res.success) {
        expect(res.issues[0]?.message).toContain(depositOnly);
        expect(res.issues[0]?.message.toLowerCase()).toContain("deposit-only");
      }
    }
  });

  it("enforces bounded lengths on API keys, secrets, webhook secrets, and exact 44-char HMAC headers", () => {
    expect(v.safeParse(paymosApiKeySchema, "pk_live_abc123_XYZ-9").success).toBe(true);
    expect(v.safeParse(paymosApiKeySchema, "pk_test_abc123").success).toBe(true);
    expect(v.safeParse(paymosApiKeySchema, "rk_live_payout01").success).toBe(true);
    expect(v.safeParse(paymosApiKeySchema, "rk_test_payout01").success).toBe(true);
    expect(v.safeParse(paymosApiKeySchema, "sk_live_secret").success).toBe(false);
    expect(v.safeParse(paymosApiKeySchema, `pk_live_${"a".repeat(257)}`).success).toBe(false);

    expect(v.safeParse(paymosPaymentApiKeySchema, "pk_live_abc").success).toBe(true);
    expect(v.safeParse(paymosPaymentApiKeySchema, "rk_live_abc").success).toBe(false);

    expect(v.safeParse(paymosPayoutApiKeySchema, "rk_test_abc").success).toBe(true);
    expect(v.safeParse(paymosPayoutApiKeySchema, "pk_test_abc").success).toBe(false);

    expect(v.safeParse(paymosApiSecretSchema, "sk_live_secret123").success).toBe(true);
    expect(v.safeParse(paymosApiSecretSchema, "sk_test_secret123+=/").success).toBe(true);
    expect(v.safeParse(paymosApiSecretSchema, "rs_live_invalid").success).toBe(false);
    expect(v.safeParse(paymosApiSecretSchema, `sk_live_${"a".repeat(513)}`).success).toBe(false);

    expect(v.safeParse(paymosWebhookSecretSchema, "whsec_test_secret").success).toBe(true);
    expect(v.safeParse(paymosWebhookSecretSchema, "whsec_").success).toBe(false);
    expect(v.safeParse(paymosWebhookSecretSchema, `whsec_${"a".repeat(513)}`).success).toBe(false);

    expect(
      v.safeParse(paymosWebhookSignatureHeaderSchema, `t=1700000000,v1=${"a".repeat(64)}`).success,
    ).toBe(true);
    expect(
      v.safeParse(paymosWebhookSignatureHeaderSchema, `t=1700000000,v1=${"A".repeat(64)}`).success,
    ).toBe(false);

    // Exact 44-char base64 signature required on Authorization header
    expect(
      v.safeParse(paymosRequestHeadersSchema, {
        Authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
        "X-Request-Timestamp": "1700000000",
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(paymosRequestHeadersSchema, {
        Authorization: "HMAC-SHA256 pk_test_key:short==",
        "X-Request-Timestamp": "1700000000",
      }).success,
    ).toBe(false);
  });

  it("validates paymosIsoTimestampSchema against calendar dates, leap years, and <= 9 fractional digits", () => {
    for (const ts of [
      "2026-12-09T00:00:00Z",
      "2024-02-29T23:59:59Z",
      "2000-02-29T00:00:00Z",
      "2026-12-09T12:34:56.123456789+05:30",
      "2026-12-09t12:34:56-08:00",
    ]) {
      expect(v.safeParse(paymosIsoTimestampSchema, ts).success, `valid: ${ts}`).toBe(true);
    }

    for (const ts of [
      "2026-02-29T00:00:00Z",
      "1900-02-29T00:00:00Z",
      "2026-02-31T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "2026-13-10T00:00:00Z",
      "2026-12-09T24:00:00Z",
      "2026-12-09T12:60:00Z",
      "2026-12-09T12:00:60Z",
      "2026-12-09T12:00:00+24:00",
      "2026-12-09T12:00:00.1234567890Z", // >9 fractional digits
      "2026-12-09",
    ]) {
      expect(v.safeParse(paymosIsoTimestampSchema, ts).success, `invalid: ${ts}`).toBe(false);
    }
  });

  it("enforces strict public HTTPS-only paymosSafeHttpsUrlSchema blocking ALL SSRF, dot, IPv6, and port bypasses", () => {
    for (const ok of [
      "https://pay.paymos.io/i/inv_123",
      "https://example.com:8443/webhooks/paymos",
      "https://example.com./webhooks/paymos",
      "https://example.com/hook?email=a@b.com",
      "https://tronscan.org/#/transaction/abc123",
      "https://1.1.1.1/hook",
      "https://[2606:4700::1]/hook",
    ]) {
      expect(v.safeParse(paymosSafeHttpsUrlSchema, ok).success, `valid URL: ${ok}`).toBe(true);
    }

    for (const bad of [
      "",
      "http://example.com/webhooks",
      "javascript:alert(1)",
      "data:text/plain;base64,SGVsbG8=",
      "ftp://example.com/file",
      "https://user:pass@example.com/hook",
      "https://user@example.com/hook",
      "https://@example.com/hook",
      "https://:@example.com/hook",
      "https:///@example.com/hook",
      "https:///path",
      "https://example.com\\hook",
      "https://example.com/hook\n",
      "https://example.com/\u0085hook",
      "https://example.com/\u2028hook",
      " https://example.com/hook",
      // Leading dot, double dot, and octal/hex/short trailing-dot IPv4 bypasses
      "https://.example.com/hook",
      "https://example.com../hook",
      "https://0177.0.0.1../hook",
      "https://0x7f.0.0.1../hook",
      "https://127.1../hook",
      "https://0177.0.0.1./hook",
      "https://0x7f.0.0.1./hook",
      "https://127.1./hook",
      "https://2130706433./hook",
      "https://127.0.0.1./hook",
      // Port 0 and empty port separator
      "https://example.com:/hook",
      "https://example.com:0/hook",
      "https://example.com:00/hook",
      "https://[2606:4700::1]:/hook",
      "https://[2606:4700::1]:0/hook",
      // Local / internal / RFC 1918 / RFC 6890 TEST-NETs & 6to4 relay
      "https://localhost/hook",
      "https://localhost./hook",
      "https://api.localhost/hook",
      "https://service.local/hook",
      "https://metadata.internal/hook",
      "https://metadata/latest",
      "https://127.0.0.1/hook",
      "https://0x7f000001/hook",
      "https://2130706433/hook",
      "https://0.0.0.0/hook",
      "https://10.0.0.1/hook",
      "https://100.64.0.1/hook",
      "https://172.16.0.1/hook",
      "https://192.0.2.1/hook",
      "https://192.88.99.1/hook",
      "https://192.168.1.1/hook",
      "https://198.51.100.1/hook",
      "https://203.0.113.1/hook",
      "https://169.254.169.254/latest/meta-data/",
      // IPv6 loopback, mapped (all ::ffff:0:0/96), NAT64, 6to4, discard, Teredo/benchmarking, doc, ULA, link-local
      "https://[::1]/hook",
      "https://[::]/hook",
      "https://[::ffff:127.0.0.1]/hook",
      "https://[::ffff:1.1.1.1]/hook",
      "https://[::ffff:169.254.169.254]/hook",
      "https://[64:ff9b::1.1.1.1]/hook",
      "https://[64:ff9b:1::1]/hook",
      "https://[2002:0101:0101::1]/hook",
      "https://[100::1]/hook",
      "https://[2001::1]/hook",
      "https://[2001:2::1]/hook",
      "https://[2001:db8::1]/hook",
      "https://[fe80::1]/hook",
      "https://[fc00::1]/hook",
    ]) {
      expect(v.safeParse(paymosSafeHttpsUrlSchema, bad).success, `rejected URL: ${bad}`).toBe(
        false,
      );
    }

    const devUrlSchema = createPaymosSafeHttpsUrlSchema({ allowPrivateHosts: true });
    expect(v.safeParse(devUrlSchema, "https://localhost:8443/hook").success).toBe(true);
    expect(v.safeParse(devUrlSchema, "https://localhost:0/hook").success).toBe(false);
    expect(v.safeParse(devUrlSchema, "https://localhost:/hook").success).toBe(false);
    expect(v.safeParse(devUrlSchema, "http://localhost:8443/hook").success).toBe(false);
    expect(v.safeParse(devUrlSchema, "https://user:pass@localhost/hook").success).toBe(false);
  });

  it("validates UTF-8 bounded IDs, wallet addresses, and Unicode scalar counting", () => {
    expect(v.safeParse(paymosExternalOrderIdSchema, "заказ-42-🚀").success).toBe(true);
    expect(v.safeParse(paymosExternalOrderIdSchema, "🚀".repeat(128)).success).toBe(true);
    expect(v.safeParse(paymosExternalOrderIdSchema, "a".repeat(129)).success).toBe(false);
    expect(v.safeParse(paymosExternalOrderIdSchema, "   ").success).toBe(false);
    expect(v.safeParse(paymosExternalOrderIdSchema, "order\n123").success).toBe(false);
    expect(v.safeParse(paymosExternalOrderIdSchema, "bad-\uD800-utf8").success).toBe(false);
    expect(countUnicodeScalars("\uD800A")).toBe(2);
    expect(countUnicodeScalars("🚀A")).toBe(2);

    expect(
      v.safeParse(paymosWalletAddressSchema, "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb").success,
    ).toBe(true);
    expect(
      v.safeParse(paymosWalletAddressSchema, "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA")
        .success,
    ).toBe(true);
    expect(v.safeParse(paymosWalletAddressSchema, "0xabc def").success).toBe(false);
    expect(v.safeParse(paymosWalletAddressSchema, "0xabcé").success).toBe(false);
  });
});

describe("Resource request & response schemas", () => {
  it("validates createInvoiceInputSchema fiat vs crypto network rules, products bounds, and raw length caps", () => {
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "47.00",
        currency: "USD",
        external_order_id: "order-fiat-1",
        customer_fee_percent: 50,
        products: [
          {
            title: "Studio Pro",
            description: "One-month access",
            quantity: 2,
            unit_amount: "23.50",
          },
        ],
      }).success,
    ).toBe(true);

    // Whitespace-padded oversized title/description rejected before trim
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-pad-title",
        products: [{ title: `${" ".repeat(500)}OK`, quantity: 1, unit_amount: "10.00" }],
      }).success,
    ).toBe(false);
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-pad-desc",
        products: [
          {
            title: "OK",
            description: `${" ".repeat(4_500)}desc`,
            quantity: 1,
            unit_amount: "10.00",
          },
        ],
      }).success,
    ).toBe(false);

    // Create input strictly rejects empty external_order_id
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "",
      }).success,
    ).toBe(false);

    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "0.50",
        currency: "XAUT",
        network: "ERC20",
        external_order_id: "order-xaut-1",
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "25.00",
        currency: "USDT",
        network: "NEAR",
        external_order_id: "order-near-1",
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "25.00",
        currency: "USDC",
        network: "SUI",
        external_order_id: "order-sui-1",
      }).success,
    ).toBe(true);

    const fiatWithNet = v.safeParse(createInvoiceInputSchema, {
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      network: "TRC20",
      external_order_id: "order-fiat-bad",
    });
    expect(fiatWithNet.success).toBe(false);
    if (!fiatWithNet.success) {
      expect(v.getDotPath(fiatWithNet.issues[0]!)).toBe("network");
    }

    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "47.00",
        currency: "USD",
        external_order_id: "order-extra",
        unexpected_field: true,
      }).success,
    ).toBe(false);

    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-empty-products",
        products: [],
      }).success,
    ).toBe(false);
    expect(
      v.safeParse(createInvoiceInputSchema, {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "order-51-products",
        products: Array.from({ length: 51 }, (_, i) => ({
          title: `Item ${i + 1}`,
          quantity: 1,
          unit_amount: "1.00",
        })),
      }).success,
    ).toBe(false);
  });

  it("validates widget/terminal invoice responses with price_id and empty external_id/external_order_id", () => {
    const widgetInvoice = {
      invoice_id: "inv_widget_1",
      project_id: "prj_1",
      status: "awaiting_client",
      is_final: false,
      is_test: false,
      payment_url: "https://pay.paymos.io/i/inv_widget_1",
      order: {
        external_id: "",
        price_id: "price_pro_monthly_01",
        amount: "29.00",
        currency: "USD",
      },
      created_at: 1700000000,
      updated_at: 1700000000,
    };
    const parsed = v.safeParse(paymosInvoiceSchema, widgetInvoice);
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.output.order.price_id).toBe("price_pro_monthly_01");
      expect(parsed.output.order.external_id).toBe("");
    }

    expect(
      v.safeParse(paymosInvoiceListResponseSchema, {
        items: [
          {
            invoice_id: "inv_widget_1",
            project_id: "prj_1",
            external_order_id: "",
            status: "paid",
            is_final: true,
            is_test: false,
            amount: "29.00",
            currency: "USD",
            created_at: 1700000000,
          },
        ],
        next_cursor: null,
      }).success,
    ).toBe(true);

    expect(
      v.safeParse(confirmInvoicePaymentInputSchema, { currency: "XAUT", network: "ERC20" }).success,
    ).toBe(true);
    expect(v.safeParse(cancelInvoiceInputSchema, { reason: "Customer cancelled" }).success).toBe(
      true,
    );
    expect(v.safeParse(simulatePaymentInputSchema, { stage: "paid_late" }).success).toBe(true);
    expect(
      v.safeParse(listInvoicesQuerySchema, {
        project_id: "prj_1",
        limit: 50,
        status: ["paid", "paid_over"],
        created_from: 1700000000,
        created_to: 1700003600,
      }).success,
    ).toBe(true);
    expect(v.safeParse(listInvoicesQuerySchema, { status: ["paid", "paid"] }).success).toBe(false);
    expect(
      v.safeParse(listInvoicesQuerySchema, { created_from: 1700003600, created_to: 1700000000 })
        .success,
    ).toBe(false);
  });

  it("enforces createWithdrawalInputSchema 11-network withdrawal rule and rejects NEAR/SUI and fiat", () => {
    expect(
      v.safeParse(createWithdrawalInputSchema, {
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USDT",
        amount: "100.00",
        external_order_id: "payout-1",
      }).success,
    ).toBe(true);

    for (const depositOnly of ["NEAR", "SUI"] as const) {
      const res = v.safeParse(createWithdrawalInputSchema, {
        destination_address: "merchant.near",
        network: depositOnly,
        currency: "USDT",
        amount: "25.00",
        external_order_id: `payout-${depositOnly}`,
      });
      expect(res.success).toBe(false);
      if (!res.success) {
        expect(v.getDotPath(res.issues[0]!)).toBe("network");
        expect(res.issues[0]?.message.toLowerCase()).toContain("deposit-only");
      }
    }

    expect(
      v.safeParse(createWithdrawalInputSchema, {
        destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network: "TRC20",
        currency: "USD",
        amount: "25.00",
        external_order_id: "payout-fiat-bad",
      }).success,
    ).toBe(false);

    expect(v.safeParse(cancelWithdrawalInputSchema, { reason: "Duplicate payout" }).success).toBe(
      true,
    );
    expect(
      v.safeParse(listWithdrawalsQuerySchema, { status: ["completed", "failed"], limit: 20 })
        .success,
    ).toBe(true);
  });

  it("validates Payment Channels and confirmed-deposit feeds (including negative non-EVM chain IDs)", () => {
    expect(
      v.safeParse(createPaymentChannelInputSchema, {
        project_id: "prj_1",
        external_id: "customer-42",
      }).success,
    ).toBe(true);

    expect(
      v.safeParse(paymosPaymentChannelSchema, {
        id: "pc_1",
        project_id: "prj_1",
        external_id: "customer-42",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: true,
        applied_fee_percent: 1,
        customer_fee_percent: 0,
        networks: [
          {
            network: "TRC20",
            status: "active",
            address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            tokens: [{ symbol: "USDT", minimum_deposit: "1.00" }],
          },
          {
            network: "NEAR",
            status: "active",
            address: "deposit.near",
            tokens: [{ symbol: "USDC" }],
          },
        ],
        created_at: 1700000000,
        updated_at: 1700000000,
      }).success,
    ).toBe(true);

    const deposit = {
      id: "pcd_1",
      payment_channel_id: "pc_1",
      project_id: "prj_1",
      payment_channel_external_id: "customer-42",
      status: "confirmed",
      is_final: true,
      is_test: false,
      currency: "USDT",
      network: "TON",
      chain_id: -239,
      gross: "100.00",
      fee: "1.00",
      net: "99.00",
      applied_fee_percent: 1,
      customer_fee_percent: 0,
      tx_hash: "0xabc123",
      destination_address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      created_at: 1700000000,
      updated_at: 1700000010,
      confirmed_at: 1700000010,
    };
    expect(v.safeParse(paymosPaymentChannelDepositSchema, deposit).success).toBe(true);

    for (const [network, chainId] of [
      ["TON", -239],
      ["TON", -3],
      ["SOL", -2],
      ["NEAR", -15],
      ["SUI", -21],
    ] as const) {
      expect(
        v.safeParse(paymosInvoicePaymentSchema, {
          currency: "USDT",
          network,
          chain_id: chainId,
          expected: "10.00",
        }).success,
      ).toBe(true);
      expect(
        v.safeParse(paymosPaymentChannelDepositSchema, {
          ...deposit,
          network,
          chain_id: chainId,
        }).success,
      ).toBe(true);
    }

    expect(
      v.safeParse(paymosPaymentChannelDepositFeedResponseSchema, {
        items: [deposit],
        next_cursor: "cur_next_1",
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(paymentChannelDepositFeedQuerySchema, {
        project_id: "prj_1",
        confirmed_from: 1700000000,
        limit: 100,
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(listPaymentChannelsQuerySchema, { status: ["active", "blocked"] }).success,
    ).toBe(true);
    expect(
      v.safeParse(simulatePaymentChannelDepositInputSchema, {
        amount: "50.00",
        currency: "USDT",
        network: "SUI",
        stage: "confirmed",
      }).success,
    ).toBe(true);
  });

  it("strictly validates server-calculated refund inputs, queries, and responses", () => {
    expect(
      v.safeParse(createRefundInputSchema, {
        invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
        mode: "full",
        external_order_id: "refund-1",
      }).success,
    ).toBe(true);

    for (const forbidden of [
      "amount",
      "currency",
      "network",
      "destination_address",
      "address",
      "parts",
    ]) {
      expect(
        v.safeParse(createRefundInputSchema, {
          invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
          mode: "overpayment",
          external_order_id: "refund-2",
          [forbidden]: "10.00",
        }).success,
        `must reject ${forbidden}`,
      ).toBe(false);
    }

    expect(v.safeParse(simulateRefundInputSchema, { status: "completed" }).success).toBe(true);
    expect(
      v.safeParse(listRefundsQuerySchema, {
        created_from: "2026-12-01T00:00:00Z",
        created_to: "2026-12-09T00:00:00Z",
      }).success,
    ).toBe(true);
    expect(
      v.safeParse(listRefundsQuerySchema, {
        created_from: "2026-12-09T00:00:00Z",
        created_to: "2026-12-01T00:00:00Z",
      }).success,
    ).toBe(false);

    expect(
      v.safeParse(paymosRefundSchema, {
        withdrawal_id: "wdr_2",
        invoice_id: "inv_1",
        project_id: "prj_1",
        type: "refund",
        mode: "overpayment",
        external_order_id: "refund-order-1",
        status: "completed",
        is_final: true,
        is_test: false,
        amount: "10.50",
        currency: "USDT",
        network: "TON",
        destination_address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
        first_sender: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
        created_at: 1700000000,
        completed_at: 1700000000,
      }).success,
    ).toBe(true);
  });

  it("validates Balances (with negative overdrafts), Problem Details, Server Time, and paymosPaginatedResponseSchema()", () => {
    expect(v.safeParse(paymosBalanceSchema, { currency: "USDT", available: "-5.25" }).success).toBe(
      true,
    );
    expect(
      v.safeParse(paymosBalancesResponseSchema, [
        { currency: "USDT", available: "150.00" },
        { currency: "XAUT", available: "0.00" },
        { currency: "USDC", available: "-1.50" },
      ]).success,
    ).toBe(true);

    expect(
      v.safeParse(paymosProblemDetailsSchema, {
        type: "https://paymos.io/docs/errors/codes#validation_error",
        title: "Bad Request",
        status: 400,
        detail: "Validation failed.",
        code: "validation_error",
        errors: [{ code: "field_required", field: "amount", message: "Required." }],
      }).success,
    ).toBe(true);
    expect(v.safeParse(paymosServerTimeSchema, { server_time: 1700000000 }).success).toBe(true);

    const paginatedWithdrawals = paymosPaginatedResponseSchema(paymosWithdrawalSchema);
    expect(
      v.safeParse(paginatedWithdrawals, {
        items: [
          {
            withdrawal_id: "wdr_1",
            external_order_id: "payout-1",
            status: "completed",
            is_final: true,
            is_test: false,
            amount: "100.00",
            fee: "0.50",
            currency: "USDT",
            network: "TRC20",
            destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            created_at: 1700000000,
            completed_at: 1700000100,
          },
        ],
        next_cursor: "cur_2",
      }).success,
    ).toBe(true);
  });

  it("exposes Standard Schema v1 (~standard) interoperability across schemas", () => {
    const schemas = [
      paymosDecimalAmountSchema,
      createInvoiceInputSchema,
      createWithdrawalInputSchema,
      paymosWebhookEventSchema,
    ];
    for (const schema of schemas) {
      expect(schema["~standard"].version).toBe(1);
      expect(schema["~standard"].vendor).toBe("valibot");
      expect(typeof schema["~standard"].validate).toBe("function");
    }

    const okResult = paymosDecimalAmountSchema["~standard"].validate("42.50");
    expect("value" in okResult && okResult.value).toBe("42.50");

    const errResult = createWithdrawalInputSchema["~standard"].validate({
      destination_address: "alice.near",
      network: "NEAR",
      currency: "USDT",
      amount: "10.00",
      external_order_id: "std-near",
    });
    expect("issues" in errResult && (errResult.issues?.length ?? 0) > 0).toBe(true);
  });
});
