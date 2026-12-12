import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as v from "valibot";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_INVOICE_WEBHOOK_EVENTS,
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  buildCanonicalQuery,
  buildPaymosWebhookSignatureHeader,
  computeBodyHash,
  constantTimeEqual,
  createInvoiceInputSchema,
  createRefundInputSchema,
  isPaymosRefundWebhookEvent,
  normalizeRawQueryString,
  parsePaymosWebhookEvent,
  paymosInvoiceSchema,
  paymosProblemDetailsSchema,
  paymosRequestHeadersSchema,
  paymosWebhookEventSchema,
  paymosWebhookSignatureHeaderSchema,
  rfc3986Encode,
  safeParsePaymosWebhookEvent,
  sha256Hex,
  signPaymosRequest,
  signPaymosWebhook,
  verifyAndParsePaymosWebhook,
} from "../src/index.js";

const currentDir = fileURLToPath(new URL(".", import.meta.url));

/**
 * Canonical Paymos SDK conformance vectors pinned verbatim from `plugins/sdk-conformance/contract.json`.
 * Embedded so the package test suite runs identically both inside the monorepo and standalone in CI.
 */
const CONTRACT_VECTORS = {
  post_signing: {
    api_key: "pk_test_key",
    api_secret: "sk_test_secret",
    timestamp: "1700000000",
    method: "POST",
    path: "/v1/invoices",
    query: "",
    body: '{"amount":"10.00"}',
    body_sha256: "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    signature: "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
  },
  post_empty_body_signing: {
    api_key: "pk_test_key",
    api_secret: "sk_test_secret",
    timestamp: "1700000000",
    method: "POST",
    path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
    query: "",
    body: "",
    body_sha256: "",
    signature: "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    authorization: "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
  },
  get_query_signing: {
    api_key: "pk_test_key",
    api_secret: "sk_test_secret",
    timestamp: "1700000000",
    method: "GET",
    path: "/v1/invoices",
    query: "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
    body: "",
    signature: "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
  },
  webhook: {
    secret: "whsec_test_secret",
    timestamp: 1700000000,
    now: 1700000000,
    tolerance_seconds: 300,
    raw_body:
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    signature: "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
    header:
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  },
  ton_webhooks: {
    secret: "whsec_sdk_fixture",
    now: 1700000000,
    vectors: [
      {
        name: "invoice_raw",
        event_id: "evt_invoice_raw",
        event_type: "invoice.paid",
        version: 1,
        header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        raw_body:
          '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect: [
          {
            path: ["payment", "address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["payment", "contract_address"],
            value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",
          },
          { path: ["payment", "expected"], value: "10.50" },
          { path: ["payment", "network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "withdrawal_raw",
        event_id: "evt_withdrawal_raw",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        raw_body:
          '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "refund_raw",
        event_id: "evt_refund_raw",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        raw_body:
          '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        expect: [
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["first_sender"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
          { path: ["invoice_id"], value: "inv_1" },
          { path: ["mode"], value: "overpayment" },
          { path: ["external_order_id"], value: "refund-order-1" },
          { path: ["is_final"], value: true },
          { path: ["created_at"], value: 1700000000 },
          { path: ["completed_at"], value: 1700000000 },
        ],
      },
      {
        name: "channel_deposit_raw",
        event_id: "evt_channel_deposit_raw",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        header: "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        raw_body:
          '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: [
          {
            path: ["contract_address"],
            value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",
          },
          {
            path: ["source_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["gross"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "invoice_friendly",
        event_id: "evt_invoice_friendly",
        event_type: "invoice.paid",
        version: 1,
        header: "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        raw_body:
          '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect: [
          {
            path: ["payment", "address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          {
            path: ["payment", "contract_address"],
            value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
          },
          { path: ["payment", "expected"], value: "10.50" },
          { path: ["payment", "network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "withdrawal_friendly",
        event_id: "evt_withdrawal_friendly",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        raw_body:
          '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "refund_friendly",
        event_id: "evt_refund_friendly",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        raw_body:
          '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["first_sender"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
          { path: ["invoice_id"], value: "inv_1" },
          { path: ["mode"], value: "overpayment" },
          { path: ["external_order_id"], value: "refund-order-1" },
          { path: ["is_final"], value: true },
          { path: ["created_at"], value: 1700000000 },
          { path: ["completed_at"], value: 1700000000 },
          { path: ["type"], value: "refund" },
          { path: ["project_id"], value: "prj_1" },
        ],
      },
      {
        name: "channel_deposit_friendly",
        event_id: "evt_channel_deposit_friendly",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        raw_body:
          '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: [
          {
            path: ["contract_address"],
            value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
          },
          { path: ["source_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["gross"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "invoice_v1",
        event_id: "evt_invoice_v1",
        event_type: "invoice.paid",
        version: 1,
        header: "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        raw_body:
          '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect: [
          {
            path: ["payment", "address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["payment", "contract_address"],
            value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",
          },
          { path: ["payment", "expected"], value: "10.50" },
          { path: ["payment", "network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "withdrawal_v1",
        event_id: "evt_withdrawal_v1",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        raw_body:
          '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "refund_v1",
        event_id: "evt_refund_v1",
        event_type: "withdrawal.completed",
        version: 1,
        header: "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        raw_body:
          '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["first_sender"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
          { path: ["type"], value: "refund" },
          { path: ["invoice_id"], value: "inv_1" },
        ],
      },
      {
        name: "channel_deposit_v1",
        event_id: "evt_channel_deposit_v1",
        event_type: "payment_channel.deposit.confirmed",
        version: 1,
        header: "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        raw_body:
          '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: [
          {
            path: ["contract_address"],
            value: "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",
          },
          {
            path: ["source_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          {
            path: ["destination_address"],
            value: "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
          },
          { path: ["gross"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "invoice_v2",
        event_id: "evt_invoice_v2",
        event_type: "invoice.paid",
        version: 2,
        header: "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        raw_body:
          '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect: [
          {
            path: ["payment", "address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          {
            path: ["payment", "contract_address"],
            value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
          },
          { path: ["payment", "expected"], value: "10.50" },
          { path: ["payment", "network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "withdrawal_v2",
        event_id: "evt_withdrawal_v2",
        event_type: "withdrawal.completed",
        version: 2,
        header: "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        raw_body:
          '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
      {
        name: "refund_v2",
        event_id: "evt_refund_v2",
        event_type: "withdrawal.completed",
        version: 2,
        header: "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        raw_body:
          '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: [
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["first_sender"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
          { path: ["amount"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
          { path: ["type"], value: "refund" },
          { path: ["invoice_id"], value: "inv_1" },
        ],
      },
      {
        name: "channel_deposit_v2",
        event_id: "evt_channel_deposit_v2",
        event_type: "payment_channel.deposit.confirmed",
        version: 2,
        header: "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        raw_body:
          '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: [
          {
            path: ["contract_address"],
            value: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
          },
          { path: ["source_address"], value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" },
          {
            path: ["destination_address"],
            value: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
          },
          { path: ["gross"], value: "10.50" },
          { path: ["network"], value: "TON" },
          { path: ["is_test"], value: false },
        ],
      },
    ],
  },
} as const;

function readPath(obj: Record<string, unknown>, segments: readonly string[]): unknown {
  let cursor: unknown = obj;
  for (const seg of segments) {
    if (cursor === null || typeof cursor !== "object") return undefined;
    cursor = (cursor as Record<string, unknown>)[seg];
  }
  return cursor;
}

describe("Paymos SDK conformance vectors (20 canonical vectors + request signing guards)", () => {
  it("matches monorepo contract.json verbatim when present", () => {
    const monorepoContractPath = resolve(currentDir, "../../sdk-conformance/contract.json");
    if (!existsSync(monorepoContractPath)) return;

    const liveContract = JSON.parse(readFileSync(monorepoContractPath, "utf8")) as {
      vectors: {
        post_signing: Record<string, string>;
        post_empty_body_signing: Record<string, string>;
        get_query_signing: Record<string, string>;
        webhook: Record<string, unknown>;
        ton_webhooks: { vectors: unknown[] };
        problem_details: { flat: unknown; multi: unknown };
        invoices: {
          create_single_product: { body: unknown; response: unknown };
          create_multi_product: { body: unknown; response: unknown };
          legacy_without_products: { body: unknown; response: unknown };
          null_products: { body: unknown; response: unknown };
        };
        refunds: {
          create: { body: unknown; rejected_fields: string[] };
          overpayment: { body: unknown };
        };
      };
    };

    expect(liveContract.vectors.post_signing.signature).toBe(CONTRACT_VECTORS.post_signing.signature);
    expect(liveContract.vectors.post_empty_body_signing.signature).toBe(
      CONTRACT_VECTORS.post_empty_body_signing.signature,
    );
    expect(liveContract.vectors.get_query_signing.signature).toBe(
      CONTRACT_VECTORS.get_query_signing.signature,
    );
    expect(liveContract.vectors.webhook.header).toBe(CONTRACT_VECTORS.webhook.header);
    expect(liveContract.vectors.ton_webhooks.vectors).toEqual(
      CONTRACT_VECTORS.ton_webhooks.vectors,
    );

    expect(
      v.safeParse(paymosProblemDetailsSchema, liveContract.vectors.problem_details.flat).success,
    ).toBe(true);
    expect(
      v.safeParse(paymosProblemDetailsSchema, liveContract.vectors.problem_details.multi).success,
    ).toBe(true);

    for (const key of [
      "create_single_product",
      "create_multi_product",
      "legacy_without_products",
      "null_products",
    ] as const) {
      const fixture = liveContract.vectors.invoices[key];
      expect(
        v.safeParse(createInvoiceInputSchema, fixture.body).success,
        `invoice body fixture ${key}`,
      ).toBe(true);
      expect(
        v.safeParse(paymosInvoiceSchema, fixture.response).success,
        `invoice response fixture ${key}`,
      ).toBe(true);
    }

    expect(
      v.safeParse(createRefundInputSchema, liveContract.vectors.refunds.create.body).success,
    ).toBe(true);
    expect(
      v.safeParse(createRefundInputSchema, liveContract.vectors.refunds.overpayment.body).success,
    ).toBe(true);
    for (const forbiddenField of liveContract.vectors.refunds.create.rejected_fields) {
      const tampered = {
        ...(liveContract.vectors.refunds.create.body as Record<string, unknown>),
        [forbiddenField]: "10.00",
      };
      expect(
        v.safeParse(createRefundInputSchema, tampered).success,
        `refund create must reject '${forbiddenField}'`,
      ).toBe(false);
    }
  });

  it("pins vector #1: post_signing (JSON body SHA-256 + base64 HMAC-SHA256)", async () => {
    const vec = CONTRACT_VECTORS.post_signing;
    const result = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(result.bodyHash).toBe(vec.body_sha256);
    expect(result.signature).toBe(vec.signature);
    expect(result.authorization).toBe(vec.authorization);
    expect(result.headers.Authorization).toBe(vec.authorization);
    expect(result.headers[PAYMOS_TIMESTAMP_HEADER]).toBe(vec.timestamp);
    expect(v.safeParse(paymosRequestHeadersSchema, result.headers).success).toBe(true);
  });

  it("pins vector #2: post_empty_body_signing (empty body hashes to '' and never sha256(''))", async () => {
    const vec = CONTRACT_VECTORS.post_empty_body_signing;
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");
    expect(await computeBodyHash(undefined)).toBe("");
    expect(await sha256Hex("")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );

    const result = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(result.bodyHash).toBe("");
    expect(result.signature).toBe(vec.signature);
    expect(result.authorization).toBe(vec.authorization);
  });

  it("pins vector #3: get_query_signing with RFC 3986 sorting of keys and repeated values", async () => {
    const vec = CONTRACT_VECTORS.get_query_signing;

    expect(
      buildCanonicalQuery({
        status: ["paid_over", "paid"],
        project_id: "prj/a",
        limit: 50,
      }),
    ).toBe(vec.query);
    expect(
      buildCanonicalQuery(
        new URLSearchParams([
          ["status", "paid_over"],
          ["project_id", "prj/a"],
          ["limit", "50"],
          ["status", "paid"],
        ]),
      ),
    ).toBe(vec.query);
    expect(rfc3986Encode("a!b'c(d)e*f")).toBe("a%21b%27c%28d%29e%2Af");

    const signed = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: "get",
      path: vec.path,
      query: { status: ["paid_over", "paid"], project_id: "prj/a", limit: 50 },
    });
    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe(vec.signature);
    expect(signed.authorization).toBe(`HMAC-SHA256 ${vec.api_key}:${vec.signature}`);
  });

  it("enforces fail-closed input validation in signPaymosRequest, normalizeRawQueryString, and constantTimeEqual", async () => {
    await expect(
      signPaymosRequest({
        apiKey: "pk_test:bad",
        apiSecret: "sk_test_secret",
        timestamp: 1700000000,
        method: "GET",
        path: "/v1/invoices",
      }),
    ).rejects.toThrow(TypeError);

    for (const badPath of ["/v1/../admin", "/v1/%2e%2e/admin", "/v1/invoices?a=1", "v1/invoices"]) {
      await expect(
        signPaymosRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          timestamp: 1700000000,
          method: "GET",
          path: badPath,
        }),
      ).rejects.toThrow(TypeError);
    }

    expect(() => normalizeRawQueryString("??a=1")).toThrow(TypeError);
    expect(() => normalizeRawQueryString("?a=1#frag")).toThrow(TypeError);
    expect(normalizeRawQueryString("a=1")).toBe("?a=1");

    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
    expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });

  it("pins vector #4: dual-v1 webhook rotation verify + Valibot v1 parse E2E", async () => {
    const w = CONTRACT_VECTORS.webhook;
    expect(v.safeParse(paymosWebhookSignatureHeaderSchema, w.header).success).toBe(true);

    const computed = await signPaymosWebhook({
      secret: w.secret,
      timestamp: w.timestamp,
      rawBody: w.raw_body,
    });
    expect(computed.signature).toBe(w.signature);
    expect(
      await buildPaymosWebhookSignatureHeader({
        secret: w.secret,
        timestamp: w.timestamp,
        rawBody: w.raw_body,
      }),
    ).toBe(`t=${w.timestamp},v1=${w.signature}`);

    const dualVerified = await verifyAndParsePaymosWebhook({
      secret: w.secret,
      signatureHeader: w.header,
      rawBody: w.raw_body,
      nowSeconds: w.now,
      toleranceSeconds: w.tolerance_seconds,
    });
    expect(dualVerified.ok).toBe(true);
    if (dualVerified.ok) {
      expect(dualVerified.verification).toEqual({
        valid: true,
        timestamp: w.timestamp,
        matchedSignature: w.signature,
        matchedIndex: 1,
        matchedSecretIndex: 0,
        signatureCount: 2,
        skewSeconds: 0,
      });
      expect(dualVerified.event.event_id).toBe("evt_123");
      expect(dualVerified.event.event_type).toBe("invoice.paid");
      if (dualVerified.event.event_type === "invoice.paid") {
        expect(dualVerified.event.data.invoice_id).toBe("inv_123");
      }
    }
  });

  it("pins vectors #5-#20: all 16 TON webhook raw/friendly/v1/v2 fixtures", async () => {
    const { secret, now, vectors } = CONTRACT_VECTORS.ton_webhooks;
    expect(vectors).toHaveLength(16);

    for (const vec of vectors) {
      const res = await verifyAndParsePaymosWebhook({
        secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: now,
        toleranceSeconds: DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      });
      expect(res.ok, `TON vector ${vec.name} should verify and parse`).toBe(true);
      if (!res.ok) continue;

      expect(res.event.event_id).toBe(vec.event_id);
      expect(res.event.event_type).toBe(vec.event_type);
      expect(res.event.version).toBe(vec.version);

      for (const assertion of vec.expect) {
        expect(
          readPath(res.event.data as Record<string, unknown>, assertion.path),
          `${vec.name} -> ${assertion.path.join(".")}`,
        ).toEqual(assertion.value);
      }

      if (vec.name.startsWith("refund_")) {
        expect(isPaymosRefundWebhookEvent(res.event)).toBe(true);
      } else {
        expect(isPaymosRefundWebhookEvent(res.event)).toBe(false);
      }
    }
  });
});

describe("All 18 canonical Paymos webhook event types", () => {
  it.each(PAYMOS_INVOICE_WEBHOOK_EVENTS)(
    "validates invoice webhook event '%s' with additive fields",
    (eventType) => {
      const parsed = parsePaymosWebhookEvent({
        event_id: "evt_inv_1",
        event_type: eventType,
        version: 1,
        occurred_at: 1700000000,
        data: { invoice_id: "inv_1", future_additive_field: "preserved" },
      });
      expect(parsed.event_type).toBe(eventType);
      expect((parsed.data as Record<string, unknown>).future_additive_field).toBe("preserved");
    },
  );

  it.each(PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)(
    "validates withdrawal/refund webhook event '%s' with additive fields",
    (eventType) => {
      const safe = safeParsePaymosWebhookEvent({
        event_id: "evt_wdr_1",
        event_type: eventType,
        version: 1,
        occurred_at: 1700000000,
        data: { withdrawal_id: "wdr_1", future_additive_field: 42 },
      });
      expect(safe.success).toBe(true);
      if (safe.success) {
        expect(safe.output.event_type).toBe(eventType);
        expect((safe.output.data as Record<string, unknown>).future_additive_field).toBe(42);
      }
    },
  );

  it.each(PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)(
    "validates payment_channel webhook event '%s' with additive fields",
    (eventType) => {
      const parsed = v.parse(paymosWebhookEventSchema, {
        event_id: "evt_pcd_1",
        event_type: eventType,
        version: 1,
        occurred_at: 1700000000,
        data: {
          id: "pcd_1",
          gross: "50.00",
          currency: "USDT",
          network: "TRC20",
          future_field: true,
        },
      });
      expect(parsed.event_type).toBe(eventType);
      expect((parsed.data as Record<string, unknown>).future_field).toBe(true);
    },
  );

  it("rejects unknown webhook event_type values fail-closed", () => {
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(
      safeParsePaymosWebhookEvent({
        event_id: "evt_unknown_1",
        event_type: "invoice.invented",
        version: 1,
        occurred_at: 1700000000,
        data: { invoice_id: "inv_1" },
      }).success,
    ).toBe(false);
  });
});
