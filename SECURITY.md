# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `@paymos/valibot`, please email **support@paymos.io** with a detailed description and reproduction steps. Do not open a public GitHub issue for security disclosures.

## Security Best Practices

1. **Verify webhook signatures over exact raw request bytes before parsing JSON:** Use `verifyAndParsePaymosWebhook` or `createPaymosWebhookHandler` from `@paymos/valibot/webhooks`. Never verify against re-serialized JSON bodies.
2. **Keep replay windows bounded and deduplicate on signed `event.event_id`:** Keep `toleranceSeconds` bounded (default `300s`, max `86400s`) and deduplicate deliveries strictly on the verified `event.event_id` payload field (never the unsigned `X-Webhook-Id` header).
3. **Never leak secrets or internal errors in HTTP responses:** Use `formatValibotProblemDetails()` and `toProblemDetails()` to return RFC 9457 `application/problem+json` responses. Both strip echoed input values, redact Paymos credentials (`pk_*`, `rk_*`, `sk_*`, `whsec_*`, `HMAC-SHA256 ...`), scrub control characters, and mask internal configuration failures without secret-presence oracles.
4. **Separate Payment (`pk_*`) and Payout (`rk_*`) credentials:** Use `@paymos/valibot/schemas` in browser/edge bundles where no signing secrets exist, and keep `sk_live_*` / `whsec_*` secrets strictly on trusted server runtimes.
5. **Use a shared `PaymosWebhookDedupeStore` across multi-instance deployments:** The built-in `InMemoryWebhookDedupeStore` protects single-process deployments against concurrent delivery races; horizontally scaled services should provide a Redis- or database-backed `PaymosWebhookDedupeStore`.
