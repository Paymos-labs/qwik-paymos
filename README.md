# `@paymos/qwik`

Official **Qwik & Qwik City** integration for [Paymos](https://paymos.io) custodial crypto payment processing.

Accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and withdraw across **11 mainnet networks** (`NEAR` and `SUI` are deposit-only) with zero runtime dependencies and pure **Web Crypto + Fetch** execution across **Node.js 20+, Cloudflare Workers, Deno, Bun, and Vercel Edge**.

- **Zero runtime dependencies** — no `node:*` imports anywhere in the published bundle; optional peer dependencies on `@builder.io/qwik` (`>=1.5.0 <3.0.0`) and `@builder.io/qwik-city` (`>=1.5.0 <3.0.0`).
- **Qwik resumability-safe by design** — browser-safe subpaths (`@paymos/qwik/checkout`, `@paymos/qwik/catalog`, `@paymos/qwik/problem`) never import server code or secrets; `PaymosClient` refuses browser DOM instantiation and reads credentials strictly from Qwik City `ev.env.get(...)`.
- **Hardened Qwik City `onPost` webhook handler** — bounded streaming raw-body reader (defends against spoofed `Content-Length`, chunked overflow, slowloris timeouts, and premature aborts), constant-time Web Crypto HMAC-SHA256 verification across all `(secret, v1)` pairs with `previousSecret` rotation, replay window enforcement, bounded retry-safe deduplication, and client-safe **RFC 9457 Problem Details** responses (`application/problem+json; charset=utf-8`).
- **Full Paymos Merchant API v1 client** — canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`), origin-locked to `https://api.paymos.io` for both Sandbox and Production, with pure-JS SSRF protection, redirect refusal, retry handling, and secret redaction.

---

## Installation

```bash
npm install @paymos/qwik
```

---

## Subpath Exports

Keep client bundles tiny and resumability boundaries clean by importing browser-safe modules in Qwik components and server modules strictly inside `routeLoader$`, `routeAction$`, `server$`, or endpoint handlers (`onPost`, `onGet`):

| Subpath | Runtime Target | Contents |
| --- | --- | --- |
| `@paymos/qwik` | Server / Universal | Full barrel export |
| `@paymos/qwik/client` | Server only (`routeLoader$`, `routeAction$`, `server$`, `onPost`) | `PaymosClient`, `createPaymosClientFromEnv`, `createPaymosPayoutClientFromEnv`, `getPaymosProjectIdFromEnv`, `signPaymosRequest` |
| `@paymos/qwik/webhooks` | Server only (`onPost` / `onRequest` / edge entry) | `createPaymosWebhookHandler`, `createPaymosWebWebhookHandler`, `createPaymosCsrfGuard`, `verifyPaymosWebhookSignature`, `verifyAndParsePaymosWebhook`, `InMemoryWebhookDedupStore`, `signPaymosWebhook` |
| `@paymos/qwik/checkout` | Browser + Server | `validateCheckoutUrl`, `assertValidCheckoutUrl`, `buildCheckoutLinkProps`, `formatPaymosAmount`, `toPaymosCheckoutSummary`, `PaymosCheckoutProps` |
| `@paymos/qwik/catalog` | Browser + Server | 4 stablecoins, gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiats & minor units, 9 invoice statuses, 18 webhook events, type guards |
| `@paymos/qwik/problem` | Browser + Server | RFC 9457 `PaymosProblemDetails`, `createProblemDetails`, `createProblemResponse`, `toProblemDetails`, `PaymosApiError`, `PaymosWebhookError`, `redactSecrets` |

---

## Quick Start (Qwik City)

### 1. Environment Variables

Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) use the single canonical Paymos API origin **`https://api.paymos.io`**.

```env
# Server-only secrets — NEVER prefix with PUBLIC_
PAYMOS_API_KEY=pk_test_...
PAYMOS_API_SECRET=sk_test_...
PAYMOS_PROJECT_ID=prj_...
PAYMOS_WEBHOOK_SECRET=whsec_...
# Optional previous webhook secret during rotation
PAYMOS_WEBHOOK_PREVIOUS_SECRET=whsec_...

# Optional separate payout credentials (withdrawals & balances)
PAYMOS_PAYOUT_API_KEY=rk_test_...
PAYMOS_PAYOUT_API_SECRET=sk_test_...
```

### 2. Create Hosted Checkout in a `routeAction$` & Render Safely in `component$`

```tsx
// src/routes/checkout/index.tsx
import { component$ } from "@builder.io/qwik";
import { Form, routeAction$ } from "@builder.io/qwik-city";
import { createPaymosClientFromEnv, getPaymosProjectIdFromEnv } from "@paymos/qwik/client";
import { buildCheckoutLinkProps, toPaymosCheckoutSummary } from "@paymos/qwik/checkout";

export const useCreateCheckout = routeAction$(async (_data, ev) => {
  const paymos = createPaymosClientFromEnv(ev);
  const projectId = getPaymosProjectIdFromEnv(ev);

  const invoice = await paymos.invoices.create({
    project_id: projectId,
    amount: "47.00",
    currency: "USD",
    external_order_id: `qwik-order-${crypto.randomUUID()}`,
    products: [
      {
        title: "Pro Plan",
        description: "Monthly subscription",
        quantity: 1,
        unit_amount: "47.00",
      },
    ],
  });

  // Returns ONLY public, resumability-safe fields (never API keys or secrets)
  return toPaymosCheckoutSummary(invoice);
});

export default component$(() => {
  const createCheckout = useCreateCheckout();
  const summary = createCheckout.value;

  return (
    <section>
      <Form action={createCheckout}>
        <button type="submit">Create Paymos Checkout ($47.00 USD)</button>
      </Form>

      {summary && (
        <a
          {...buildCheckoutLinkProps({
            paymentUrl: summary.paymentUrl,
            amount: summary.amount,
            currency: summary.currency,
          })}
        >
          Pay {summary.amount} {summary.currency} with Crypto
        </a>
      )}
    </section>
  );
});
```

### 3. Verify Paymos Webhooks in Qwik City (CSRF-Safe Production Patterns)

> **Important Qwik City CSRF Note:** Qwik City server adapters enable `checkOrigin: true` by default. Because Paymos delivers webhooks via server-to-server `POST` requests without a browser `Origin` header, Qwik City's global origin check rejects them with `403 Forbidden` before a route's `onPost` handler runs. Use **Option A** (recommended) or **Option B** below.

#### Option A (Recommended — Keeps Global `checkOrigin: true` Intact)

Intercept the HMAC-authenticated webhook pathname in your server entry (for example `src/entry.cloudflare-pages.tsx`, `src/entry.deno.tsx`, or `src/entry.express.tsx`) using `createPaymosWebWebhookHandler(...)` before handing remaining requests to Qwik City. Every Qwik City page, `routeAction$`, and `server$` keeps full default `checkOrigin: true` CSRF protection:

```ts
// Example: Cloudflare Pages / Workers server entry
import { createPaymosWebWebhookHandler } from "@paymos/qwik/webhooks";

const handlePaymosWebhook = createPaymosWebWebhookHandler({
  onEvent: async (event) => {
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Fulfill order idempotently using event.event_id
        break;
      case "withdrawal.completed":
        // Reconcile payout or refund completion
        break;
      case "payment_channel.deposit.confirmed":
        // Credit customer deposit
        break;
    }
  },
});

export async function onRequest(context: { request: Request; env: Record<string, string>; next: () => Promise<Response> }) {
  const url = new URL(context.request.url);
  if (url.pathname === "/api/paymos/webhook") {
    return handlePaymosWebhook(context.request, { get: (k) => context.env[k] });
  }
  return context.next();
}
```

#### Option B (Route-Scoped CSRF Inside Qwik City)

If you prefer handling webhooks inside `src/routes/api/paymos/webhook/index.ts`, set `checkOrigin: false` in your Qwik City adapter and immediately mount `createPaymosCsrfGuard({ webhookPaths })` in your root server plugin so all other mutating routes (`POST`, `PUT`, `PATCH`, `DELETE`) remain strictly protected by `Origin === ev.url.origin`:

```ts
// src/routes/plugin@csrf.ts
import type { RequestHandler } from "@builder.io/qwik-city";
import { createPaymosCsrfGuard } from "@paymos/qwik/webhooks";

export const onRequest: RequestHandler = createPaymosCsrfGuard({
  webhookPaths: ["/api/paymos/webhook"],
});
```

```ts
// src/routes/api/paymos/webhook/index.ts
import type { RequestHandler } from "@builder.io/qwik-city";
import { createPaymosWebhookHandler } from "@paymos/qwik/webhooks";

// Export as `onRequest` so non-POST methods (e.g. GET) return RFC 9457 `405 Method Not Allowed`
// with `Allow: POST`. Exporting `onPost` only causes Qwik City itself to return `404` on GET.
export const onRequest: RequestHandler = createPaymosWebhookHandler({
  // Automatically reads PAYMOS_WEBHOOK_SECRET and optional PAYMOS_WEBHOOK_PREVIOUS_SECRET
  // from ev.env.get(...) on Node, Cloudflare Workers, Deno, Bun, and Vercel Edge.
  onEvent: async (event) => {
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Fulfill order idempotently using event.event_id
        break;
      case "withdrawal.completed":
        // Reconcile payout or refund completion
        break;
      case "payment_channel.deposit.confirmed":
        // Credit customer deposit
        break;
    }
  },
});
```

Every webhook error (`400`, `401`, `405`, `408`, `413`, `415`, `500`, `503`) is delivered via Qwik City `ev.send(new Response(...))` (clearing colliding headers on `ev.headers` first) as a client-safe **RFC 9457 Problem Details** response (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero raw exception message leaks.

If `onEvent` throws or returns a non-2xx `Response`, the in-flight deduplication lock is released immediately so Paymos webhook retries can succeed cleanly. For multi-instance deployments, pass a Redis or database-backed `PaymosWebhookDedupStore` via `dedupStore`.

### 4. Payouts & Balances (Isolated `rk_*` Key)

```ts
import type { RequestHandler } from "@builder.io/qwik-city";
import { createPaymosPayoutClientFromEnv } from "@paymos/qwik/client";

export const onGet: RequestHandler = async (ev) => {
  const payout = createPaymosPayoutClientFromEnv(ev);
  const balances = await payout.getBalances();
  ev.json(200, { balances });
};
```

### 5. Currency Precision & Hosted Checkout URL Validation

```ts
import { formatPaymosAmount, validateCheckoutUrl } from "@paymos/qwik/checkout";

formatPaymosAmount("1500", "JPY"); // "1500" (0dp: JPY, KRW, VND, CLP)
formatPaymosAmount("47", "USD"); // "47.00" (2dp: 39 fiats + USDT, USDC, USD1, DAI)
formatPaymosAmount("5.1", "KWD"); // "5.100" (3dp: BHD, KWD)
formatPaymosAmount("0.015", "XAUT"); // "0.015000" (6dp: gold-backed XAUT)

validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123"); // { valid: true, ... }
validateCheckoutUrl("https://pay.paymos.io/i/inv_123"); // { valid: true, ... }
validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_123?next=evil"); // { valid: false, ... }
```

---

## About Paymos

- **Custodial double-entry ledger** with unified merchant balances per asset (kept separately in the Paymos ledger). No cards, no fiat/bank off-ramps, no forced conversion, no native gas coins, and no rolling reserves.
- **Pricing:** `1.0%` standard processing fee per settled incoming transfer (configurable 0–100% payer pass-through; reduced down to `0.3%` on request for high-volume merchants) and `0%` Paymos withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

---

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Wire Signing](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

---

## License

MIT © [Paymos Labs](https://paymos.io)
