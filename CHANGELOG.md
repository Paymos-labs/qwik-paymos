# Changelog

All notable changes to `@paymos/qwik` are documented in this file.

## [Unreleased]

## [1.0.3] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added
- Initial release of `@paymos/qwik` for Qwik & Qwik City (`@builder.io/qwik` / `@builder.io/qwik-city` v1.5+ and Qwik v2 compatible) with zero runtime dependencies and zero `node:*` imports.
- **`@paymos/qwik/client`**: Pure Web Crypto + Fetch `PaymosClient` for Merchant API v1 (`getTime`, `getBalances`, `invoices`, `withdrawals`, `refunds`, `paymentChannels`, `paymentChannelDeposits`, `sandbox`), origin-locked to `https://api.paymos.io` with pure-JS SSRF guard, bounded response reading, retry handling, RFC 9457 error parsing, secret redaction, and Qwik City `ev.env.get(...)` helpers (`createPaymosClientFromEnv`, `createPaymosPayoutClientFromEnv`, `getPaymosProjectIdFromEnv`).
- **`@paymos/qwik/webhooks`**: Qwik City `onPost` `RequestHandler` factory (`createPaymosWebhookHandler`) with bounded streaming raw-body reader (`413`/`408`/`400`), strict `X-Webhook-Signature` verification via Web Crypto HMAC-SHA256 + constant-time byte XOR loop across all `(secret, v1)` pairs, `previousSecret` rotation, replay window protection, bounded retry-safe `InMemoryWebhookDedupStore`, and hardened RFC 9457 Problem Details responses delivered through `ev.send(new Response(...))`.
- **`@paymos/qwik/checkout`**: Browser-safe Hosted Checkout URL allowlist validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), hardened `buildCheckoutLinkProps()`, exact decimal `formatPaymosAmount()` for all 45 ISO 4217 fiats (0/2/3dp), 4 stablecoins (2dp), and gold-backed `XAUT` (6dp), `toPaymosCheckoutSummary()`, and zero-dependency `PaymosCheckoutProps`.
- **`@paymos/qwik/catalog`** and **`@paymos/qwik/problem`**: Browser-safe Paymos asset/network/fiat/status/webhook-event catalogs and RFC 9457 Problem Details utilities.
- Full conformance test suite pinning all 20/20 Paymos SDK conformance vectors.
