import { describe, expect, it } from "vitest";
import {
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_DECIMALS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  getPaymosCurrencyDecimals,
  isPaymosDepositOnlyNetwork,
  isPaymosGoldBackedAsset,
  isPaymosStablecoin,
} from "../src/catalog.js";
import {
  assertValidCheckoutUrl,
  buildCheckoutLinkProps,
  formatPaymosAmount,
  isValidCheckoutUrl,
  toPaymosCheckoutSummary,
  validateCheckoutUrl,
} from "../src/checkout.js";
import { PaymosConfigurationError, parseProblemDetails } from "../src/problem.js";

describe("Paymos Catalog & Browser-Safe Qwik Checkout Helpers", () => {
  it("enforces exact Paymos canon counts and asset/network separations", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toEqual(["USDT", "USDC", "USD1", "DAI", "XAUT"]);
    const goldAsset = PAYMOS_GOLD_BACKED_ASSETS[0];
    expect(isPaymosStablecoin(goldAsset)).toBe(false);
    expect(isPaymosGoldBackedAsset(goldAsset)).toBe(true);

    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);
    expect(isPaymosDepositOnlyNetwork("NEAR")).toBe(true);
    expect(isPaymosDepositOnlyNetwork("SUI")).toBe(true);
    expect(isPaymosDepositOnlyNetwork("TON")).toBe(false);

    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(new Set(PAYMOS_FIAT_CURRENCIES).size).toBe(45);
    expect(PAYMOS_CURRENCIES).toHaveLength(50);

    const zeroDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_DECIMALS[c] === 0);
    const threeDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_DECIMALS[c] === 3);
    const twoDp = PAYMOS_FIAT_CURRENCIES.filter((c) => PAYMOS_FIAT_DECIMALS[c] === 2);
    expect(zeroDp).toEqual([...PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES]);
    expect(threeDp).toEqual([...PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES]);
    expect(zeroDp).toHaveLength(4);
    expect(threeDp).toHaveLength(2);
    expect(twoDp).toHaveLength(39);

    expect(PAYMOS_INVOICE_STATUSES).toHaveLength(9);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
  });

  it("strictly allowlists only canonical Hosted Checkout URLs", () => {
    const validCheckout = validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
    expect(validCheckout.valid).toBe(true);
    if (validCheckout.valid) {
      expect(validCheckout.host).toBe("checkout.paymos.io");
      expect(validCheckout.invoiceId).toBe("inv_74BPZFhr9qy9Uz2fbRkdJX");
    }

    const validShort = validateCheckoutUrl("https://pay.paymos.io/i/inv_prod_1");
    expect(validShort.valid).toBe(true);
    if (validShort.valid) {
      expect(validShort.host).toBe("pay.paymos.io");
      expect(validShort.invoiceId).toBe("inv_prod_1");
    }

    const invalidUrls = [
      "",
      "http://checkout.paymos.io/invoice/inv_1",
      "javascript:alert(1)",
      "https://checkout.paymos.io/invoice/inv_1?redirect=https://evil.example",
      "https://checkout.paymos.io/invoice/inv_1#frag",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://pay.paymos.io:443/i/inv_1",
      "https://checkout.paymos.io./invoice/inv_1",
      "https://pay.paymos.io./i/inv_1",
      "https://checkout.paymos.io/invoice/../admin",
      "https://checkout.paymos.io/invoice/inv_1%2F..%2Fadmin",
      "https://checkout.paymos.io/invoice/inv_1/",
      "https://checkout.paymos.io/i/inv_1",
      "https://pay.paymos.io/invoice/inv_1",
      `${"https://"}paymos.io/i/inv_1`,
      "https://evil.com/invoice/inv_1",
      "https://user@checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/invoice/pk_test_leak",
      "https://checkout.paymos.io/invoice/rk_test_leak",
      "https://checkout.paymos.io/invoice/sk_test_leak",
      "https://checkout.paymos.io/invoice/whsec_leak",
      "https://checkout.paymos.io/invoice/wgt_reserved",
      "https://CHECKOUT.PAYMOS.IO/invoice/inv_1",
    ];
    for (const url of invalidUrls) {
      expect(isValidCheckoutUrl(url), `URL ${url} must be rejected`).toBe(false);
      expect(() => assertValidCheckoutUrl(url)).toThrow(PaymosConfigurationError);
    }

    // LOW-6: non-secret prefix like rs_ is NOT falsely rejected as a Paymos secret
    expect(isValidCheckoutUrl("https://checkout.paymos.io/invoice/rs_order_1")).toBe(true);
  });

  it("formats amounts accurately across 0dp, 2dp, 3dp fiats, 2dp stablecoins, and 6dp XAUT", () => {
    expect(getPaymosCurrencyDecimals("JPY")).toBe(0);
    expect(getPaymosCurrencyDecimals("KRW")).toBe(0);
    expect(getPaymosCurrencyDecimals("VND")).toBe(0);
    expect(getPaymosCurrencyDecimals("CLP")).toBe(0);
    expect(getPaymosCurrencyDecimals("BHD")).toBe(3);
    expect(getPaymosCurrencyDecimals("KWD")).toBe(3);
    expect(getPaymosCurrencyDecimals("USD")).toBe(2);
    expect(getPaymosCurrencyDecimals("USDT")).toBe(2);
    expect(getPaymosCurrencyDecimals("USDC")).toBe(2);
    expect(getPaymosCurrencyDecimals("USD1")).toBe(2);
    expect(getPaymosCurrencyDecimals("DAI")).toBe(2);
    expect(getPaymosCurrencyDecimals("XAUT")).toBe(6);
    expect(getPaymosCurrencyDecimals("BTC")).toBeUndefined();

    expect(formatPaymosAmount("1500", "JPY")).toBe("1500");
    expect(formatPaymosAmount("1500.00", "KRW")).toBe("1500");
    expect(formatPaymosAmount("47", "USD")).toBe("47.00");
    expect(formatPaymosAmount("10.5", "USDT", { includeCurrency: true })).toBe("10.50 USDT");
    expect(formatPaymosAmount("5.1", "KWD")).toBe("5.100");
    expect(formatPaymosAmount("2.25", "BHD", { includeCurrency: true })).toBe("2.250 BHD");
    expect(formatPaymosAmount("0.015", "XAUT")).toBe("0.015000");
    expect(formatPaymosAmount("12345678901234.123456", "XAUT")).toBe("12345678901234.123456");

    // Rejects excess non-zero fractional digits by default (both strings AND numbers — MEDIUM-4)
    expect(() => formatPaymosAmount("100.5", "JPY")).toThrow(PaymosConfigurationError);
    expect(formatPaymosAmount("100.5", "JPY", { excessDecimals: "truncate" })).toBe("100");
    expect(() => formatPaymosAmount("10.123", "USD")).toThrow(PaymosConfigurationError);
    expect(formatPaymosAmount("10.129", "USD", { excessDecimals: "truncate" })).toBe("10.12");

    expect(() => formatPaymosAmount(10.129, "USD")).toThrow(PaymosConfigurationError);
    expect(formatPaymosAmount(10.129, "USD", { excessDecimals: "truncate" })).toBe("10.12");
    expect(() => formatPaymosAmount(100.9, "JPY")).toThrow(PaymosConfigurationError);
    expect(formatPaymosAmount(100.9, "JPY", { excessDecimals: "truncate" })).toBe("100");
    expect(() => formatPaymosAmount(1e-7, "XAUT")).toThrow(PaymosConfigurationError);
    expect(formatPaymosAmount(1e-7, "XAUT", { excessDecimals: "truncate" })).toBe("0.000000");
    expect(formatPaymosAmount(-0, "USD")).toBe("0.00");
    expect(formatPaymosAmount(1e6, "USD")).toBe("1000000.00");

    expect(() => formatPaymosAmount("-5.00", "USD")).toThrow(PaymosConfigurationError);
    expect(() => formatPaymosAmount("10.00", "BTC")).toThrow(PaymosConfigurationError);
  });

  it("builds hardened Qwik checkout anchor props and resumability-safe checkout summaries", () => {
    const props = buildCheckoutLinkProps({
      paymentUrl: "https://checkout.paymos.io/invoice/inv_qwik_42",
      amount: "47",
      currency: "USD",
    });

    expect(props).toEqual({
      href: "https://checkout.paymos.io/invoice/inv_qwik_42",
      target: "_blank",
      rel: "noopener noreferrer",
      "aria-label": "Pay 47.00 USD with crypto via Paymos",
      "data-paymos-invoice-id": "inv_qwik_42",
    });

    const summary = toPaymosCheckoutSummary({
      invoice_id: "inv_qwik_42",
      payment_url: "https://pay.paymos.io/i/inv_qwik_42",
      status: "awaiting_client",
      is_test: true,
      order: { amount: "0.015000", currency: "XAUT" },
      expires_at: 1_700_003_600,
    });
    expect(summary).toEqual({
      invoiceId: "inv_qwik_42",
      paymentUrl: "https://pay.paymos.io/i/inv_qwik_42",
      status: "awaiting_client",
      amount: "0.015000",
      currency: "XAUT",
      isTest: true,
      expiresAt: 1_700_003_600,
    });

    // LOW-5: rejects malformed order & omits non-safe-integer expires_at
    expect(() =>
      toPaymosCheckoutSummary({
        invoice_id: "inv_bad",
        payment_url: "https://pay.paymos.io/i/inv_bad",
        status: "awaiting_client",
        is_test: true,
        order: null as unknown as { amount: string; currency: string },
      }),
    ).toThrow(PaymosConfigurationError);

    const summaryBadExpiry = toPaymosCheckoutSummary({
      invoice_id: "inv_qwik_43",
      payment_url: "https://pay.paymos.io/i/inv_qwik_43",
      status: "awaiting_client",
      is_test: true,
      order: { amount: "10.00", currency: "USD" },
      expires_at: Number.NaN,
    });
    expect("expiresAt" in summaryBadExpiry).toBe(false);

    // LOW-1: parseProblemDetails guards deeply nested JSON safely before JSON.parse
    const deepNested = `${"[".repeat(100)}${"]".repeat(100)}`;
    expect(parseProblemDetails(deepNested)).toBeNull();
  });
});
