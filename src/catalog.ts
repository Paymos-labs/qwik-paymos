/**
 * Browser-safe Paymos catalog constants, asset/network/fiat allowlists, and type guards.
 * Safe to import from Qwik client components without pulling any server code or secrets.
 */

export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;
export const PAYMOS_CHECKOUT_HOSTS = ["checkout.paymos.io", "pay.paymos.io"] as const;
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;
export const PAYMOS_USER_AGENT = "paymos-qwik/1.0.0" as const;

export const DEFAULT_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_RETRIES = 2;
export const MAX_RETRIES_LIMIT = 10;
export const DEFAULT_BASE_DELAY_MS = 150;
export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS = 15_000;

/**
 * Supported Paymos stablecoins (4).
 * `XAUT` is a gold-backed asset tracked separately in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Supported Paymos gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/**
 * All 5 accepted Paymos crypto assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * and 1 gold-backed asset (`XAUT`).
 */
export const PAYMOS_CRYPTO_ASSETS = ["USDT", "USDC", "USD1", "DAI", "XAUT"] as const;

/** Canonical invoice decimal precision for each Paymos crypto asset (2dp stablecoins, 6dp XAUT). */
export const PAYMOS_CRYPTO_ASSET_DECIMALS = {
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
} as const;

/** All 13 mainnet networks supported for deposits (invoices and Payment Channels). */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const;

/**
 * All 11 mainnet networks supported for withdrawals.
 * `NEAR` and `SUI` are deposit-only and are excluded from withdrawal routes.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

/** Networks accepted for deposits that cannot be used for withdrawals. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

/** Zero-decimal ISO 4217 fiat currencies supported by Paymos (4). */
export const PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES = ["JPY", "KRW", "VND", "CLP"] as const;

/** Three-decimal ISO 4217 fiat currencies supported by Paymos (2). */
export const PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES = ["BHD", "KWD"] as const;

/**
 * Exact 45 ISO 4217 fiat currency codes supported for Paymos invoice pricing.
 */
export const PAYMOS_FIAT_CURRENCIES = [
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "CAD",
  "AUD",
  "NZD",
  "JPY",
  "PLN",
  "CZK",
  "DKK",
  "SEK",
  "NOK",
  "HUF",
  "RUB",
  "UAH",
  "GEL",
  "CNY",
  "HKD",
  "KRW",
  "INR",
  "IDR",
  "MYR",
  "PHP",
  "THB",
  "VND",
  "PKR",
  "SGD",
  "BRL",
  "MXN",
  "ARS",
  "CLP",
  "TRY",
  "AED",
  "ILS",
  "NGN",
  "ZAR",
  "BDT",
  "BHD",
  "BMD",
  "KWD",
  "LKR",
  "MMK",
  "SAR",
  "TWD",
] as const;

/** Exact ISO 4217 minor-unit decimal precision for all 45 Paymos fiat currencies. */
export const PAYMOS_FIAT_DECIMALS = {
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  JPY: 0,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  KRW: 0,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  VND: 0,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  CLP: 0,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BHD: 3,
  BMD: 2,
  KWD: 3,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
} as const;

/** All 50 supported invoice pricing currencies (5 crypto assets + 45 ISO 4217 fiats). */
export const PAYMOS_CURRENCIES = [
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const;

/** Combined decimal precision map for all 50 Paymos currencies. */
export const PAYMOS_CURRENCY_DECIMALS = {
  ...PAYMOS_CRYPTO_ASSET_DECIMALS,
  ...PAYMOS_FIAT_DECIMALS,
} as const;

/** Canonical Paymos invoice statuses (9). */
export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Terminal invoice statuses (5). */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = [
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

/** Canonical Paymos refund statuses (7 — refunds share the withdrawal lifecycle). */
export const PAYMOS_REFUND_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

/** Supported server-calculated invoice refund modes. */
export const PAYMOS_REFUND_MODES = ["full", "overpayment"] as const;

/** Supported sandbox invoice payment simulation stages. */
export const PAYMOS_SIMULATE_INVOICE_STAGES = [
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
] as const;

/** Supported sandbox refund simulation terminal statuses. */
export const PAYMOS_SIMULATE_REFUND_STATUSES = ["completed", "failed", "cancelled"] as const;

/** Payment channel statuses. */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = ["active", "blocked", "provisioning"] as const;

/** Per-network provisioning status on a payment channel. */
export const PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES = ["provisioning", "active"] as const;

/** Payment channel deposit lifecycle statuses. */
export const PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES = [
  "confirming",
  "reorged",
  "confirmed",
] as const;

/** Supported sandbox payment-channel deposit simulation stages. */
export const PAYMOS_SIMULATE_DEPOSIT_STAGES = ["confirming", "reorged", "confirmed"] as const;

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = [
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const;

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = [
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const;

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const;

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = [
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const;

export type PaymosCheckoutHost = (typeof PAYMOS_CHECKOUT_HOSTS)[number];
export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = (typeof PAYMOS_FIAT_CURRENCIES)[number];
export type PaymosCurrency = (typeof PAYMOS_CURRENCIES)[number];
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosRefundStatus = (typeof PAYMOS_REFUND_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosSimulateInvoiceStage = (typeof PAYMOS_SIMULATE_INVOICE_STAGES)[number];
export type PaymosSimulateRefundStatus = (typeof PAYMOS_SIMULATE_REFUND_STATUSES)[number];
export type PaymosPaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number];
export type PaymosPaymentChannelNetworkStatus =
  (typeof PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES)[number];
export type PaymosPaymentChannelDepositStatus =
  (typeof PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES)[number];
export type PaymosSimulateDepositStage = (typeof PAYMOS_SIMULATE_DEPOSIT_STAGES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});

/** Frozen lookup set of all 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENT_SET: ReadonlySet<PaymosKnownWebhookEventType> = new Set(
  PAYMOS_WEBHOOK_EVENTS,
);

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET: ReadonlySet<string> = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);

export function isPaymosStablecoin(value: string): value is PaymosStablecoin {
  return STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value: string): value is PaymosGoldBackedAsset {
  return GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value: string): value is PaymosCryptoAsset {
  return CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: string): value is PaymosFiatCurrency {
  return FIAT_CURRENCY_SET.has(value);
}

export function isPaymosCurrency(value: string): value is PaymosCurrency {
  return CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: string): value is PaymosDepositNetwork {
  return DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: string): value is PaymosWithdrawalNetwork {
  return WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: string): value is PaymosDepositOnlyNetwork {
  return DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: string): value is PaymosInvoiceStatus {
  return INVOICE_STATUS_SET.has(value);
}

export function isPaymosTerminalInvoiceStatus(value: string): value is PaymosTerminalInvoiceStatus {
  return TERMINAL_INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEventType(value: string): value is PaymosKnownWebhookEventType {
  return (PAYMOS_WEBHOOK_EVENT_SET as ReadonlySet<string>).has(value);
}

/**
 * Returns the canonical invoice decimal precision for any supported Paymos currency:
 * - `0` for `JPY`, `KRW`, `VND`, `CLP`
 * - `3` for `BHD`, `KWD`
 * - `2` for the remaining 39 ISO 4217 fiats and all 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - `6` for gold-backed `XAUT`
 * Returns `undefined` for unsupported currency codes.
 */
export function getPaymosCurrencyDecimals(currency: string): number | undefined {
  if (typeof currency !== "string") {
    return undefined;
  }
  const normalized = currency.trim().toUpperCase();
  if (!isPaymosCurrency(normalized)) {
    return undefined;
  }
  return PAYMOS_CURRENCY_DECIMALS[normalized];
}
