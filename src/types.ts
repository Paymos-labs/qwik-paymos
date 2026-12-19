import type {
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelStatus,
  PaymosRefundMode,
  PaymosSimulateDepositStage,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";

/**
 * Structural match for Qwik City v1 (`@builder.io/qwik-city`) and Qwik Router v2 (`@qwik.dev/router`)
 * `EnvGetter` (`ev.env.get("KEY")`).
 */
export interface QwikEnvGetter {
  get(key: string): string | undefined;
}

/**
 * Structural match for any Qwik City / Qwik Router server event exposing `env`
 * (`RequestEvent`, `RequestEventLoader`, `RequestEventAction`, `RequestEventBase`, `StaticGenerateHandler`).
 */
export interface QwikEnvEventLike {
  readonly env: QwikEnvGetter;
}

/**
 * Structural match for Qwik City v1 / Qwik Router v2 `RequestEvent` passed to `onPost` / `onRequest`.
 * Intentionally avoids hard runtime imports of `@builder.io/qwik-city` so the package stays
 * zero-dependency and works seamlessly across Qwik v1 and v2.
 */
export interface QwikRequestEventLike {
  readonly request: Request;
  readonly env?: QwikEnvGetter | undefined;
  readonly headers?: Headers | undefined;
  readonly send: (response: Response) => unknown;
}

/**
 * Structural match for Qwik City v1 / Qwik Router v2 `RequestEvent` used by `onRequest` CSRF guards.
 */
export interface QwikCsrfGuardEventLike extends QwikRequestEventLike {
  readonly url: URL;
  readonly method?: string | undefined;
}

/**
 * Qwik City / Qwik Router route handler signature (`export const onPost: RequestHandler = ...`).
 */
export type QwikPaymosWebhookHandler = (ev: QwikRequestEventLike) => Promise<void>;

/**
 * Qwik City / Qwik Router `onRequest` CSRF guard signature.
 */
export type QwikPaymosCsrfGuardHandler = (ev: QwikCsrfGuardEventLike) => Promise<void> | void;

export type QueryParamValue =
  | string
  | number
  | readonly (string | number)[]
  | null
  | undefined;

export type QueryParams = Record<string, QueryParamValue>;

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceProduct {
  readonly title: string;
  readonly description?: string | null | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

export interface PaymosInvoiceOrder {
  readonly external_id: string;
  readonly client_id?: string | undefined;
  readonly amount: string;
  readonly currency: string;
  readonly network?: PaymosDepositNetwork | (string & {}) | undefined;
  readonly products?: readonly PaymosInvoiceProduct[] | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceTransfer {
  readonly tx_hash: string;
  readonly amount: string;
  readonly status: "confirming" | "confirmed" | (string & {});
  readonly created_at: number;
  readonly confirmed_at?: number | undefined;
  readonly required_confirmations?: number | undefined;
  readonly estimated_confirmation_at?: number | undefined;
  readonly explorer_url?: string | undefined;
}

export interface PaymosInvoicePayment {
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly expected: string;
  readonly address?: string | undefined;
  readonly exchange_rate?: string | undefined;
  readonly paid?: string | undefined;
  readonly remaining?: string | undefined;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly transfers?: readonly PaymosInvoiceTransfer[] | undefined;
}

export interface PaymosInvoice {
  readonly invoice_id: string;
  readonly project_id: string;
  readonly status: PaymosInvoiceStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly payment_url: string;
  readonly order: PaymosInvoiceOrder;
  readonly payment?: PaymosInvoicePayment | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly paid_late_at?: number | null | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceListItem {
  readonly invoice_id: string;
  readonly project_id: string;
  readonly external_order_id: string;
  readonly client_id?: string | undefined;
  readonly status: PaymosInvoiceStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly currency: string;
  readonly network?: PaymosDepositNetwork | (string & {}) | undefined;
  readonly created_at: number;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly paid_late_at?: number | null | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosInvoiceListPage {
  readonly items: readonly PaymosInvoiceListItem[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface CreateInvoiceInput {
  readonly project_id: string;
  readonly amount: string;
  readonly currency: string;
  readonly external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Must be omitted (or `null`/`undefined`) for fiat-priced invoices (e.g. `USD`, `EUR`);
   * passing a non-empty `network` with a fiat currency throws `PaymosConfigurationError`.
   */
  readonly network?: PaymosDepositNetwork | (string & {}) | null | undefined;
  readonly customer_fee_percent?: number | null | undefined;
  readonly client_id?: string | null | undefined;
  readonly products?: readonly PaymosInvoiceProduct[] | null | undefined;
}

export interface ConfirmInvoicePaymentInput {
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
}

export interface ListInvoicesParams {
  readonly project_id?: string | undefined;
  readonly status?:
    | PaymosInvoiceStatus
    | (string & {})
    | readonly (PaymosInvoiceStatus | (string & {}))[]
    | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface PaymosPaymentChannelToken {
  readonly symbol: string;
  readonly minimum_deposit?: string | null | undefined;
}

export interface PaymosPaymentChannelNetwork {
  readonly network: PaymosDepositNetwork | (string & {});
  readonly status: PaymosPaymentChannelNetworkStatus | (string & {});
  readonly address?: string | undefined;
  readonly tokens: readonly PaymosPaymentChannelToken[];
}

export interface PaymosPaymentChannel {
  readonly id: string;
  readonly project_id: string;
  readonly external_id: string;
  readonly status: PaymosPaymentChannelStatus | (string & {});
  readonly is_accepting_payments: boolean;
  readonly is_fully_provisioned: boolean;
  readonly is_test: boolean;
  readonly applied_fee_percent: number;
  readonly customer_fee_percent: number;
  readonly networks: readonly PaymosPaymentChannelNetwork[];
  readonly created_at: number;
  readonly updated_at: number;
  readonly [key: string]: unknown;
}

export interface PaymosPaymentChannelListPage {
  readonly items: readonly PaymosPaymentChannel[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface CreatePaymentChannelInput {
  readonly project_id: string;
  readonly external_id: string;
}

export interface ListPaymentChannelsParams {
  readonly project_id?: string | undefined;
  readonly external_id?: string | undefined;
  readonly status?:
    | PaymosPaymentChannelStatus
    | (string & {})
    | readonly (PaymosPaymentChannelStatus | (string & {}))[]
    | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface SimulatePaymentChannelDepositInput {
  readonly amount: string;
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly stage?: PaymosSimulateDepositStage | undefined;
}

export interface PaymosPaymentChannelDeposit {
  readonly id: string;
  readonly payment_channel_id: string;
  readonly project_id: string;
  readonly payment_channel_external_id: string;
  readonly status: PaymosPaymentChannelDepositStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly gross: string;
  readonly fee: string;
  readonly net: string;
  readonly applied_fee_percent?: number | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly tx_hash: string;
  readonly transfer_id?: string | undefined;
  readonly source_address?: string | undefined;
  readonly destination_address: string;
  readonly block_height?: number | undefined;
  readonly first_included_block_timestamp?: number | undefined;
  readonly explorer_url?: string | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly confirmed_at?: number | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  readonly deposit_id: string;
  readonly reason: string;
}

export interface PaymosPaymentChannelDepositFeedPage {
  readonly items: readonly PaymosPaymentChannelDeposit[];
  readonly next_cursor: string;
  readonly blocked?: PaymosPaymentChannelDepositFeedBlockage | undefined;
  readonly [key: string]: unknown;
}

export interface ReadPaymentChannelDepositsParams {
  readonly project_id?: string | undefined;
  readonly payment_channel_id?: string | undefined;
  readonly confirmed_from?: number | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface CreateRefundInput {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

export interface PaymosRefund {
  readonly withdrawal_id: string;
  readonly invoice_id: string;
  readonly project_id: string;
  readonly type: "refund";
  readonly mode: PaymosRefundMode;
  readonly external_order_id?: string | undefined;
  readonly status: PaymosWithdrawalStatus | (string & {});
  readonly is_final?: boolean | undefined;
  readonly is_test?: boolean | undefined;
  readonly amount: string;
  readonly fee?: string | undefined;
  readonly currency: string;
  readonly network: PaymosDepositNetwork | (string & {});
  readonly destination_address?: string | undefined;
  readonly first_sender: string;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | undefined;
  readonly created_at: number;
  readonly completed_at?: number | undefined;
  readonly failed_at?: number | undefined;
  readonly cancelled_at?: number | undefined;
  readonly [key: string]: unknown;
}

export interface PaymosRefundListPage {
  readonly items: readonly PaymosRefund[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface ListRefundsParams {
  readonly invoice_id?: string | undefined;
  readonly status?:
    | PaymosWithdrawalStatus
    | (string & {})
    | readonly (PaymosWithdrawalStatus | (string & {}))[]
    | undefined;
  /** Inclusive lower bound, RFC 3339 timestamp string. */
  readonly created_from?: string | undefined;
  /** Exclusive upper bound, RFC 3339 timestamp string. */
  readonly created_to?: string | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface CreateWithdrawalInput {
  readonly destination_address: string;
  /** Canonical Paymos withdrawal network code (11 networks; NEAR and SUI are deposit-only). */
  readonly network: PaymosWithdrawalNetwork | (string & {});
  readonly currency: string;
  readonly amount: string;
  readonly external_order_id: string;
}

export interface PaymosWithdrawal {
  readonly withdrawal_id: string;
  readonly external_order_id: string;
  readonly status: PaymosWithdrawalStatus | (string & {});
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly fee?: string | undefined;
  readonly currency: string;
  readonly network: PaymosWithdrawalNetwork | (string & {});
  readonly destination_address: string;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | undefined;
  readonly created_at: number;
  readonly completed_at?: number | undefined;
  readonly failed_at?: number | undefined;
  readonly cancelled_at?: number | undefined;
  readonly [key: string]: unknown;
}

export type PaymosWithdrawalListItem = Omit<PaymosWithdrawal, "tx_hash" | "explorer_url">;

export interface PaymosWithdrawalListPage {
  readonly items: readonly PaymosWithdrawalListItem[];
  readonly next_cursor: string | null;
  readonly [key: string]: unknown;
}

export interface ListWithdrawalsParams {
  readonly status?:
    | PaymosWithdrawalStatus
    | (string & {})
    | readonly (PaymosWithdrawalStatus | (string & {}))[]
    | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
}

export interface PaymosBalance {
  readonly currency: string;
  readonly available: string;
  readonly [key: string]: unknown;
}

export interface PaymosServerTimeResponse {
  readonly server_time: number;
  readonly [key: string]: unknown;
}

export interface PaymosRetryOptions {
  /** Maximum number of retries (`0..10`). Defaults to `2`. */
  readonly maxRetries?: number | undefined;
  /** Initial exponential backoff delay in milliseconds. Defaults to `150`. */
  readonly baseDelayMs?: number | undefined;
  /** Upper bound in milliseconds for any single retry delay. Defaults to `30000`. */
  readonly maxRetryDelayMs?: number | undefined;
}

export interface PaymosClientOptions {
  /** Paymos Payment (`pk_test_*` / `pk_live_*`) or Payout (`rk_test_*` / `rk_live_*`) API key. */
  readonly apiKey: string;
  /** Paymos API secret (`sk_test_*` / `sk_live_*`) used for canonical HMAC-SHA256 signing. */
  readonly apiSecret: string;
  /** Paymos API origin. Locked to `"https://api.paymos.io"` unless `allowCustomBaseUrl` is `true`. */
  readonly baseUrl?: string | undefined;
  /** Explicitly opt in to a non-default public HTTPS base URL (still protected by SSRF checks). */
  readonly allowCustomBaseUrl?: boolean | undefined;
  /** Allow loopback HTTP (`localhost`, `127.0.0.1`, `[::1]`) when `allowCustomBaseUrl` is `true`. */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Per-attempt total timeout across headers + body in milliseconds. Defaults to `30000`. */
  readonly timeoutMs?: number | undefined;
  /** Maximum retries (`0..10`). Defaults to `2`. */
  readonly maxRetries?: number | undefined;
  /** Optional retry configuration object, or `false` to disable retries. */
  readonly retry?: PaymosRetryOptions | false | undefined;
  /** Maximum response body size in bytes before aborting. Defaults to `10485760` (10 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Optional custom User-Agent header value. */
  readonly userAgent?: string | undefined;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: typeof globalThis.fetch | undefined;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  readonly clock?: (() => number) | undefined;
  /** Custom sleep implementation for retry delays (useful in tests). */
  readonly sleep?: ((ms: number, signal?: AbortSignal) => Promise<void>) | undefined;
}

export interface PaymosRequestOptions {
  readonly method: "GET" | "POST" | "HEAD" | "OPTIONS";
  readonly path: string;
  readonly query?: QueryParams | undefined;
  readonly body?: unknown;
  readonly maxRetries?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  /** Set `false` for unauthenticated public endpoints such as `GET /v1/time`. Defaults to `true`. */
  readonly authenticated?: boolean | undefined;
}
