import {
  DEFAULT_BASE_DELAY_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_MAX_RETRY_DELAY_MS,
  DEFAULT_TIMEOUT_MS,
  MAX_RETRIES_LIMIT,
  PAYMOS_API_BASE_URL,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_REFUND_MODES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  type PaymosRefundMode,
  type PaymosSimulateDepositStage,
  type PaymosSimulateInvoiceStage,
  type PaymosSimulateRefundStatus,
} from "./catalog.js";
import { safeJsonParse } from "./json.js";
import {
  MAX_TIMER_DELAY_MS,
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  parseRetryAfterMs,
} from "./problem.js";
import { buildCanonicalQuery, encodePathSegment, signPaymosRequest } from "./signing.js";
import type {
  ConfirmInvoicePaymentInput,
  CreateInvoiceInput,
  CreatePaymentChannelInput,
  CreateRefundInput,
  CreateWithdrawalInput,
  ListInvoicesParams,
  ListPaymentChannelsParams,
  ListRefundsParams,
  ListWithdrawalsParams,
  PaymosBalance,
  PaymosClientOptions,
  PaymosInvoice,
  PaymosInvoiceListPage,
  PaymosInvoiceProduct,
  PaymosPaymentChannel,
  PaymosPaymentChannelDeposit,
  PaymosPaymentChannelDepositFeedPage,
  PaymosPaymentChannelListPage,
  PaymosRefund,
  PaymosRefundListPage,
  PaymosRequestOptions,
  PaymosServerTimeResponse,
  PaymosWithdrawal,
  PaymosWithdrawalListPage,
  QueryParams,
  QwikEnvEventLike,
  QwikEnvGetter,
  ReadPaymentChannelDepositsParams,
  SimulatePaymentChannelDepositInput,
} from "./types.js";
import { toAsciiLowerCase, utf8ByteLength } from "./utf8.js";

const ACCEPTED_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const REFUND_MODE_SET: ReadonlySet<string> = new Set(PAYMOS_REFUND_MODES);
const SIMULATE_INVOICE_STAGE_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_INVOICE_STAGES);
const SIMULATE_REFUND_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_REFUND_STATUSES);
const SIMULATE_DEPOSIT_STAGE_SET: ReadonlySet<string> = new Set(PAYMOS_SIMULATE_DEPOSIT_STAGES);
const SAFE_IDEMPOTENT_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

const FORBIDDEN_REFUND_FIELDS = [
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const;

const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const DOT_SEGMENT_RE = /(?:^|\/)\.\.?(?:\/|$)/;
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const IPV4_STRICT_DECIMAL_RE = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const RESPONSE_TEXT_DECODER = new TextDecoder("utf-8");

function isBrowserEnvironment(): boolean {
  const g = globalThis as {
    readonly window?: unknown;
    readonly document?: unknown;
    readonly importScripts?: unknown;
    readonly navigator?: { readonly userAgent?: unknown };
    readonly process?: { readonly versions?: { readonly node?: unknown } };
    readonly Deno?: unknown;
    readonly Bun?: unknown;
  };
  if (typeof g.window !== "undefined" && typeof g.document !== "undefined") {
    return true;
  }
  if (typeof g.importScripts === "function") {
    const ua = typeof g.navigator?.userAgent === "string" ? g.navigator.userAgent : "";
    const isServerRuntime =
      ua === "Cloudflare-Workers" ||
      typeof g.process?.versions?.node === "string" ||
      typeof g.Deno !== "undefined" ||
      typeof g.Bun !== "undefined";
    if (!isServerRuntime) {
      return true;
    }
  }
  return false;
}

class ResponseTooLargeError extends PaymosError {}

function isRestrictedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return true;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function parseIpv6Groups(ip: string): number[] | null {
  const lower = toAsciiLowerCase(ip);
  if (lower.length === 0 || lower.includes("%")) return null;

  let work = lower;
  let ipv4Tail: number[] | null = null;
  const lastColon = work.lastIndexOf(":");
  if (lastColon !== -1 && work.slice(lastColon + 1).includes(".")) {
    const v4Match = IPV4_STRICT_DECIMAL_RE.exec(work.slice(lastColon + 1));
    if (!v4Match) return null;
    const nums = [Number(v4Match[1]), Number(v4Match[2]), Number(v4Match[3]), Number(v4Match[4])];
    if (nums.some((n) => n < 0 || n > 255)) return null;
    ipv4Tail = [((nums[0]! << 8) | nums[1]!) >>> 0, ((nums[2]! << 8) | nums[3]!) >>> 0];
    work = work.slice(0, lastColon);
    if (work === ":") {
      work = "::";
    } else if (work.endsWith(":")) {
      work += ":";
    }
  }

  const doubleColonParts = work.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
      out.push(Number.parseInt(token, 16));
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0] ?? "");
  const right = doubleColonParts.length === 2 ? parseSide(doubleColonParts[1] ?? "") : null;
  if (left === null || (doubleColonParts.length === 2 && right === null)) return null;

  const targetLen = ipv4Tail ? 6 : 8;
  let groups: number[];
  if (doubleColonParts.length === 2) {
    const missing = targetLen - left.length - (right?.length ?? 0);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...(right ?? [])];
  } else {
    if (left.length !== targetLen) return null;
    groups = left;
  }

  if (ipv4Tail) {
    groups.push(...ipv4Tail);
  }
  return groups.length === 8 ? groups : null;
}

function isRestrictedIpv6(ip: string): boolean {
  const g = parseIpv6Groups(ip);
  if (g === null) return true;
  const g0 = g[0]!;
  const g1 = g[1]!;

  // Permit only IANA Global Unicast (2000::/3), excluding reserved/documentation/6to4 ranges.
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0) return true;
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if (g0 === 0x2002) return true;
  if (g0 === 0x3fff && (g1 & 0xf000) === 0) return true;
  return false;
}

function isExactLoopbackHost(rawAuthorityHost: string, parsedHostLower: string): boolean {
  const rawLower = toAsciiLowerCase(rawAuthorityHost);
  if (rawLower === "localhost" && parsedHostLower === "localhost") return true;
  if (rawLower === "127.0.0.1" && parsedHostLower === "127.0.0.1") return true;
  if (rawLower === "::1" && (parsedHostLower === "[::1]" || parsedHostLower === "::1")) return true;
  return false;
}

export interface ValidateBaseUrlOptions {
  readonly allowCustomBaseUrl?: boolean | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
}

/**
 * Pure-JS SSRF-safe validation for Paymos API `baseUrl` (zero `node:net` dependencies).
 *
 * - By default (`allowCustomBaseUrl !== true`), strictly locks the API origin to `https://api.paymos.io`
 *   (the single shared Paymos API host for both Sandbox and Production).
 * - When `allowCustomBaseUrl: true`, permits public HTTPS origins (and loopback HTTP only if
 *   `allowLoopbackHttp: true`), while blocking non-canonical `*.paymos.io` subdomains, userinfo,
 *   paths, queries, fragments, private/link-local/metadata/RFC-1918/IPv6-special targets, and internal TLDs.
 */
export function isValidBaseUrl(
  value: string,
  options: ValidateBaseUrlOptions = {},
): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value !== value.trim() || NON_PRINTABLE_ASCII_RE.test(value)) return false;
  if (/[\\?#]/.test(value)) return false;

  const trimmedNoSlash = value.endsWith("/") ? value.slice(0, -1) : value;
  if (trimmedNoSlash === PAYMOS_API_BASE_URL) {
    return true;
  }

  if (options.allowCustomBaseUrl !== true) {
    return false;
  }

  const schemeMatch = /^(https?):\/\//i.exec(value);
  if (!schemeMatch) return false;
  const scheme = toAsciiLowerCase(schemeMatch[1]!);
  const afterScheme = value.slice(schemeMatch[0].length);
  const slashIndex = afterScheme.indexOf("/");
  const rawAuthority = slashIndex === -1 ? afterScheme : afterScheme.slice(0, slashIndex);
  const rawPath = slashIndex === -1 ? "" : afterScheme.slice(slashIndex);

  if (rawAuthority === "" || rawAuthority.includes("@")) return false;
  if (rawPath !== "" && rawPath !== "/") return false;

  let rawAuthorityHost: string;
  let rawPort: string | undefined;
  let isBracketed = false;

  if (rawAuthority.startsWith("[")) {
    const bracketMatch = /^\[([^\[\]]+)\](?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!bracketMatch) return false;
    rawAuthorityHost = bracketMatch[1]!;
    rawPort = bracketMatch[2];
    isBracketed = true;
    if (rawAuthorityHost.includes("%") || parseIpv6Groups(rawAuthorityHost) === null) {
      return false;
    }
  } else {
    if (rawAuthority.includes("[") || rawAuthority.includes("]")) return false;
    const hostPortMatch = /^([^:\[\]]+)(?::(\d{1,5}))?$/.exec(rawAuthority);
    if (!hostPortMatch) return false;
    rawAuthorityHost = hostPortMatch[1]!;
    rawPort = hostPortMatch[2];
    if (
      rawAuthorityHost.startsWith(".") ||
      rawAuthorityHost.endsWith(".") ||
      rawAuthorityHost.includes("..")
    ) {
      return false;
    }
  }

  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }

  if (parsed.protocol !== `${scheme}:`) return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "/") return false;

  const parsedHostLower = toAsciiLowerCase(parsed.hostname);
  if (parsedHostLower === "" || parsedHostLower.includes("%")) return false;

  if (isExactLoopbackHost(rawAuthorityHost, parsedHostLower)) {
    return options.allowLoopbackHttp === true;
  }

  if (scheme !== "https") return false;

  const parsedBareHost =
    parsedHostLower.startsWith("[") && parsedHostLower.endsWith("]")
      ? parsedHostLower.slice(1, -1)
      : parsedHostLower;

  // Reject any non-canonical *.paymos.io hostname (only exact https://api.paymos.io is valid).
  if (parsedBareHost === "paymos.io" || parsedBareHost.endsWith(".paymos.io")) {
    return parsedBareHost === "api.paymos.io" && parsed.port === "";
  }

  const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(parsedBareHost);
  if (ipv4Match) {
    if (isBracketed || rawAuthorityHost !== parsedBareHost) return false;
    return !isRestrictedIpv4Octets(
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    );
  }

  if (isBracketed) {
    return !isRestrictedIpv6(parsedBareHost);
  }

  const dnsHost = parsedBareHost;
  if (
    dnsHost === "" ||
    dnsHost.length > 253 ||
    dnsHost.startsWith(".") ||
    dnsHost.endsWith(".") ||
    dnsHost.includes("..")
  ) {
    return false;
  }

  const labels = dnsHost.split(".");
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }

  if (
    dnsHost.endsWith(".localhost") ||
    dnsHost.endsWith(".local") ||
    dnsHost.endsWith(".internal") ||
    dnsHost.endsWith(".home.arpa") ||
    dnsHost.endsWith(".localdomain") ||
    dnsHost.endsWith(".lan") ||
    dnsHost.endsWith(".arpa")
  ) {
    return false;
  }

  const tld = labels[labels.length - 1]!;
  return /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld);
}

export function normalizeBaseUrl(
  value: string,
  options: ValidateBaseUrlOptions = {},
): string {
  if (!isValidBaseUrl(value, options)) {
    throw new PaymosConfigurationError(
      options.allowCustomBaseUrl
        ? "Invalid baseUrl: must be a public root https:// origin without userinfo, query, fragment, path, or restricted/private host."
        : `Invalid baseUrl: Paymos API origin is locked to "${PAYMOS_API_BASE_URL}" (set allowCustomBaseUrl: true to override for proxies or tests).`,
    );
  }
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

function requireNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function validateDecimalAmount(
  value: unknown,
  fieldName: string,
  options: { readonly allowZero: boolean },
): string {
  const trimmed = requireNonEmptyString(value, fieldName);
  if (!DECIMAL_AMOUNT_RE.test(trimmed) || !Number.isFinite(Number(trimmed))) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a valid decimal string with up to 20 integer digits and 18 fractional digits.`,
    );
  }
  if (!options.allowZero && !/[1-9]/.test(trimmed)) {
    throw new PaymosConfigurationError(`${fieldName} must be greater than zero.`);
  }
  return trimmed;
}

function assertCancellationReason(reason: unknown): string {
  if (typeof reason !== "string" || reason.trim().length === 0 || reason.length > 500) {
    throw new PaymosConfigurationError(
      "Cancellation reason is required and must be 1 to 500 characters.",
    );
  }
  return reason.trim();
}

function normalizeProduct(product: PaymosInvoiceProduct): Record<string, unknown> {
  if (product === null || typeof product !== "object" || Array.isArray(product)) {
    throw new PaymosConfigurationError("Each item in products must be an object.");
  }
  const title = requireNonEmptyString(product.title, "products[].title");
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new PaymosConfigurationError("products[].quantity must be a positive integer.");
  }
  const unitAmount = validateDecimalAmount(product.unit_amount, "products[].unit_amount", {
    allowZero: true,
  });

  const out: Record<string, unknown> = {
    title,
    quantity: product.quantity,
    unit_amount: unitAmount,
  };
  if (typeof product.description === "string") {
    out.description = product.description;
  }
  return out;
}

function shouldRetryStatus(method: string, status: number): boolean {
  if (status === 429) {
    return method === "POST" || SAFE_IDEMPOTENT_METHODS.has(method);
  }
  return status >= 500 && status <= 599 && SAFE_IDEMPOTENT_METHODS.has(method);
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Request aborted."));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("Request aborted."));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function cancelResponseBodySafely(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore stream cancellation errors.
  }
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
  secrets: readonly string[],
  signal?: AbortSignal,
): Promise<string> {
  if (signal?.aborted) {
    await cancelResponseBodySafely(response);
    throw signal.reason ?? new Error("Paymos request aborted.");
  }

  const contentLength = response.headers.get("content-length");
  if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
    if (Number(contentLength.trim()) > maxResponseBytes) {
      await cancelResponseBodySafely(response);
      throw new ResponseTooLargeError(
        `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    const onAbort = (): void => {
      void reader.cancel(signal?.reason).catch(() => undefined);
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      while (true) {
        if (signal?.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          throw signal.reason ?? new Error("Paymos request aborted.");
        }
        const { done, value } = await reader.read();
        if (signal?.aborted) {
          await reader.cancel(signal.reason).catch(() => undefined);
          throw signal.reason ?? new Error("Paymos request aborted.");
        }
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new ResponseTooLargeError(
            `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
            { secrets },
          );
        }
        chunks.push(value);
      }
    } finally {
      signal?.removeEventListener("abort", onAbort);
      try {
        reader.releaseLock();
      } catch {
        // Ignore release errors on cancelled/errored readers.
      }
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return RESPONSE_TEXT_DECODER.decode(combined);
  }

  const rawText = await response.text();
  if (signal?.aborted) {
    throw signal.reason ?? new Error("Paymos request aborted.");
  }
  if (utf8ByteLength(rawText) > maxResponseBytes) {
    throw new ResponseTooLargeError(
      `Paymos API response exceeded maxResponseBytes (${maxResponseBytes} bytes).`,
      { secrets },
    );
  }
  return rawText;
}

function normalizeStatusFilter(
  status: string | readonly string[] | undefined,
): string | readonly string[] | undefined {
  if (Array.isArray(status)) {
    const cleaned = status.map((s) => s.trim()).filter((s) => s !== "");
    return cleaned.length > 0 ? cleaned : undefined;
  }
  if (typeof status === "string" && status.trim() !== "") {
    return status.trim();
  }
  return undefined;
}

export class InvoicesResource {
  constructor(private readonly client: PaymosClient) {}

  async create(input: CreateInvoiceInput): Promise<PaymosInvoice> {
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("invoices.create input is required.");
    }

    const projectId = requireNonEmptyString(input.project_id, "project_id");
    const amount = validateDecimalAmount(input.amount, "amount", { allowZero: false });
    const currency = requireNonEmptyString(input.currency, "currency").toUpperCase();
    const externalOrderId = requireNonEmptyString(input.external_order_id, "external_order_id");
    if (externalOrderId.length > 128) {
      throw new PaymosConfigurationError("external_order_id must be at most 128 characters.");
    }
    if (externalOrderId.startsWith("wgt_")) {
      throw new PaymosConfigurationError(
        'external_order_id cannot start with "wgt_" (reserved for Paymos widgets).',
      );
    }

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null) {
      if (typeof input.network !== "string") {
        throw new PaymosConfigurationError("network must be a string when provided.");
      }
      const trimmedNetwork = input.network.trim();
      if (trimmedNetwork !== "") {
        if (!ACCEPTED_ASSET_SET.has(currency)) {
          throw new PaymosConfigurationError(
            `network cannot be set for fiat-priced invoice currency "${currency}"; omit network so the payer chooses a crypto network at Hosted Checkout.`,
          );
        }
        payload.network = trimmedNetwork.toUpperCase();
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        typeof input.customer_fee_percent !== "number" ||
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new PaymosConfigurationError(
          "customer_fee_percent must be an integer between 0 and 100.",
        );
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (typeof input.client_id === "string" && input.client_id.trim() !== "") {
      payload.client_id = input.client_id.trim();
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError("products must contain between 1 and 50 items.");
        }
        payload.products = input.products.map(normalizeProduct);
      } else {
        throw new PaymosConfigurationError(
          "products must be an array of 1 to 50 items, null, or undefined.",
        );
      }
    }

    return this.client.request<PaymosInvoice>({
      method: "POST",
      path: "/v1/invoices",
      body: payload,
    });
  }

  async get(invoiceId: string): Promise<PaymosInvoice> {
    const id = requireNonEmptyString(invoiceId, "invoice_id");
    return this.client.request<PaymosInvoice>({
      method: "GET",
      path: `/v1/invoices/${encodePathSegment(id)}`,
    });
  }

  async list(params: ListInvoicesParams = {}): Promise<PaymosInvoiceListPage> {
    const query: QueryParams = {};
    if (typeof params.project_id === "string" && params.project_id.trim() !== "") {
      query.project_id = params.project_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) {
      query.status = status;
    }
    if (typeof params.external_order_id === "string" && params.external_order_id.trim() !== "") {
      query.external_order_id = params.external_order_id.trim();
    }
    if (typeof params.created_from === "number" && Number.isFinite(params.created_from)) {
      query.created_from = Math.floor(params.created_from);
    }
    if (typeof params.created_to === "number" && Number.isFinite(params.created_to)) {
      query.created_to = Math.floor(params.created_to);
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
      query.cursor = params.cursor.trim();
    }

    return this.client.request<PaymosInvoiceListPage>({
      method: "GET",
      path: "/v1/invoices",
      query,
    });
  }

  async cancel(invoiceId: string, reason: string): Promise<PaymosInvoice> {
    const id = requireNonEmptyString(invoiceId, "invoice_id");
    const safeReason = assertCancellationReason(reason);
    return this.client.request<PaymosInvoice>({
      method: "POST",
      path: `/v1/invoices/${encodePathSegment(id)}/cancel`,
      body: { reason: safeReason },
    });
  }

  async confirmPayment(
    invoiceId: string,
    input: ConfirmInvoicePaymentInput,
  ): Promise<PaymosInvoice> {
    const id = requireNonEmptyString(invoiceId, "invoice_id");
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("invoices.confirmPayment input is required.");
    }
    const currency = requireNonEmptyString(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyString(input.network, "network").toUpperCase();
    return this.client.request<PaymosInvoice>({
      method: "POST",
      path: `/v1/invoices/${encodePathSegment(id)}/confirm-payment`,
      body: { currency, network },
    });
  }

  async simulatePayment(
    invoiceId: string,
    stage: PaymosSimulateInvoiceStage,
  ): Promise<PaymosInvoice> {
    return this.client.sandbox.simulateInvoicePayment(invoiceId, stage);
  }
}

export class PaymentChannelsResource {
  constructor(private readonly client: PaymosClient) {}

  async create(input: CreatePaymentChannelInput): Promise<PaymosPaymentChannel> {
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("paymentChannels.create input is required.");
    }
    const projectId = requireNonEmptyString(input.project_id, "project_id");
    const externalId = requireNonEmptyString(input.external_id, "external_id");
    return this.client.request<PaymosPaymentChannel>({
      method: "POST",
      path: "/v1/payment-channels",
      body: { project_id: projectId, external_id: externalId },
    });
  }

  async get(paymentChannelId: string): Promise<PaymosPaymentChannel> {
    const id = requireNonEmptyString(paymentChannelId, "payment_channel_id");
    return this.client.request<PaymosPaymentChannel>({
      method: "GET",
      path: `/v1/payment-channels/${encodePathSegment(id)}`,
    });
  }

  async list(params: ListPaymentChannelsParams = {}): Promise<PaymosPaymentChannelListPage> {
    const query: QueryParams = {};
    if (typeof params.project_id === "string" && params.project_id.trim() !== "") {
      query.project_id = params.project_id.trim();
    }
    if (typeof params.external_id === "string" && params.external_id.trim() !== "") {
      query.external_id = params.external_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) {
      query.status = status;
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
      query.cursor = params.cursor.trim();
    }

    return this.client.request<PaymosPaymentChannelListPage>({
      method: "GET",
      path: "/v1/payment-channels",
      query,
    });
  }

  async block(paymentChannelId: string): Promise<PaymosPaymentChannel> {
    const id = requireNonEmptyString(paymentChannelId, "payment_channel_id");
    return this.client.request<PaymosPaymentChannel>({
      method: "POST",
      path: `/v1/payment-channels/${encodePathSegment(id)}/block`,
    });
  }

  async unblock(paymentChannelId: string): Promise<PaymosPaymentChannel> {
    const id = requireNonEmptyString(paymentChannelId, "payment_channel_id");
    return this.client.request<PaymosPaymentChannel>({
      method: "POST",
      path: `/v1/payment-channels/${encodePathSegment(id)}/unblock`,
    });
  }

  async listDeposits(
    params: ReadPaymentChannelDepositsParams = {},
  ): Promise<PaymosPaymentChannelDepositFeedPage> {
    return this.client.paymentChannelDeposits.list(params);
  }

  async getDeposit(depositId: string): Promise<PaymosPaymentChannelDeposit> {
    return this.client.paymentChannelDeposits.get(depositId);
  }

  async simulateDeposit(
    paymentChannelId: string,
    input: SimulatePaymentChannelDepositInput,
  ): Promise<PaymosPaymentChannelDeposit> {
    return this.client.sandbox.simulatePaymentChannelDeposit(paymentChannelId, input);
  }
}

export class PaymentChannelDepositsResource {
  constructor(private readonly client: PaymosClient) {}

  async get(depositId: string): Promise<PaymosPaymentChannelDeposit> {
    const id = requireNonEmptyString(depositId, "deposit_id");
    return this.client.request<PaymosPaymentChannelDeposit>({
      method: "GET",
      path: `/v1/payment-channel-deposits/${encodePathSegment(id)}`,
    });
  }

  async list(
    params: ReadPaymentChannelDepositsParams = {},
  ): Promise<PaymosPaymentChannelDepositFeedPage> {
    const query: QueryParams = {};
    if (typeof params.project_id === "string" && params.project_id.trim() !== "") {
      query.project_id = params.project_id.trim();
    }
    if (typeof params.payment_channel_id === "string" && params.payment_channel_id.trim() !== "") {
      query.payment_channel_id = params.payment_channel_id.trim();
    }
    if (typeof params.confirmed_from === "number" && Number.isFinite(params.confirmed_from)) {
      query.confirmed_from = Math.floor(params.confirmed_from);
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
      query.cursor = params.cursor.trim();
    }

    return this.client.request<PaymosPaymentChannelDepositFeedPage>({
      method: "GET",
      path: "/v1/payment-channel-deposits",
      query,
    });
  }

  async read(
    params: ReadPaymentChannelDepositsParams = {},
  ): Promise<PaymosPaymentChannelDepositFeedPage> {
    return this.list(params);
  }
}

export class RefundsResource {
  constructor(private readonly client: PaymosClient) {}

  async create(input: CreateRefundInput): Promise<PaymosRefund> {
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("refunds.create input is required.");
    }

    const rawRecord = input as unknown as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
      if (
        Object.prototype.hasOwnProperty.call(rawRecord, forbidden) &&
        rawRecord[forbidden] !== undefined
      ) {
        throw new PaymosConfigurationError(
          `Refunds are server-calculated and must not include "${forbidden}".`,
        );
      }
    }

    const invoiceId = requireNonEmptyString(input.invoice_id, "invoice_id");
    const mode = typeof input.mode === "string" ? input.mode.trim() : "";
    if (!REFUND_MODE_SET.has(mode)) {
      throw new PaymosConfigurationError('Refund mode must be either "full" or "overpayment".');
    }

    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new PaymosConfigurationError(
        "Refund external_order_id is required and must be 1 to 200 characters.",
      );
    }

    return this.client.request<PaymosRefund>({
      method: "POST",
      path: "/v1/refunds",
      body: {
        invoice_id: invoiceId,
        mode: mode as PaymosRefundMode,
        external_order_id: input.external_order_id.trim(),
      },
    });
  }

  async get(refundId: string): Promise<PaymosRefund> {
    const id = requireNonEmptyString(refundId, "refund_id");
    return this.client.request<PaymosRefund>({
      method: "GET",
      path: `/v1/refunds/${encodePathSegment(id)}`,
    });
  }

  async list(params: ListRefundsParams = {}): Promise<PaymosRefundListPage> {
    const query: QueryParams = {};
    if (typeof params.invoice_id === "string" && params.invoice_id.trim() !== "") {
      query.invoice_id = params.invoice_id.trim();
    }
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) {
      query.status = status;
    }
    if (typeof params.created_from === "string" && params.created_from.trim() !== "") {
      query.created_from = params.created_from.trim();
    }
    if (typeof params.created_to === "string" && params.created_to.trim() !== "") {
      query.created_to = params.created_to.trim();
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
      query.cursor = params.cursor.trim();
    }

    return this.client.request<PaymosRefundListPage>({
      method: "GET",
      path: "/v1/refunds",
      query,
    });
  }

  async simulate(refundId: string, status: PaymosSimulateRefundStatus): Promise<PaymosRefund> {
    return this.client.sandbox.simulateRefund(refundId, status);
  }
}

export class WithdrawalsResource {
  constructor(private readonly client: PaymosClient) {}

  async create(input: CreateWithdrawalInput): Promise<PaymosWithdrawal> {
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("withdrawals.create input is required.");
    }

    const destinationAddress = requireNonEmptyString(
      input.destination_address,
      "destination_address",
    );
    const network = requireNonEmptyString(input.network, "network").toUpperCase();
    if (network === "TRON") {
      throw new PaymosConfigurationError(
        'Use the canonical Paymos network code "TRC20" instead of "TRON".',
      );
    }
    if (DEPOSIT_ONLY_NETWORK_SET.has(network)) {
      throw new PaymosConfigurationError(
        `Network "${network}" is deposit-only on Paymos and does not support withdrawals.`,
      );
    }
    const currency = requireNonEmptyString(input.currency, "currency").toUpperCase();
    const amount = validateDecimalAmount(input.amount, "amount", { allowZero: false });
    const externalOrderId = requireNonEmptyString(input.external_order_id, "external_order_id");
    if (externalOrderId.length > 200) {
      throw new PaymosConfigurationError("external_order_id must be at most 200 characters.");
    }

    return this.client.request<PaymosWithdrawal>({
      method: "POST",
      path: "/v1/withdrawals",
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: externalOrderId,
      },
    });
  }

  async get(withdrawalId: string): Promise<PaymosWithdrawal> {
    const id = requireNonEmptyString(withdrawalId, "withdrawal_id");
    return this.client.request<PaymosWithdrawal>({
      method: "GET",
      path: `/v1/withdrawals/${encodePathSegment(id)}`,
    });
  }

  async list(params: ListWithdrawalsParams = {}): Promise<PaymosWithdrawalListPage> {
    const query: QueryParams = {};
    const status = normalizeStatusFilter(params.status);
    if (status !== undefined) {
      query.status = status;
    }
    if (typeof params.external_order_id === "string" && params.external_order_id.trim() !== "") {
      query.external_order_id = params.external_order_id.trim();
    }
    if (typeof params.created_from === "number" && Number.isFinite(params.created_from)) {
      query.created_from = Math.floor(params.created_from);
    }
    if (typeof params.created_to === "number" && Number.isFinite(params.created_to)) {
      query.created_to = Math.floor(params.created_to);
    }
    if (typeof params.limit === "number" && Number.isFinite(params.limit)) {
      query.limit = Math.floor(params.limit);
    }
    if (typeof params.cursor === "string" && params.cursor.trim() !== "") {
      query.cursor = params.cursor.trim();
    }

    return this.client.request<PaymosWithdrawalListPage>({
      method: "GET",
      path: "/v1/withdrawals",
      query,
    });
  }

  async cancel(withdrawalId: string, reason: string): Promise<PaymosWithdrawal> {
    const id = requireNonEmptyString(withdrawalId, "withdrawal_id");
    const safeReason = assertCancellationReason(reason);
    return this.client.request<PaymosWithdrawal>({
      method: "POST",
      path: `/v1/withdrawals/${encodePathSegment(id)}/cancel`,
      body: { reason: safeReason },
    });
  }

  async simulateCompletion(withdrawalId: string): Promise<PaymosWithdrawal> {
    return this.client.sandbox.simulateWithdrawalCompletion(withdrawalId);
  }
}

export class SandboxResource {
  constructor(private readonly client: PaymosClient) {}

  async simulateInvoicePayment(
    invoiceId: string,
    stage: PaymosSimulateInvoiceStage,
  ): Promise<PaymosInvoice> {
    const id = requireNonEmptyString(invoiceId, "invoice_id");
    if (!SIMULATE_INVOICE_STAGE_SET.has(stage)) {
      throw new PaymosConfigurationError(
        'simulateInvoicePayment stage must be one of "paid", "overpaid", "underpay", "cancel", or "paid_late".',
      );
    }
    return this.client.request<PaymosInvoice>({
      method: "POST",
      path: `/v1/sandbox/invoices/${encodePathSegment(id)}/simulate-payment`,
      body: { stage },
    });
  }

  async simulateWithdrawalCompletion(withdrawalId: string): Promise<PaymosWithdrawal> {
    const id = requireNonEmptyString(withdrawalId, "withdrawal_id");
    return this.client.request<PaymosWithdrawal>({
      method: "POST",
      path: `/v1/sandbox/withdrawals/${encodePathSegment(id)}/simulate-completion`,
    });
  }

  async simulateRefund(
    refundId: string,
    status: PaymosSimulateRefundStatus,
  ): Promise<PaymosRefund> {
    const id = requireNonEmptyString(refundId, "refund_id");
    if (!SIMULATE_REFUND_STATUS_SET.has(status)) {
      throw new PaymosConfigurationError(
        'simulateRefund status must be one of "completed", "failed", or "cancelled".',
      );
    }
    return this.client.request<PaymosRefund>({
      method: "POST",
      path: `/v1/sandbox/refunds/${encodePathSegment(id)}/simulate`,
      body: { status },
    });
  }

  async simulatePaymentChannelDeposit(
    paymentChannelId: string,
    input: SimulatePaymentChannelDepositInput,
  ): Promise<PaymosPaymentChannelDeposit> {
    const id = requireNonEmptyString(paymentChannelId, "payment_channel_id");
    if (!input || typeof input !== "object") {
      throw new PaymosConfigurationError("simulatePaymentChannelDeposit input is required.");
    }
    const amount = validateDecimalAmount(input.amount, "amount", { allowZero: false });
    const currency = requireNonEmptyString(input.currency, "currency").toUpperCase();
    const network = requireNonEmptyString(input.network, "network").toUpperCase();
    const body: Record<string, unknown> = { amount, currency, network };
    if (input.stage !== undefined) {
      if (!SIMULATE_DEPOSIT_STAGE_SET.has(input.stage)) {
        throw new PaymosConfigurationError(
          'simulatePaymentChannelDeposit stage must be one of "confirming", "reorged", or "confirmed".',
        );
      }
      body.stage = input.stage as PaymosSimulateDepositStage;
    }

    return this.client.request<PaymosPaymentChannelDeposit>({
      method: "POST",
      path: `/v1/sandbox/payment-channels/${encodePathSegment(id)}/simulate-deposit`,
      body,
    });
  }
}

export class BalancesResource {
  constructor(private readonly client: PaymosClient) {}

  async get(): Promise<PaymosBalance[]> {
    return this.client.getBalances();
  }
}

export class SystemResource {
  constructor(private readonly client: PaymosClient) {}

  async time(): Promise<PaymosServerTimeResponse> {
    return this.client.getTime();
  }
}

/**
 * Pure Web Crypto + Fetch Paymos Merchant API v1 client designed for Qwik City server modules
 * (`routeLoader$`, `routeAction$`, `server$`, `onPost`, `onGet`) across Node 20+, Cloudflare Workers,
 * Deno, Bun, and Vercel Edge.
 */
export class PaymosClient {
  readonly #apiKey: string;
  readonly #apiSecret: string;
  readonly baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #maxRetryDelayMs: number;
  readonly #maxResponseBytes: number;
  readonly #userAgent: string;
  readonly #fetchImpl: typeof globalThis.fetch;
  readonly #clock: () => number;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  readonly invoices: InvoicesResource;
  readonly paymentChannels: PaymentChannelsResource;
  readonly paymentChannelDeposits: PaymentChannelDepositsResource;
  readonly refunds: RefundsResource;
  readonly withdrawals: WithdrawalsResource;
  readonly sandbox: SandboxResource;
  readonly balances: BalancesResource;
  readonly system: SystemResource;

  constructor(options: PaymosClientOptions) {
    if (isBrowserEnvironment()) {
      throw new PaymosConfigurationError(
        "PaymosClient cannot be instantiated in a browser environment. Instantiate it strictly inside Qwik City server modules (routeLoader$, routeAction$, server$, or endpoint handlers).",
      );
    }

    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }

    if (
      typeof options.apiKey !== "string" ||
      options.apiKey.length === 0 ||
      INVALID_API_KEY_RE.test(options.apiKey)
    ) {
      throw new PaymosConfigurationError(
        "apiKey must be a non-empty string without whitespace, colons, or control characters.",
      );
    }

    if (
      typeof options.apiSecret !== "string" ||
      options.apiSecret.trim().length === 0 ||
      CONTROL_CHAR_RE.test(options.apiSecret)
    ) {
      throw new PaymosConfigurationError(
        "apiSecret must be a non-empty string without control characters.",
      );
    }

    this.#apiKey = options.apiKey;
    this.#apiSecret = options.apiSecret;
    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowCustomBaseUrl: options.allowCustomBaseUrl,
      allowLoopbackHttp: options.allowLoopbackHttp,
    });

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      typeof timeoutMs !== "number" ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs <= 0 ||
      timeoutMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be a positive integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const resolvedMaxRetries =
      options.retry === false
        ? 0
        : (options.maxRetries ?? options.retry?.maxRetries ?? DEFAULT_MAX_RETRIES);
    if (
      typeof resolvedMaxRetries !== "number" ||
      !Number.isSafeInteger(resolvedMaxRetries) ||
      resolvedMaxRetries < 0 ||
      resolvedMaxRetries > MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }
    this.#maxRetries = resolvedMaxRetries;

    const baseDelayMs =
      options.retry === false
        ? 0
        : (options.retry?.baseDelayMs ?? DEFAULT_BASE_DELAY_MS);
    if (
      typeof baseDelayMs !== "number" ||
      !Number.isSafeInteger(baseDelayMs) ||
      baseDelayMs < 0 ||
      baseDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError("retry.baseDelayMs must be a non-negative integer.");
    }
    this.#baseDelayMs = baseDelayMs;

    const maxRetryDelayMs =
      options.retry === false
        ? DEFAULT_MAX_RETRY_DELAY_MS
        : (options.retry?.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS);
    if (
      typeof maxRetryDelayMs !== "number" ||
      !Number.isSafeInteger(maxRetryDelayMs) ||
      maxRetryDelayMs < 0 ||
      maxRetryDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError("retry.maxRetryDelayMs must be a non-negative integer.");
    }
    this.#maxRetryDelayMs = maxRetryDelayMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (
      typeof maxResponseBytes !== "number" ||
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1
    ) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive integer.");
    }
    this.#maxResponseBytes = maxResponseBytes;

    const userAgent = options.userAgent ?? PAYMOS_USER_AGENT;
    if (typeof userAgent !== "string" || userAgent.trim() === "" || CONTROL_CHAR_RE.test(userAgent)) {
      throw new PaymosConfigurationError(
        "userAgent must be a non-empty string without control characters.",
      );
    }
    this.#userAgent = userAgent;

    const fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Fetch implementation is required.");
    }
    this.#fetchImpl = fetchImpl;
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;

    this.invoices = new InvoicesResource(this);
    this.paymentChannels = new PaymentChannelsResource(this);
    this.paymentChannelDeposits = new PaymentChannelDepositsResource(this);
    this.refunds = new RefundsResource(this);
    this.withdrawals = new WithdrawalsResource(this);
    this.sandbox = new SandboxResource(this);
    this.balances = new BalancesResource(this);
    this.system = new SystemResource(this);
  }

  #getSecrets(): readonly string[] {
    return [this.#apiKey, this.#apiSecret];
  }

  /**
   * Returns a safe summary with zero credentials so accidental serialization (or Qwik
   * dev-mode inspection) can never leak `apiKey` or `apiSecret`.
   */
  toJSON(): Record<string, unknown> {
    return {
      name: "PaymosClient",
      baseUrl: this.baseUrl,
      timeoutMs: this.#timeoutMs,
      maxRetries: this.#maxRetries,
      maxResponseBytes: this.#maxResponseBytes,
    };
  }

  /** `GET /v1/time` — returns `{"server_time": <int64>}`. */
  async getTime(): Promise<PaymosServerTimeResponse> {
    return this.request<PaymosServerTimeResponse>({
      method: "GET",
      path: "/v1/time",
      authenticated: false,
    });
  }

  /** `GET /v1/balances` — returns a top-level JSON array of merchant balances (requires a Payout `rk_*` key). */
  async getBalances(): Promise<PaymosBalance[]> {
    return this.request<PaymosBalance[]>({
      method: "GET",
      path: "/v1/balances",
    });
  }

  /**
   * Executes a canonical Web Crypto HMAC-SHA256 signed Paymos Merchant API v1 request with
   * redirect refusal (`redirect: "manual"`), bounded response reading, retry handling,
   * prototype-safe JSON parsing, and RFC 9457 `PaymosApiError` formatting.
   */
  async request<T = Record<string, unknown>>(options: PaymosRequestOptions): Promise<T> {
    if (
      typeof options.path !== "string" ||
      !options.path.startsWith("/") ||
      options.path.startsWith("//") ||
      NON_PRINTABLE_ASCII_RE.test(options.path) ||
      DOT_SEGMENT_RE.test(options.path) ||
      /[?#\\\u0000-\u001f\u007f\s]/.test(options.path) ||
      ENCODED_TRAVERSAL_RE.test(options.path)
    ) {
      throw new PaymosConfigurationError(
        'Request path must start with a single "/" and contain only printable ASCII characters without dot/traversal segments, whitespace, control characters, backslashes, "?", or "#".',
      );
    }

    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(options.path);
    } catch {
      throw new PaymosConfigurationError("Request path contains malformed percent-encoding.");
    }
    if (DOT_SEGMENT_RE.test(decodedPath)) {
      throw new PaymosConfigurationError("Request path cannot contain dot or traversal segments.");
    }

    const method = options.method.toUpperCase();
    if ((method === "GET" || method === "HEAD") && options.body !== undefined) {
      throw new PaymosConfigurationError(`HTTP ${method} requests must not include a request body.`);
    }
    const queryString = options.query ? buildCanonicalQuery(options.query) : "";
    const bodyString = options.body === undefined ? "" : JSON.stringify(options.body);
    const url = `${this.baseUrl}${options.path}${queryString}`;

    const maxRetries = options.maxRetries ?? this.#maxRetries;
    if (
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `Request maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`,
      );
    }

    const secrets = this.#getSecrets();
    const authenticated = options.authenticated !== false;
    let attempt = 0;

    while (true) {
      if (options.signal?.aborted) {
        throw new PaymosError("Paymos request was aborted.", {
          cause: options.signal.reason,
          secrets,
        });
      }

      const headers = new Headers({
        Accept: "application/json",
        "User-Agent": this.#userAgent,
      });

      if (authenticated) {
        const timestamp = Math.floor(this.#clock() / 1000);
        const signed = await signPaymosRequest({
          apiKey: this.#apiKey,
          apiSecret: this.#apiSecret,
          timestamp,
          method,
          path: options.path,
          query: queryString,
          body: bodyString,
        });
        headers.set("Authorization", signed.headers.Authorization);
        headers.set(PAYMOS_TIMESTAMP_HEADER, signed.headers[PAYMOS_TIMESTAMP_HEADER]);
      }

      if (bodyString !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => {
        controller.abort(new Error(`Paymos request timed out after ${this.#timeoutMs}ms.`));
      }, this.#timeoutMs);

      const onCallerAbort = (): void => {
        controller.abort(options.signal?.reason ?? new Error("Paymos request aborted by caller."));
      };
      options.signal?.addEventListener("abort", onCallerAbort, { once: true });

      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method,
          headers,
          redirect: "manual",
          signal: controller.signal,
        };
        if (bodyString !== "") {
          init.body = bodyString;
        }

        const response = await this.#fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await cancelResponseBodySafely(response);
          throw new PaymosError(
            `Paymos API returned an unexpected redirect response (HTTP ${response.status}).`,
            { secrets },
          );
        }

        if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get("retry-after"),
            this.#clock(),
            this.#maxRetryDelayMs,
          );
          await cancelResponseBodySafely(response);
          const backoff = this.#baseDelayMs * 2 ** attempt;
          attempt += 1;
          retryDelayMs = Math.min(Math.max(backoff, retryAfter ?? 0), this.#maxRetryDelayMs);
        } else {
          const rawText = await readBoundedResponseText(
            response,
            this.#maxResponseBytes,
            secrets,
            controller.signal,
          );

          if (!response.ok) {
            throw buildApiError(response.status, rawText, response.headers, secrets);
          }

          if (rawText.trim() === "") {
            return {} as T;
          }

          try {
            return safeJsonParse(rawText) as T;
          } catch (parseErr) {
            throw new PaymosError("Paymos API returned invalid or unsafe JSON.", {
              cause: parseErr,
              secrets,
            });
          }
        }
      } catch (err) {
        if (err instanceof PaymosError) throw err;
        if (
          options.signal?.aborted ||
          attempt >= maxRetries ||
          !SAFE_IDEMPOTENT_METHODS.has(method)
        ) {
          throw new PaymosError(
            `Paymos request failed: ${err instanceof Error ? err.message : String(err)}`,
            { cause: err, secrets },
          );
        }
        const backoff = this.#baseDelayMs * 2 ** attempt;
        attempt += 1;
        retryDelayMs = Math.min(backoff, this.#maxRetryDelayMs);
      } finally {
        clearTimeout(timeoutHandle);
        options.signal?.removeEventListener("abort", onCallerAbort);
      }

      if (retryDelayMs !== undefined) {
        try {
          await this.#sleep(retryDelayMs, options.signal);
        } catch (sleepErr) {
          throw new PaymosError("Paymos request retry sleep was aborted.", {
            cause: sleepErr,
            secrets,
          });
        }
      }
    }
  }
}

Object.defineProperty(PaymosClient.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosClient(this: PaymosClient): Record<string, unknown> {
    return this.toJSON();
  },
  configurable: true,
  writable: true,
});

export type PaymosClientRole = "payment" | "payout";

export interface CreatePaymosClientFromEnvOptions
  extends Omit<PaymosClientOptions, "apiKey" | "apiSecret"> {
  /**
   * Select which Paymos API credential pair to read from `ev.env.get(...)`:
   * - `"payment"` (default): reads `PAYMOS_API_KEY` (`pk_*`) and `PAYMOS_API_SECRET`
   * - `"payout"`: reads `PAYMOS_PAYOUT_API_KEY` (`rk_*`) and `PAYMOS_PAYOUT_API_SECRET`
   */
  readonly role?: PaymosClientRole | undefined;
  /** Optional custom environment variable name for the API key. */
  readonly apiKeyEnvVar?: string | undefined;
  /** Optional custom environment variable name for the API secret. */
  readonly apiSecretEnvVar?: string | undefined;
}

function unwrapEnvGetter(source: QwikEnvEventLike | QwikEnvGetter): QwikEnvGetter {
  if (source && typeof source === "object") {
    if ("env" in source && source.env && typeof source.env.get === "function") {
      return source.env;
    }
    if ("get" in source && typeof source.get === "function") {
      return source;
    }
  }
  throw new PaymosConfigurationError(
    "Expected a Qwik City RequestEvent (with ev.env.get) or an EnvGetter instance.",
  );
}

/**
 * Creates a server-only {@link PaymosClient} from a Qwik City `RequestEvent`, `RequestEventLoader`,
 * `RequestEventAction`, or `EnvGetter` (`ev.env.get(...)`).
 *
 * Reads:
 * - Payment client (`role: "payment"`, default): `PAYMOS_API_KEY` + `PAYMOS_API_SECRET`
 * - Payout client (`role: "payout"`): `PAYMOS_PAYOUT_API_KEY` + `PAYMOS_PAYOUT_API_SECRET`
 *
 * IMPORTANT: Never return the `PaymosClient` instance from a `routeLoader$` or `routeAction$`.
 * Return only public serializable DTOs (e.g. via `toPaymosCheckoutSummary(invoice)`).
 */
export function createPaymosClientFromEnv(
  evOrEnv: QwikEnvEventLike | QwikEnvGetter,
  options: CreatePaymosClientFromEnvOptions = {},
): PaymosClient {
  const env = unwrapEnvGetter(evOrEnv);
  const role: PaymosClientRole = options.role ?? "payment";
  const keyVar =
    options.apiKeyEnvVar ?? (role === "payout" ? "PAYMOS_PAYOUT_API_KEY" : "PAYMOS_API_KEY");
  const secretVar =
    options.apiSecretEnvVar ??
    (role === "payout" ? "PAYMOS_PAYOUT_API_SECRET" : "PAYMOS_API_SECRET");

  const apiKey = env.get(keyVar)?.trim() ?? "";
  const apiSecret = env.get(secretVar)?.trim() ?? "";

  if (!apiKey || !apiSecret) {
    throw new PaymosConfigurationError(
      `Missing required Paymos server environment variables (${keyVar} and ${secretVar}).`,
    );
  }

  if (role === "payment" && apiKey.startsWith("rk_")) {
    throw new PaymosConfigurationError(
      `${keyVar} contains a payout key (rk_*); use role: "payout" or createPaymosPayoutClientFromEnv(ev) for withdrawals and balances.`,
    );
  }
  if (role === "payout" && apiKey.startsWith("pk_")) {
    throw new PaymosConfigurationError(
      `${keyVar} contains a payment key (pk_*); payout operations require an rk_* key.`,
    );
  }

  const { role: _role, apiKeyEnvVar: _k, apiSecretEnvVar: _s, ...clientOptions } = options;
  return new PaymosClient({
    ...clientOptions,
    apiKey,
    apiSecret,
  });
}

/**
 * Convenience helper creating a Payout-scoped {@link PaymosClient} from
 * `PAYMOS_PAYOUT_API_KEY` and `PAYMOS_PAYOUT_API_SECRET` via Qwik City `ev.env.get(...)`.
 */
export function createPaymosPayoutClientFromEnv(
  evOrEnv: QwikEnvEventLike | QwikEnvGetter,
  options: Omit<CreatePaymosClientFromEnvOptions, "role"> = {},
): PaymosClient {
  return createPaymosClientFromEnv(evOrEnv, { ...options, role: "payout" });
}

/**
 * Reads `PAYMOS_PROJECT_ID` (or a custom env var) from Qwik City `ev.env.get(...)`.
 */
export function getPaymosProjectIdFromEnv(
  evOrEnv: QwikEnvEventLike | QwikEnvGetter,
  envVar = "PAYMOS_PROJECT_ID",
): string {
  const env = unwrapEnvGetter(evOrEnv);
  const projectId = env.get(envVar)?.trim() ?? "";
  if (!projectId) {
    throw new PaymosConfigurationError(`Missing required Paymos environment variable (${envVar}).`);
  }
  return projectId;
}

export {
  buildCanonicalQuery,
  computeBodyHash,
  constantTimeEqual,
  rfc3986Encode,
  signPaymosRequest,
  type QueryParamsInput,
  type SignPaymosRequestInput,
  type SignedPaymosRequestResult,
} from "./signing.js";

export type {
  ConfirmInvoicePaymentInput,
  CreateInvoiceInput,
  CreatePaymentChannelInput,
  CreateRefundInput,
  CreateWithdrawalInput,
  ListInvoicesParams,
  ListPaymentChannelsParams,
  ListRefundsParams,
  ListWithdrawalsParams,
  PaymosBalance,
  PaymosClientOptions,
  PaymosInvoice,
  PaymosInvoiceListItem,
  PaymosInvoiceListPage,
  PaymosInvoiceOrder,
  PaymosInvoicePayment,
  PaymosInvoiceProduct,
  PaymosInvoiceTransfer,
  PaymosPaymentChannel,
  PaymosPaymentChannelDeposit,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositFeedPage,
  PaymosPaymentChannelListPage,
  PaymosPaymentChannelNetwork,
  PaymosPaymentChannelToken,
  PaymosRefund,
  PaymosRefundListPage,
  PaymosRequestOptions,
  PaymosRetryOptions,
  PaymosServerTimeResponse,
  PaymosWithdrawal,
  PaymosWithdrawalListItem,
  PaymosWithdrawalListPage,
  QueryParamValue,
  QueryParams,
  QwikEnvEventLike,
  QwikEnvGetter,
  ReadPaymentChannelDepositsParams,
  SimulatePaymentChannelDepositInput,
} from "./types.js";
