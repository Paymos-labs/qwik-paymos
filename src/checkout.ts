import {
  getPaymosCurrencyDecimals,
  isPaymosCurrency,
  type PaymosCheckoutHost,
  type PaymosCurrency,
} from "./catalog.js";
import { PaymosConfigurationError, scrubControlChars } from "./problem.js";
import { isWellFormedUtf8String } from "./utf8.js";

const MAX_CHECKOUT_URL_LENGTH = 2_048;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const INVOICE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const SECRET_PREFIX_RE = /(?:pk|rk|sk)_(?:live|test)_|whsec_|wgt_/i;
const STRICT_DECIMAL_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.([0-9]{1,18}))?$/;

export type CheckoutUrlInvalidReason =
  | "not_string"
  | "empty"
  | "too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "credentials_not_allowed"
  | "port_not_allowed"
  | "query_or_fragment_not_allowed"
  | "untrusted_host"
  | "invalid_path"
  | "secret_detected";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly host: PaymosCheckoutHost;
      readonly invoiceId: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlInvalidReason;
      readonly message: string;
    };

/**
 * Strictly validates a Paymos Hosted Checkout URL against the exact canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 *
 * Rejects non-HTTPS schemes, query strings (`?`), fragments (`#`), path traversal (`..`, `%2e`, `%2f`),
 * explicit ports (`:443`), trailing dots (`checkout.paymos.io.`), userinfo (`@`), backslashes,
 * whitespace, control characters, extra path segments, and embedded Paymos secret prefixes.
 */
export function validateCheckoutUrl(value: unknown): CheckoutUrlValidationResult {
  if (typeof value !== "string") {
    return {
      valid: false,
      reason: "not_string",
      message: "Paymos checkout URL must be a string.",
    };
  }
  if (value.length === 0) {
    return {
      valid: false,
      reason: "empty",
      message: "Paymos checkout URL must not be empty.",
    };
  }
  if (value.length > MAX_CHECKOUT_URL_LENGTH) {
    return {
      valid: false,
      reason: "too_long",
      message: `Paymos checkout URL exceeds ${MAX_CHECKOUT_URL_LENGTH} characters.`,
    };
  }
  if (!isWellFormedUtf8String(value) || NON_PRINTABLE_ASCII_RE.test(value) || value.includes("\\")) {
    return {
      valid: false,
      reason: "invalid_characters",
      message: "Paymos checkout URL contains invalid characters, whitespace, or backslashes.",
    };
  }
  if (!value.startsWith("https://")) {
    return {
      valid: false,
      reason: "invalid_scheme",
      message: "Paymos checkout URL must use the lowercase https:// scheme.",
    };
  }
  if (value.includes("?") || value.includes("#")) {
    return {
      valid: false,
      reason: "query_or_fragment_not_allowed",
      message: "Paymos checkout URL must not contain query strings or URL fragments.",
    };
  }

  const afterScheme = value.slice("https://".length);
  const firstSlash = afterScheme.indexOf("/");
  if (firstSlash === -1) {
    return {
      valid: false,
      reason: "invalid_path",
      message: "Paymos checkout URL must include a canonical invoice path.",
    };
  }

  const rawAuthority = afterScheme.slice(0, firstSlash);
  const rawPath = afterScheme.slice(firstSlash);

  if (rawAuthority.includes("@")) {
    return {
      valid: false,
      reason: "credentials_not_allowed",
      message: "Paymos checkout URL must not contain userinfo credentials.",
    };
  }
  if (rawAuthority.includes(":")) {
    return {
      valid: false,
      reason: "port_not_allowed",
      message: "Paymos checkout URL must not include an explicit port.",
    };
  }
  if (rawAuthority.endsWith(".") || rawAuthority.startsWith(".") || rawAuthority.includes("..")) {
    return {
      valid: false,
      reason: "untrusted_host",
      message: "Paymos checkout URL host must not contain leading, trailing, or consecutive dots.",
    };
  }

  if (rawAuthority !== "checkout.paymos.io" && rawAuthority !== "pay.paymos.io") {
    return {
      valid: false,
      reason: "untrusted_host",
      message:
        'Paymos checkout URL host must be strictly "checkout.paymos.io" or "pay.paymos.io".',
    };
  }

  const expectedPrefix = rawAuthority === "checkout.paymos.io" ? "/invoice/" : "/i/";
  if (!rawPath.startsWith(expectedPrefix)) {
    return {
      valid: false,
      reason: "invalid_path",
      message: `Paymos checkout URL for ${rawAuthority} must use the ${expectedPrefix}{id} path format.`,
    };
  }

  const invoiceId = rawPath.slice(expectedPrefix.length);
  if (
    !INVOICE_ID_SEGMENT_RE.test(invoiceId) ||
    rawPath.includes("%") ||
    rawPath.includes("//")
  ) {
    return {
      valid: false,
      reason: "invalid_path",
      message:
        "Paymos checkout URL must end with a single valid invoice identifier without traversal, percent-encoding, or trailing slashes.",
    };
  }

  if (SECRET_PREFIX_RE.test(invoiceId)) {
    return {
      valid: false,
      reason: "secret_detected",
      message: "Paymos checkout URL must never contain secret credential material.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return {
      valid: false,
      reason: "invalid_path",
      message: "Paymos checkout URL could not be parsed as a valid URL.",
    };
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== rawAuthority ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== rawPath ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.href !== value
  ) {
    return {
      valid: false,
      reason: "invalid_path",
      message: "Paymos checkout URL failed canonical URL normalization checks.",
    };
  }

  return {
    valid: true,
    url: value,
    host: rawAuthority,
    invoiceId,
  };
}

/**
 * Type guard verifying a value is a canonical Paymos Hosted Checkout URL.
 */
export function isValidCheckoutUrl(value: unknown): value is string {
  return validateCheckoutUrl(value).valid;
}

/**
 * Validates and returns a canonical Paymos Hosted Checkout URL or throws {@link PaymosConfigurationError}.
 */
export function assertValidCheckoutUrl(value: unknown): string {
  const result = validateCheckoutUrl(value);
  if (!result.valid) {
    throw new PaymosConfigurationError(result.message);
  }
  return result.url;
}

export interface FormatPaymosAmountOptions {
  /**
   * Append the normalized uppercase currency code (e.g. `"47.00 USD"`, `"0.015000 XAUT"`).
   * Defaults to `false` (returns canonical decimal string `"47.00"`).
   */
  readonly includeCurrency?: boolean | undefined;
  /**
   * Behavior when input has more fractional digits than the currency supports:
   * - `"reject"` (default): throws {@link PaymosConfigurationError} to prevent silent rounding loss.
   * - `"truncate"`: truncates excess fractional digits without rounding up.
   */
  readonly excessDecimals?: "reject" | "truncate" | undefined;
}

function numberToExactDecimalString(value: number): string {
  if (!Number.isFinite(value) || value < 0) {
    throw new PaymosConfigurationError(
      "amount must be a finite non-negative number or decimal string.",
    );
  }
  if (value === 0) {
    return "0";
  }
  const str = String(value);
  const expIdx = str.search(/[eE]/);
  if (expIdx === -1) {
    return str;
  }
  const mantissa = str.slice(0, expIdx);
  const exponent = Number.parseInt(str.slice(expIdx + 1), 10);
  if (!Number.isSafeInteger(exponent)) {
    throw new PaymosConfigurationError(
      "amount must be a finite non-negative number or decimal string.",
    );
  }
  const dotIdx = mantissa.indexOf(".");
  const digits = dotIdx === -1 ? mantissa : mantissa.slice(0, dotIdx) + mantissa.slice(dotIdx + 1);
  const fracLen = dotIdx === -1 ? 0 : mantissa.length - dotIdx - 1;
  const pointPos = digits.length - fracLen + exponent;
  if (pointPos < -30 || pointPos > 40) {
    throw new PaymosConfigurationError(
      "amount must be a non-negative canonical decimal string (for example '47.00' or '0.015000').",
    );
  }

  if (pointPos <= 0) {
    return `0.${"0".repeat(-pointPos)}${digits}`;
  }
  if (pointPos >= digits.length) {
    return `${digits}${"0".repeat(pointPos - digits.length)}`;
  }
  return `${digits.slice(0, pointPos)}.${digits.slice(pointPos)}`;
}

/**
 * Formats a positive or zero decimal amount using exact string arithmetic respecting Paymos
 * currency precision:
 * - `0` decimals: `JPY`, `KRW`, `VND`, `CLP`
 * - `3` decimals: `BHD`, `KWD`
 * - `2` decimals: remaining 39 ISO 4217 fiats and all 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * - `6` decimals: gold-backed `XAUT`
 */
export function formatPaymosAmount(
  amount: string | number,
  currency: string,
  options: FormatPaymosAmountOptions = {},
): string {
  if (typeof currency !== "string" || currency.trim() === "") {
    throw new PaymosConfigurationError("currency must be a non-empty Paymos currency code.");
  }
  const normalizedCurrency = currency.trim().toUpperCase();
  const decimals = getPaymosCurrencyDecimals(normalizedCurrency);
  if (decimals === undefined || !isPaymosCurrency(normalizedCurrency)) {
    throw new PaymosConfigurationError(
      `Unsupported Paymos currency "${scrubControlChars(currency)}".`,
    );
  }

  let raw: string;
  if (typeof amount === "number") {
    raw = numberToExactDecimalString(amount);
  } else if (typeof amount === "string") {
    raw = amount.trim();
  } else {
    throw new PaymosConfigurationError("amount must be a decimal string or non-negative number.");
  }

  const match = STRICT_DECIMAL_RE.exec(raw);
  if (!match) {
    throw new PaymosConfigurationError(
      "amount must be a non-negative canonical decimal string (for example '47.00' or '0.015000').",
    );
  }

  const dotIdx = raw.indexOf(".");
  const integerPart = dotIdx === -1 ? raw : raw.slice(0, dotIdx);
  const fractionalPart = match[1] ?? "";
  const excessMode = options.excessDecimals ?? "reject";

  let formatted: string;
  if (decimals === 0) {
    if (fractionalPart.length > 0 && /[1-9]/.test(fractionalPart) && excessMode !== "truncate") {
      throw new PaymosConfigurationError(
        `Currency ${normalizedCurrency} supports 0 decimal places; got fractional digits.`,
      );
    }
    formatted = integerPart;
  } else {
    if (fractionalPart.length > decimals) {
      const overflow = fractionalPart.slice(decimals);
      if (/[1-9]/.test(overflow) && excessMode !== "truncate") {
        throw new PaymosConfigurationError(
          `Currency ${normalizedCurrency} supports at most ${decimals} decimal places.`,
        );
      }
      formatted = `${integerPart}.${fractionalPart.slice(0, decimals)}`;
    } else {
      formatted = `${integerPart}.${fractionalPart.padEnd(decimals, "0")}`;
    }
  }

  return options.includeCurrency ? `${formatted} ${normalizedCurrency}` : formatted;
}

export interface BuildCheckoutLinkPropsInput {
  /** Validated Paymos Hosted Checkout URL (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`). */
  readonly paymentUrl: string;
  /** Optional display amount used to build a descriptive default `aria-label`. */
  readonly amount?: string | number | undefined;
  /** Optional currency paired with `amount` for the default `aria-label`. */
  readonly currency?: PaymosCurrency | string | undefined;
  /** Custom accessible label overriding the generated `aria-label`. */
  readonly ariaLabel?: string | undefined;
  /** Open checkout in a new tab (`target="_blank"` + `rel="noopener noreferrer"`). Defaults to `true`. */
  readonly openInNewTab?: boolean | undefined;
}

export interface PaymosCheckoutLinkProps {
  readonly href: string;
  readonly target: "_blank" | "_self";
  readonly rel: string;
  readonly "aria-label": string;
  readonly "data-paymos-invoice-id": string;
}

/**
 * Builds hardened anchor attributes safe to spread onto a Qwik JSX `<a>` element:
 * ```tsx
 * <a {...buildCheckoutLinkProps({ paymentUrl: checkout.paymentUrl, amount: checkout.amount, currency: checkout.currency })}>
 *   Pay with crypto
 * </a>
 * ```
 */
export function buildCheckoutLinkProps(
  input: BuildCheckoutLinkPropsInput,
): PaymosCheckoutLinkProps {
  if (!input || typeof input !== "object") {
    throw new PaymosConfigurationError("buildCheckoutLinkProps() requires an options object.");
  }

  const validated = validateCheckoutUrl(input.paymentUrl);
  if (!validated.valid) {
    throw new PaymosConfigurationError(validated.message);
  }

  const openInNewTab = input.openInNewTab ?? true;
  const target: "_blank" | "_self" = openInNewTab ? "_blank" : "_self";
  const rel = openInNewTab ? "noopener noreferrer" : "noopener";

  let ariaLabel: string;
  if (typeof input.ariaLabel === "string" && input.ariaLabel.trim() !== "") {
    ariaLabel = scrubControlChars(input.ariaLabel);
  } else if (input.amount !== undefined && typeof input.currency === "string" && input.currency.trim() !== "") {
    const formatted = formatPaymosAmount(input.amount, input.currency, { includeCurrency: true });
    ariaLabel = `Pay ${formatted} with crypto via Paymos`;
  } else {
    ariaLabel = "Pay with crypto via Paymos";
  }

  return {
    href: validated.url,
    target,
    rel,
    "aria-label": ariaLabel,
    "data-paymos-invoice-id": validated.invoiceId,
  };
}

/**
 * Zero-runtime-dependency props interface for custom Qwik checkout button/link components.
 */
export interface PaymosCheckoutProps {
  readonly paymentUrl: string;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly label?: string | undefined;
  readonly ariaLabel?: string | undefined;
  readonly openInNewTab?: boolean | undefined;
  readonly class?: string | undefined;
  readonly disabled?: boolean | undefined;
}

/**
 * Resumability-safe public checkout DTO returned from Qwik City `routeLoader$` / `routeAction$`.
 * Strictly contains only public fields and validated Hosted Checkout URLs (zero API keys or secrets).
 */
export interface PaymosCheckoutSummary {
  readonly invoiceId: string;
  readonly paymentUrl: string;
  readonly status: string;
  readonly amount: string;
  readonly currency: string;
  readonly isTest: boolean;
  readonly expiresAt?: number | undefined;
}

export interface PaymosInvoiceSummarySource {
  readonly invoice_id: string;
  readonly payment_url: string;
  readonly status: string;
  readonly is_test: boolean;
  readonly order: {
    readonly amount: string;
    readonly currency: string;
  };
  readonly expires_at?: number | undefined;
}

/**
 * Extracts only browser-safe, Qwik-resumability-safe public checkout fields from a server
 * `PaymosInvoice` response while verifying `payment_url` against the strict checkout allowlist.
 */
export function toPaymosCheckoutSummary(
  invoice: PaymosInvoiceSummarySource,
): PaymosCheckoutSummary {
  if (!invoice || typeof invoice !== "object" || Array.isArray(invoice)) {
    throw new PaymosConfigurationError("toPaymosCheckoutSummary() requires an invoice object.");
  }
  if (!invoice.order || typeof invoice.order !== "object" || Array.isArray(invoice.order)) {
    throw new PaymosConfigurationError("Invoice is missing a valid order object.");
  }
  if (typeof invoice.order.amount !== "string" || invoice.order.amount.trim() === "") {
    throw new PaymosConfigurationError("Invoice order is missing a valid amount string.");
  }
  if (typeof invoice.order.currency !== "string" || invoice.order.currency.trim() === "") {
    throw new PaymosConfigurationError("Invoice order is missing a valid currency string.");
  }
  const paymentUrl = assertValidCheckoutUrl(invoice.payment_url);
  if (typeof invoice.invoice_id !== "string" || invoice.invoice_id.trim() === "") {
    throw new PaymosConfigurationError("Invoice is missing a valid invoice_id.");
  }
  const expiresAt =
    typeof invoice.expires_at === "number" &&
    Number.isSafeInteger(invoice.expires_at) &&
    invoice.expires_at >= 0
      ? invoice.expires_at
      : undefined;
  return {
    invoiceId: invoice.invoice_id,
    paymentUrl,
    status: String(invoice.status),
    amount: invoice.order.amount,
    currency: invoice.order.currency,
    isTest: Boolean(invoice.is_test),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };
}
