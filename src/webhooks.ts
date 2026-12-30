import {
  DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS,
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  isPaymosWebhookEventType,
} from "./catalog.js";
import { JsonNestingDepthError, UnsafeJsonKeyError, hasUnsafeOwnKeys, safeJsonParse } from "./json.js";
import {
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookError,
  buildWebhookProblemResponse,
  createProblemDetails,
  createProblemResponse,
  type PaymosProblemDetails,
  type PaymosWebhookErrorCode,
} from "./problem.js";
import {
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hexToBytes,
  hmacSha256Bytes,
  isStringOrBytes,
  toBytes,
} from "./signing.js";
import type {
  PaymosWebhookEvent,
  QwikCsrfGuardEventLike,
  QwikEnvEventLike,
  QwikEnvGetter,
  QwikPaymosCsrfGuardHandler,
  QwikPaymosWebhookHandler,
  QwikRequestEventLike,
} from "./types.js";
import { isWellFormedUtf8String, toAsciiLowerCase, utf8ByteLength } from "./utf8.js";

const MAX_ROTATION_SECRETS = 8;
const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;
const DEFAULT_IN_FLIGHT_TTL_MS = 300_000; // 5 minutes
const DEFAULT_PROCESSED_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_DEDUP_ENTRIES = 10_000;
const DUMMY_TIMING_HMAC_KEY = "paymos_dummy_constant_time_hmac_key_00";
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const MUTATING_HTTP_METHODS: ReadonlySet<string> = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export {
  DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS,
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
};

export type {
  PaymosWebhookEvent,
  QwikCsrfGuardEventLike,
  QwikEnvEventLike,
  QwikEnvGetter,
  QwikPaymosCsrfGuardHandler,
  QwikPaymosWebhookHandler,
  QwikRequestEventLike,
} from "./types.js";

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type PaymosWebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export type PaymosWebhookSecretInput = string | readonly string[] | null | undefined;

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
 * Fails closed on empty/oversized headers, whitespace around commas or `=`, extra `=`, unknown keys
 * outside `t`/`v1`, duplicate/leading-zero/non-integer `t=`, non-64-lowercase-hex `v1=`, or missing `v1=`.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const separator = rawPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    const key = rawPart.slice(0, separator);
    const value = rawPart.slice(separator + 1);
    if (key === "" || value === "" || value.includes("=") || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp <= 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

function normalizeSecrets(
  secret: PaymosWebhookSecretInput,
  previousSecret?: string | null | undefined,
): readonly string[] | null {
  const combined: unknown[] = [];

  if (typeof secret === "string") {
    if (secret.trim() === "") return null;
    combined.push(secret);
  } else if (Array.isArray(secret)) {
    if (secret.length === 0) return null;
    for (const item of secret) {
      if (typeof item !== "string" || item.trim() === "") return null;
      combined.push(item);
    }
  } else {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null) {
    if (typeof previousSecret !== "string") {
      return null;
    }
    if (previousSecret.trim() !== "") {
      combined.push(previousSecret);
    }
  }

  if (combined.length > MAX_ROTATION_SECRETS) {
    return null;
  }

  const unique: string[] = [];
  const seen = new Set<string>();
  for (const item of combined) {
    const s = item as string;
    if (!seen.has(s)) {
      seen.add(s);
      unique.push(s);
    }
  }
  return unique.length > 0 ? unique : null;
}

function inferExpectedIsTestFromWebhookSecret(secret: string | null | undefined): boolean | null {
  if (typeof secret !== "string") {
    return null;
  }
  const trimmed = secret.trim();
  if (trimmed.startsWith("whsec_live_")) {
    return false;
  }
  if (trimmed.startsWith("whsec_test_")) {
    return true;
  }
  return null;
}

function getRawBodyByteLength(rawBody: string | Uint8Array): number {
  return typeof rawBody === "string" ? utf8ByteLength(rawBody) : rawBody.byteLength;
}

function isJsonContentType(headerValue: string | null): boolean {
  if (typeof headerValue !== "string" || headerValue.trim() === "") {
    return false;
  }
  // Reject comma-joined duplicate Content-Type headers.
  if (headerValue.includes(",")) {
    return false;
  }
  const parts = headerValue.split(";");
  const essence = toAsciiLowerCase(parts[0]!.trim());
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i]!.trim();
    if (param === "") {
      continue;
    }
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) {
      return false;
    }
    const rawName = param.slice(0, eqIdx).trim();
    const rawVal = param.slice(eqIdx + 1).trim();
    if (!RFC7230_TOKEN_RE.test(rawName) || rawVal === "") {
      return false;
    }
    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) {
        return false;
      }
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || /[\u0000-\u001f\u007f]/.test(unquoted)) {
        return false;
      }
    } else if (!RFC7230_TOKEN_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") {
        return false;
      }
    }
  }

  return true;
}

type HeaderResolution =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: "missing_signature" | "malformed_header" };

function resolveCanonicalSignatureHeader(input: {
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: PaymosWebhookHeadersInput | null | undefined;
}): HeaderResolution {
  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: input.signatureHeader };
  }

  const { headers } = input;
  if (headers === undefined || headers === null) {
    return { ok: false, reason: "missing_signature" };
  }

  if (headers instanceof Headers) {
    const val = headers.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
    if (val === null || val.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: val };
  }

  if (typeof headers !== "object" || Array.isArray(headers)) {
    return { ok: false, reason: "malformed_header" };
  }

  const targetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
  let foundValue: string | readonly string[] | undefined;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return { ok: false, reason: "malformed_header" };
      }
      foundValue = headers[key];
    }
  }

  if (foundValue === undefined) {
    return { ok: false, reason: "missing_signature" };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) return { ok: false, reason: "missing_signature" };
    if (foundValue.length > 1) return { ok: false, reason: "malformed_header" };
    const single = foundValue[0];
    if (typeof single !== "string" || single.trim() === "") {
      return { ok: false, reason: "missing_signature" };
    }
    return { ok: true, value: single };
  }
  if (typeof foundValue !== "string" || foundValue.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }
  return { ok: true, value: foundValue };
}

export interface SignPaymosWebhookInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export interface SignedPaymosWebhookResult {
  readonly timestamp: number;
  readonly signature: string;
  readonly previousSignature?: string | undefined;
  readonly header: string;
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}` via Web Crypto.
 */
export async function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): Promise<string> {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0) {
    throw new TypeError("Webhook timestamp must be a positive integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }

  const payload = concatBytes(toBytes(`${timestamp}.`), toBytes(rawBody));
  const digest = await hmacSha256Bytes(secret, payload);
  return bytesToHex(digest);
}

/**
 * Signs a Paymos webhook payload and builds the `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 */
export async function signPaymosWebhook(
  input: SignPaymosWebhookInput,
): Promise<SignedPaymosWebhookResult> {
  const signature = await signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let previousSignature: string | undefined;

  if (input.previousSecret !== undefined && input.previousSecret.trim() !== "") {
    previousSignature = await signPaymosWebhookPayload(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${previousSignature}`);
  }

  return previousSignature !== undefined
    ? { timestamp: input.timestamp, signature, previousSignature, header: parts.join(",") }
    : { timestamp: input.timestamp, signature, header: parts.join(",") };
}

export async function buildPaymosWebhookSignatureHeader(
  input: SignPaymosWebhookInput,
): Promise<string> {
  const signed = await signPaymosWebhook(input);
  return signed.header;
}

export interface VerifyPaymosWebhookSignatureInput {
  /** Primary `whsec_*` signing secret, or an array of up to 8 active secrets. */
  readonly secret: PaymosWebhookSecretInput;
  /** Optional previous signing secret for zero-downtime secret rotation. */
  readonly previousSecret?: string | null | undefined;
  /** Raw `X-Webhook-Signature` header value. Optional when `headers` is supplied. */
  readonly signatureHeader?: string | null | undefined;
  /** Request `Headers` or header map; reads strictly `X-Webhook-Signature`. */
  readonly headers?: PaymosWebhookHeadersInput | null | undefined;
  /** Exact raw request body (`string` or `Uint8Array`). */
  readonly rawBody: string | Uint8Array;
  /** Reference Unix timestamp in seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  readonly nowSeconds?: number | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Maximum raw body size in bytes. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
}

export type PaymosWebhookVerificationFailureReason =
  | "empty_secret"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type PaymosWebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedSignature: string;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: PaymosWebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`)
 * fail-closed using Web Crypto `crypto.subtle` HMAC-SHA256 and a constant-time byte XOR loop
 * across EVERY `(secret, v1)` pair with zero early exit.
 */
export async function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): Promise<PaymosWebhookVerificationResult> {
  if (!isStringOrBytes(input.rawBody)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "maxBodyBytes must be a positive safe integer.",
    };
  }

  if (getRawBodyByteLength(input.rawBody) > maxBodyBytes) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook rawBody exceeds the maximum allowed size (${maxBodyBytes} bytes).`,
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive integer.",
    };
  }

  const headerResolution = resolveCanonicalSignatureHeader(input);
  if (!headerResolution.ok) {
    return {
      valid: false,
      reason: headerResolution.reason,
      message:
        headerResolution.reason === "missing_signature"
          ? `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`
          : `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(headerResolution.value);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const payload = concatBytes(toBytes(`${parsed.timestamp}.`), toBytes(input.rawBody));
  const candidateBuffers: (Uint8Array | null)[] = parsed.signatures.map((hex) =>
    hex.length === 64 ? hexToBytes(hex) : null,
  );

  // Check secret configuration AFTER request-shape & replay-window validation.
  // When unconfigured, perform dummy HMAC + XOR loop so timing is indistinguishable from mismatch.
  const secrets = normalizeSecrets(input.secret, input.previousSecret);
  if (!secrets) {
    const dummyMac = await hmacSha256Bytes(DUMMY_TIMING_HMAC_KEY, payload);
    for (const candidateBytes of candidateBuffers) {
      if (candidateBytes && candidateBytes.byteLength === 32) {
        constantTimeEqual(dummyMac, candidateBytes);
      }
    }
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  let matchedIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSignature = "";

  // Evaluate EVERY (secret, candidate) pair via Web Crypto HMAC-SHA256 + full byte XOR comparison
  // with zero early exit to avoid secret-index or signature-index timing leaks.
  for (let secretIndex = 0; secretIndex < secrets.length; secretIndex += 1) {
    const expectedMac = await hmacSha256Bytes(secrets[secretIndex]!, payload);
    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBytes = candidateBuffers[sigIndex];
      if (!candidateBytes || candidateBytes.byteLength !== 32) {
        continue;
      }
      const isMatch = constantTimeEqual(expectedMac, candidateBytes);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
        matchedSignature = parsed.signatures[sigIndex]!;
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

export type PaymosWebhookParseFailureReason =
  | "invalid_body"
  | "payload_too_large"
  | "invalid_utf8"
  | "invalid_json"
  | "unsafe_json_payload"
  | "validation_error";

export type PaymosWebhookParseResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly event: PaymosWebhookEvent<TData>;
    }
  | {
      readonly ok: false;
      readonly reason: PaymosWebhookParseFailureReason;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
    };

export interface ParsePaymosWebhookOptions {
  readonly maxBodyBytes?: number | undefined;
  /** When `true`, rejects unknown `event_type` strings outside the 18 canonical Paymos events. Defaults to `false` (forward-compatible). */
  readonly strictEventType?: boolean | undefined;
}

function mapSignatureReasonToErrorCode(
  reason: PaymosWebhookVerificationFailureReason,
): PaymosWebhookErrorCode {
  switch (reason) {
    case "missing_signature":
      return "missing_signature";
    case "malformed_header":
      return "malformed_header";
    case "timestamp_skew":
      return "timestamp_skew";
    case "payload_too_large":
      return "payload_too_large";
    case "empty_secret":
    case "invalid_tolerance":
    case "invalid_timestamp":
    case "invalid_body":
    case "signature_mismatch":
      return "invalid_signature";
  }
}

function mapParseReasonToErrorCode(reason: PaymosWebhookParseFailureReason): PaymosWebhookErrorCode {
  switch (reason) {
    case "payload_too_large":
      return "payload_too_large";
    case "invalid_utf8":
      return "invalid_utf8";
    case "invalid_json":
      return "invalid_json";
    case "unsafe_json_payload":
      return "unsafe_json_payload";
    case "invalid_body":
    case "validation_error":
      return "validation_error";
  }
}

/**
 * Decodes raw UTF-8 bytes, parses JSON with nesting-depth and prototype-pollution guards,
 * and validates the canonical Paymos webhook envelope (`event_id`, `event_type`, `version`,
 * `occurred_at`, `data`).
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options: ParsePaymosWebhookOptions = {},
): PaymosWebhookParseResult<TData> {
  const fail = (
    reason: PaymosWebhookParseFailureReason,
  ): Extract<PaymosWebhookParseResult<TData>, { ok: false }> => {
    const code = mapParseReasonToErrorCode(reason);
    const error = new PaymosWebhookError(code);
    return {
      ok: false,
      reason,
      error,
      problem: error.toProblemDetails(),
    };
  };

  if (!isStringOrBytes(rawBody)) {
    return fail("invalid_body");
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return fail("invalid_body");
  }

  if (getRawBodyByteLength(rawBody) > maxBodyBytes) {
    return fail("payload_too_large");
  }

  let jsonText: string;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      return fail("invalid_utf8");
    }
    jsonText = rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(rawBody);
    } catch {
      return fail("invalid_utf8");
    }
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (parseErr) {
    if (parseErr instanceof UnsafeJsonKeyError) {
      return fail("unsafe_json_payload");
    }
    if (parseErr instanceof JsonNestingDepthError) {
      return fail("invalid_json");
    }
    return fail("invalid_json");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return fail("validation_error");
  }
  if (hasUnsafeOwnKeys(parsed)) {
    return fail("unsafe_json_payload");
  }

  const rec = parsed as Record<string, unknown>;
  if (typeof rec.event_id !== "string" || rec.event_id.trim() === "") {
    return fail("validation_error");
  }
  if (typeof rec.event_type !== "string" || rec.event_type.trim() === "") {
    return fail("validation_error");
  }
  if (options.strictEventType && !isPaymosWebhookEventType(rec.event_type)) {
    return fail("validation_error");
  }
  if (typeof rec.version !== "number" || !Number.isSafeInteger(rec.version) || rec.version < 1) {
    return fail("validation_error");
  }
  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at < 0
  ) {
    return fail("validation_error");
  }
  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return fail("validation_error");
  }

  return {
    ok: true,
    event: rec as unknown as PaymosWebhookEvent<TData>,
  };
}

export interface VerifyAndParsePaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
}

export type VerifyAndParsePaymosWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
    }
  | {
      readonly ok: false;
      readonly stage: "signature";
      readonly reason: PaymosWebhookVerificationFailureReason;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: false }>;
    }
  | {
      readonly ok: false;
      readonly stage: "validation";
      readonly reason: PaymosWebhookParseFailureReason;
      readonly error: PaymosWebhookError;
      readonly problem: PaymosProblemDetails;
      readonly verification: Extract<PaymosWebhookVerificationResult, { valid: true }>;
    };

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over raw bytes first, then decodes UTF-8,
 * parses JSON safely, and validates the Paymos webhook envelope in one fail-closed call.
 */
export async function verifyAndParsePaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyAndParsePaymosWebhookInput,
): Promise<VerifyAndParsePaymosWebhookResult<TData>> {
  const verification = await verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    const code = mapSignatureReasonToErrorCode(verification.reason);
    const error = new PaymosWebhookError(code);
    return {
      ok: false,
      stage: "signature",
      reason: verification.reason,
      error,
      problem: error.toProblemDetails(),
      verification,
    };
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });

  if (!parsed.ok) {
    return {
      ok: false,
      stage: "validation",
      reason: parsed.reason,
      error: parsed.error,
      problem: parsed.problem,
      verification,
    };
  }

  return {
    ok: true,
    verification,
    event: parsed.event,
  };
}

// ---------------------------------------------------------------------------
// Bounded Race-Safe Webhook Deduplication Store (keyed on signed event_id)
// ---------------------------------------------------------------------------

export type PaymosWebhookDedupStartResult =
  | "acquired"
  | "in_flight"
  | "processed"
  | "overloaded";

export interface PaymosWebhookDedupStore {
  tryStart(
    eventId: string,
  ): PaymosWebhookDedupStartResult | Promise<PaymosWebhookDedupStartResult>;
  markProcessed(eventId: string): void | Promise<void>;
  release(eventId: string): void | Promise<void>;
}

export interface InMemoryWebhookDedupStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly ttlMs?: number | undefined;
  readonly inFlightTtlMs?: number | undefined;
  readonly clock?: (() => number) | undefined;
}

/**
 * Bounded, race-safe, retry-safe in-memory webhook deduplication store keyed on verified `event_id`.
 * Evicts expired entries first, then oldest completed entries before returning `"overloaded"` —
 * active in-flight locks are NEVER evicted, and `release(eventId)` unlocks retries on handler failure.
 */
export class InMemoryWebhookDedupStore implements PaymosWebhookDedupStore {
  readonly #inFlight = new Map<string, number>();
  readonly #processed = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;

  constructor(options: InMemoryWebhookDedupStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new PaymosConfigurationError("InMemoryWebhookDedupStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new PaymosConfigurationError("InMemoryWebhookDedupStore clock must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
    this.#ttlMs = options.ttlMs ?? DEFAULT_PROCESSED_TTL_MS;
    this.#inFlightTtlMs = options.inFlightTtlMs ?? DEFAULT_IN_FLIGHT_TTL_MS;
    this.#clock = options.clock ?? Date.now;

    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new PaymosConfigurationError("maxEntries must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new PaymosConfigurationError("ttlMs must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new PaymosConfigurationError("inFlightTtlMs must be a positive integer.");
    }
  }

  #pruneMapHead(map: Map<string, number>, nowMs: number): void {
    for (const [id, expiresAtMs] of map) {
      if (expiresAtMs <= nowMs) {
        map.delete(id);
      } else {
        break;
      }
    }
  }

  #pruneExpired(nowMs: number): void {
    this.#pruneMapHead(this.#inFlight, nowMs);
    this.#pruneMapHead(this.#processed, nowMs);
  }

  #evictCompletedToMakeRoom(): void {
    while (
      this.#inFlight.size + this.#processed.size >= this.#maxEntries &&
      this.#processed.size > 0
    ) {
      const oldestKey = this.#processed.keys().next().value;
      if (oldestKey === undefined) break;
      this.#processed.delete(oldestKey);
    }
  }

  tryStart(eventId: string): PaymosWebhookDedupStartResult {
    const nowMs = this.#clock();
    this.#pruneExpired(nowMs);

    if (this.#processed.has(eventId)) return "processed";
    if (this.#inFlight.has(eventId)) return "in_flight";

    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      return "overloaded";
    }

    this.#inFlight.set(eventId, nowMs + this.#inFlightTtlMs);
    return "acquired";
  }

  markProcessed(eventId: string): void {
    const nowMs = this.#clock();
    this.#inFlight.delete(eventId);
    this.#pruneExpired(nowMs);
    this.#processed.delete(eventId);
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size < this.#maxEntries) {
      this.#processed.set(eventId, nowMs + this.#ttlMs);
    }
  }

  release(eventId: string): void {
    this.#inFlight.delete(eventId);
  }

  clear(): void {
    this.#inFlight.clear();
    this.#processed.clear();
  }

  get size(): number {
    return this.#inFlight.size + this.#processed.size;
  }

  get inFlightCount(): number {
    return this.#inFlight.size;
  }

  get processedCount(): number {
    return this.#processed.size;
  }
}

// ---------------------------------------------------------------------------
// Qwik City Webhook Handler (`onPost: RequestHandler`) + Web Fetch Core
// ---------------------------------------------------------------------------

class PayloadTooLargeError extends Error {
  constructor() {
    super("Webhook payload exceeds the maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

class BodyReadTimeoutError extends Error {
  constructor() {
    super("Timed out while reading webhook request body.");
    this.name = "BodyReadTimeoutError";
  }
}

class BodyReadAbortedError extends Error {
  constructor() {
    super("Webhook request body read was aborted.");
    this.name = "BodyReadAbortedError";
  }
}

async function cancelRequestBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

async function readBoundedRawBytes(
  request: Request,
  maxBodyBytes: number,
  bodyReadTimeoutMs: number,
): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelRequestBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.signal?.aborted) {
    await cancelRequestBodySafely(request);
    throw new BodyReadAbortedError();
  }

  let timeoutId: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  let aborted = false;

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    let activeReject: ((err: Error) => void) | null = null;

    const failActive = (err: Error): void => {
      const reject = activeReject;
      activeReject = null;
      reject?.(err);
    };

    const onAbort = (): void => {
      aborted = true;
      void reader.cancel(request.signal?.reason).catch(() => undefined);
      failActive(new BodyReadAbortedError());
    };

    request.signal?.addEventListener("abort", onAbort, { once: true });

    timeoutId = setTimeout(() => {
      timedOut = true;
      void reader.cancel().catch(() => undefined);
      failActive(new BodyReadTimeoutError());
    }, bodyReadTimeoutMs);

    const readNextChunk = (): ReturnType<typeof reader.read> => {
      if (timedOut) {
        return Promise.reject(new BodyReadTimeoutError());
      }
      if (aborted || request.signal?.aborted) {
        return Promise.reject(new BodyReadAbortedError());
      }
      return new Promise((resolve, reject) => {
        activeReject = reject;
        reader.read().then(
          (result) => {
            if (activeReject === reject) {
              activeReject = null;
            }
            if (timedOut) {
              reject(new BodyReadTimeoutError());
              return;
            }
            if (aborted || request.signal?.aborted) {
              reject(new BodyReadAbortedError());
              return;
            }
            resolve(result);
          },
          (err: unknown) => {
            if (activeReject === reject) {
              activeReject = null;
            }
            if (timedOut) {
              reject(new BodyReadTimeoutError());
              return;
            }
            if (aborted || request.signal?.aborted) {
              reject(new BodyReadAbortedError());
              return;
            }
            reject(err instanceof Error ? err : new BodyReadAbortedError());
          },
        );
      });
    };

    try {
      while (true) {
        const { done, value } = await readNextChunk();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } catch (readErr) {
      if (timedOut || readErr instanceof BodyReadTimeoutError) {
        await reader.cancel().catch(() => undefined);
        throw new BodyReadTimeoutError();
      }
      if (aborted || readErr instanceof BodyReadAbortedError) {
        await reader.cancel().catch(() => undefined);
        throw new BodyReadAbortedError();
      }
      throw readErr;
    } finally {
      activeReject = null;
      if (timeoutId !== undefined) clearTimeout(timeoutId);
      request.signal?.removeEventListener("abort", onAbort);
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
    return combined;
  }

  let settled = false;
  return new Promise<Uint8Array>((resolve, reject) => {
    const cleanup = (): void => {
      if (timeoutId !== undefined) clearTimeout(timeoutId);
      request.signal?.removeEventListener("abort", onAbort);
    };

    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      aborted = true;
      cleanup();
      reject(new BodyReadAbortedError());
    };

    request.signal?.addEventListener("abort", onAbort, { once: true });

    timeoutId = setTimeout(() => {
      if (settled) return;
      settled = true;
      timedOut = true;
      cleanup();
      reject(new BodyReadTimeoutError());
    }, bodyReadTimeoutMs);

    request.arrayBuffer().then(
      (arrayBuf) => {
        if (settled) return;
        settled = true;
        cleanup();
        const buffer = new Uint8Array(arrayBuf);
        if (buffer.byteLength > maxBodyBytes) {
          reject(new PayloadTooLargeError());
          return;
        }
        resolve(buffer);
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (timedOut) {
          reject(new BodyReadTimeoutError());
          return;
        }
        if (aborted || request.signal?.aborted) {
          reject(new BodyReadAbortedError());
          return;
        }
        reject(err instanceof Error ? err : new BodyReadAbortedError());
      },
    );
  });
}

/**
 * Reads `PAYMOS_WEBHOOK_SECRET` and optional `PAYMOS_WEBHOOK_PREVIOUS_SECRET` from a Qwik City
 * `RequestEvent` or `EnvGetter`.
 */
export function getPaymosWebhookSecretsFromEnv(
  evOrEnv: QwikEnvEventLike | QwikEnvGetter,
  options?: {
    readonly secretEnvVar?: string | undefined;
    readonly previousSecretEnvVar?: string | undefined;
  },
): { readonly secret: string | undefined; readonly previousSecret: string | undefined } {
  const env =
    evOrEnv && typeof evOrEnv === "object" && "env" in evOrEnv && evOrEnv.env
      ? evOrEnv.env
      : (evOrEnv as QwikEnvGetter | undefined);
  if (!env || typeof env.get !== "function") {
    return { secret: undefined, previousSecret: undefined };
  }
  const secretKey = options?.secretEnvVar ?? "PAYMOS_WEBHOOK_SECRET";
  const prevKey = options?.previousSecretEnvVar ?? "PAYMOS_WEBHOOK_PREVIOUS_SECRET";
  const secret = env.get(secretKey)?.trim() || undefined;
  const previousSecret = env.get(prevKey)?.trim() || undefined;
  return { secret, previousSecret };
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly matchedSecretIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookHandlerContext {
  readonly request: Request;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
  readonly env?: QwikEnvGetter | undefined;
}

export type PaymosWebhookSecretResolver =
  | PaymosWebhookSecretInput
  | ((
      request: Request,
      env?: QwikEnvGetter,
    ) => PaymosWebhookSecretInput | Promise<PaymosWebhookSecretInput>);

export interface CreatePaymosWebhookHandlerOptions<TData = Record<string, unknown>> {
  /**
   * Primary `whsec_*` secret, rotation array, or resolver function.
   * When omitted, reads `PAYMOS_WEBHOOK_SECRET` (and optional `PAYMOS_WEBHOOK_PREVIOUS_SECRET`)
   * from Qwik City `ev.env.get(...)`.
   */
  readonly secret?: PaymosWebhookSecretResolver | undefined;
  /** Optional previous `whsec_*` secret for dual-secret rotation alongside `secret`. */
  readonly previousSecret?: string | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Maximum raw request body size in bytes before returning HTTP `413`. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
  /** Timeout in milliseconds while streaming the request body before returning HTTP `408`. Defaults to `15000`. */
  readonly bodyReadTimeoutMs?: number | undefined;
  /** Require a JSON `Content-Type` header (`application/json` or `application/*+json`). Defaults to `true`. */
  readonly requireJsonContentType?: boolean | undefined;
  /** When `true`, rejects unknown `event_type` values outside the 18 canonical Paymos events. Defaults to `false`. */
  readonly strictEventType?: boolean | undefined;
  /** Optional deterministic clock returning Unix seconds (or fixed number) for tests. */
  readonly nowSeconds?: number | (() => number) | undefined;
  /**
   * Event deduplication store keyed on verified `event.event_id`.
   * Defaults to a bounded `InMemoryWebhookDedupStore`. Pass `false` to disable deduplication.
   */
  readonly dedupStore?: PaymosWebhookDedupStore | false | undefined;
  /**
   * Invoked ONLY after raw-body HMAC verification, strict UTF-8 & prototype-safe JSON parsing,
   * envelope validation, and deduplication succeed.
   */
  readonly onEvent: (
    event: PaymosWebhookEvent<TData>,
    context: PaymosWebhookHandlerContext,
  ) => Response | void | Promise<Response | void>;
  /**
   * Optional server-side observability hook invoked when `onEvent` or `dedupStore` throws.
   * Never affects the client-safe RFC 9457 error response sent to the caller.
   */
  readonly onHandlerError?: ((error: unknown, event: PaymosWebhookEvent<TData>) => void) | undefined;
}

/**
 * Creates a standards-based Web Fetch handler `(request: Request, env?: QwikEnvGetter) => Promise<Response>`
 * for Paymos webhooks. Used internally by {@link createPaymosWebhookHandler}.
 */
export function createPaymosWebWebhookHandler<TData = Record<string, unknown>>(
  options: CreatePaymosWebhookHandlerOptions<TData>,
): (request: Request, env?: QwikEnvGetter) => Promise<Response> {
  if (!options || typeof options !== "object" || typeof options.onEvent !== "function") {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() requires an onEvent(event, context) callback.",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const bodyReadTimeoutMs = options.bodyReadTimeoutMs ?? DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS;
  if (!Number.isSafeInteger(bodyReadTimeoutMs) || bodyReadTimeoutMs < 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() bodyReadTimeoutMs must be a positive integer.",
    );
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `createPaymosWebhookHandler() toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const requireJsonContentType = options.requireJsonContentType ?? true;
  const dedupStore: PaymosWebhookDedupStore | null =
    options.dedupStore === false
      ? null
      : (options.dedupStore ?? new InMemoryWebhookDedupStore());

  return async (request: Request, env?: QwikEnvGetter): Promise<Response> => {
    // 1. Enforce POST-only before touching headers, body, or secrets.
    if (request.method.toUpperCase() !== "POST") {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("method_not_allowed", {
        extraHeaders: { allow: "POST" },
      });
    }

    // 2. Enforce JSON Content-Type (415 Unsupported Media Type) by default.
    if (requireJsonContentType && !isJsonContentType(request.headers.get("content-type"))) {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("unsupported_media_type");
    }

    // 3. Reject empty, malformed, or oversized declared Content-Length before reading body.
    const declaredLength = request.headers.get("content-length");
    if (declaredLength !== null) {
      const trimmedLen = declaredLength.trim();
      if (trimmedLen === "" || !/^\d+$/.test(trimmedLen)) {
        await cancelRequestBodySafely(request);
        return buildWebhookProblemResponse("validation_error");
      }
      if (Number(trimmedLen) > maxBodyBytes) {
        await cancelRequestBodySafely(request);
        return buildWebhookProblemResponse("payload_too_large");
      }
    }

    // 4. Validate X-Webhook-Signature presence, syntax, and replay window before reading body
    //    or resolving secrets (eliminates secret-presence oracles).
    const signatureHeader = request.headers.get(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
    if (!signatureHeader || signatureHeader.trim() === "") {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("missing_signature");
    }

    const parsedHeader = parsePaymosWebhookSignatureHeader(signatureHeader);
    if (!parsedHeader) {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("malformed_header");
    }

    let nowSeconds: number;
    if (typeof options.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds();
      } catch {
        await cancelRequestBodySafely(request);
        return buildWebhookProblemResponse("invalid_signature");
      }
    } else {
      nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    }

    if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("invalid_signature");
    }

    if (Math.abs(nowSeconds - parsedHeader.timestamp) > toleranceSeconds) {
      await cancelRequestBodySafely(request);
      return buildWebhookProblemResponse("timestamp_skew");
    }

    // 5. Read bounded raw bytes via streaming reader with timeout & abort protection.
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes, bodyReadTimeoutMs);
    } catch (readErr) {
      if (readErr instanceof PayloadTooLargeError) {
        return buildWebhookProblemResponse("payload_too_large");
      }
      if (readErr instanceof BodyReadTimeoutError) {
        return buildWebhookProblemResponse("request_timeout");
      }
      return buildWebhookProblemResponse("request_aborted");
    }

    // 6. Resolve signing secret(s) AFTER cheap request-shape & replay checks.
    let resolvedSecret: PaymosWebhookSecretInput;
    let resolvedPreviousSecret: string | undefined = options.previousSecret;
    try {
      if (options.secret === undefined) {
        const fromEnv = env ? getPaymosWebhookSecretsFromEnv(env) : { secret: undefined, previousSecret: undefined };
        resolvedSecret = fromEnv.secret;
        if (resolvedPreviousSecret === undefined) {
          resolvedPreviousSecret = fromEnv.previousSecret;
        }
      } else if (typeof options.secret === "function") {
        resolvedSecret = await options.secret(request, env);
      } else {
        resolvedSecret = options.secret;
      }
    } catch {
      resolvedSecret = undefined;
    }

    // 7. Constant-time Web Crypto HMAC verification + strict UTF-8/JSON/envelope validation.
    const normalizedSecrets = normalizeSecrets(resolvedSecret, resolvedPreviousSecret);
    let verified: VerifyAndParsePaymosWebhookResult<TData>;
    try {
      verified = await verifyAndParsePaymosWebhook<TData>({
        secret: normalizedSecrets ?? resolvedSecret,
        previousSecret: normalizedSecrets ? undefined : resolvedPreviousSecret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
        maxBodyBytes,
        strictEventType: options.strictEventType,
      });
    } catch {
      return buildWebhookProblemResponse("webhook_handler_error");
    }

    if (!verified.ok) {
      return createProblemResponse(verified.problem);
    }

    const { event, verification } = verified;

    // 7b. Enforce explicit signing-secret prefix (`whsec_live_` / `whsec_test_`) vs strict boolean
    //     `data.is_test` strictly BEFORE deduplication acquisition and downstream dispatch.
    const matchedSecret = normalizedSecrets?.[verification.matchedSecretIndex];
    const expectedIsTest = inferExpectedIsTestFromWebhookSecret(matchedSecret);
    if (expectedIsTest !== null) {
      const dataObj = event.data as Record<string, unknown>;
      if (
        !Object.prototype.hasOwnProperty.call(dataObj, "is_test") ||
        typeof dataObj.is_test !== "boolean" ||
        dataObj.is_test !== expectedIsTest
      ) {
        return buildWebhookProblemResponse("environment_mismatch");
      }
    }

    // 8. Deduplicate on signed event.event_id (never unsigned headers).
    let claimed = false;
    if (dedupStore) {
      let startState: PaymosWebhookDedupStartResult;
      try {
        startState = await dedupStore.tryStart(event.event_id);
      } catch (storeErr) {
        try {
          options.onHandlerError?.(storeErr, event);
        } catch {
          // Ignore observer errors.
        }
        return buildWebhookProblemResponse("webhook_handler_error");
      }

      if (startState === "processed") {
        return new Response(JSON.stringify({ received: true, duplicate: true }), {
          status: 200,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "x-content-type-options": "nosniff",
            "cache-control": "no-store",
          },
        });
      }
      if (startState === "in_flight") {
        return buildWebhookProblemResponse("event_in_flight", {
          extraHeaders: { "retry-after": "5" },
        });
      }
      if (startState === "overloaded") {
        return buildWebhookProblemResponse("webhook_overloaded", {
          extraHeaders: { "retry-after": "5" },
        });
      }
      if (startState !== "acquired") {
        try {
          options.onHandlerError?.(
            new PaymosError("Webhook dedup store returned an unexpected tryStart() state."),
            event,
          );
        } catch {
          // Ignore observer errors.
        }
        return buildWebhookProblemResponse("webhook_handler_error");
      }
      claimed = true;
    }

    // 9. Invoke merchant handler with strict release-on-failure / release-on-non-2xx semantics.
    const context: PaymosWebhookHandlerContext = {
      request,
      rawBytes,
      env,
      verification: {
        timestamp: verification.timestamp,
        matchedSignature: verification.matchedSignature,
        matchedIndex: verification.matchedIndex,
        matchedSecretIndex: verification.matchedSecretIndex,
        signatureCount: verification.signatureCount,
        skewSeconds: verification.skewSeconds,
      },
    };

    let handlerResponse: Response | void;
    try {
      handlerResponse = await options.onEvent(event, context);
    } catch (handlerErr) {
      if (dedupStore && claimed) {
        await Promise.resolve(dedupStore.release(event.event_id)).catch(() => undefined);
      }
      try {
        options.onHandlerError?.(handlerErr, event);
      } catch {
        // Ignore observer errors.
      }
      return buildWebhookProblemResponse("webhook_handler_error");
    }

    if (
      handlerResponse instanceof Response &&
      (handlerResponse.status < 200 || handlerResponse.status >= 300)
    ) {
      if (dedupStore && claimed) {
        await Promise.resolve(dedupStore.release(event.event_id)).catch(() => undefined);
      }
      return handlerResponse;
    }

    if (dedupStore && claimed) {
      try {
        await dedupStore.markProcessed(event.event_id);
      } catch (markErr) {
        try {
          options.onHandlerError?.(markErr, event);
        } catch {
          // Ignore observer errors.
        }
      }
    }

    if (handlerResponse instanceof Response) {
      return handlerResponse;
    }

    return new Response(JSON.stringify({ received: true }), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      },
    });
  };
}

function sendResponseWithoutHeaderCollisions(
  ev: QwikRequestEventLike,
  response: Response,
): void {
  // Qwik City's `ev.send(response)` appends headers onto `ev.headers`; delete colliding keys
  // (other than `set-cookie`) first so upstream middleware headers never duplicate
  // `Content-Type`, `Cache-Control`, or `X-Content-Type-Options`.
  if (ev.headers) {
    response.headers.forEach((_value, key) => {
      if (toAsciiLowerCase(key) !== "set-cookie") {
        ev.headers!.delete(key);
      }
    });
  }
  ev.send(response);
}

function normalizeRoutePathname(pathname: string): string {
  if (
    typeof pathname !== "string" ||
    !pathname.startsWith("/") ||
    /[\u0000-\u001f\u007f\s?#\\]/.test(pathname) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(pathname)
  ) {
    throw new PaymosConfigurationError(
      'webhookPaths entries must be canonical absolute pathnames starting with "/" without query, fragment, whitespace, or traversal segments.',
    );
  }
  if (pathname.length > 1 && pathname.endsWith("/")) {
    return pathname.replace(/\/+$/, "") || "/";
  }
  return pathname;
}

function isOriginAllowed(
  inputOrigin: string | null,
  serverOrigin: string,
  laxProto: boolean,
): boolean {
  if (!inputOrigin) {
    return false;
  }
  if (inputOrigin === serverOrigin) {
    return true;
  }
  if (!laxProto) {
    return false;
  }
  try {
    const parsedInput = new URL(inputOrigin);
    const parsedServer = new URL(serverOrigin);
    const validScheme = (p: string) => p === "http:" || p === "https:";
    return (
      validScheme(parsedInput.protocol) &&
      validScheme(parsedServer.protocol) &&
      parsedInput.host === parsedServer.host
    );
  } catch {
    return false;
  }
}

export interface CreatePaymosCsrfGuardOptions {
  /**
   * Canonical Qwik City route pathnames (for example `["/api/paymos/webhook"]`) exempt from
   * browser `Origin` CSRF checks because they authenticate requests with Paymos HMAC-SHA256
   * `X-Webhook-Signature` verification.
   */
  readonly webhookPaths: readonly string[];
  /**
   * Match Qwik City's `checkOrigin: "lax-proto"` behavior behind SSL-terminating reverse proxies
   * (compares `host` across `http:`/`https:`). Defaults to `false` (strict exact origin match).
   */
  readonly laxProto?: boolean | undefined;
}

/**
 * Creates a Qwik City root `onRequest` CSRF guard (`src/routes/plugin@csrf.ts`) for apps that set
 * `checkOrigin: false` in their server adapter so Paymos server-to-server `POST` webhooks (which
 * omit the browser `Origin` header) can reach `onPost` / `onRequest` route endpoints.
 *
 * Enforces `Origin === ev.url.origin` on all mutating HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE`)
 * EXCEPT the explicitly allowlisted HMAC-authenticated `webhookPaths`.
 */
export function createPaymosCsrfGuard(
  options: CreatePaymosCsrfGuardOptions,
): QwikPaymosCsrfGuardHandler {
  if (
    !options ||
    typeof options !== "object" ||
    !Array.isArray(options.webhookPaths) ||
    options.webhookPaths.length === 0
  ) {
    throw new PaymosConfigurationError(
      "createPaymosCsrfGuard() requires a non-empty webhookPaths array.",
    );
  }

  const exemptPaths = new Set<string>(options.webhookPaths.map(normalizeRoutePathname));
  const laxProto = options.laxProto === true;

  return (ev: QwikCsrfGuardEventLike): void => {
    const method = (ev.method ?? ev.request.method).toUpperCase();
    if (!MUTATING_HTTP_METHODS.has(method)) {
      return;
    }

    const reqPath = ev.url.pathname.length > 1
      ? ev.url.pathname.replace(/\/+$/, "") || "/"
      : ev.url.pathname;
    if (exemptPaths.has(reqPath)) {
      return;
    }

    const inputOrigin = ev.request.headers.get("origin");
    if (!isOriginAllowed(inputOrigin, ev.url.origin, laxProto)) {
      const problem = createProblemDetails({
        status: 403,
        code: "csrf_origin_mismatch",
        title: "Forbidden",
        detail: "Cross-site mutating request origin does not match server origin.",
      });
      sendResponseWithoutHeaderCollisions(ev, createProblemResponse(problem));
    }
  };
}

/**
 * Creates a Qwik City / Qwik Router `onPost` / `onRequest` `RequestHandler` for Paymos webhooks.
 *
 * Note: Qwik City server adapters enable `checkOrigin: true` by default, which rejects external
 * `POST` webhooks without a matching browser `Origin` header (`403 Forbidden`) before route
 * handlers run. In production, either:
 * - Intercept the webhook path in your server entry with {@link createPaymosWebWebhookHandler}
 *   before Qwik City (keeps global `checkOrigin: true` intact — recommended), OR
 * - Set `checkOrigin: false` in the adapter and mount {@link createPaymosCsrfGuard} in
 *   `src/routes/plugin@csrf.ts` to protect all non-webhook routes.
 *
 * Export as `onRequest` (instead of `onPost`-only) if you want `GET` requests to return RFC 9457
 * `405 Method Not Allowed` with `Allow: POST` instead of Qwik City's default `404`.
 *
 * Reads `PAYMOS_WEBHOOK_SECRET` (and optional `PAYMOS_WEBHOOK_PREVIOUS_SECRET`) automatically
 * via `ev.env.get(...)` unless overridden in `options.secret`, clears colliding keys on
 * `ev.headers` before sending, and delivers every response via `ev.send(new Response(...))`.
 */
export function createPaymosWebhookHandler<TData = Record<string, unknown>>(
  options: CreatePaymosWebhookHandlerOptions<TData>,
): QwikPaymosWebhookHandler {
  const handleRequest = createPaymosWebWebhookHandler(options);
  return async (ev: QwikRequestEventLike): Promise<void> => {
    const response = await handleRequest(ev.request, ev.env);
    sendResponseWithoutHeaderCollisions(ev, response);
  };
}
