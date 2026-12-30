import { DEFAULT_MAX_RETRY_DELAY_MS, PAYMOS_PROBLEM_TYPE_BASE } from "./catalog.js";
import { assertSafeJsonNestingDepth } from "./json.js";
import { isWellFormedUtf8String, toAsciiLowerCase } from "./utf8.js";

export const MAX_TIMER_DELAY_MS = 2_147_483_647;

export interface PaymosProblemErrorItem {
  readonly code: string;
  readonly field?: string | null | undefined;
  readonly message: string;
}

export interface PaymosProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
  readonly field?: string | null | undefined;
  readonly errors?: readonly PaymosProblemErrorItem[] | null | undefined;
  readonly trace_id?: string | null | undefined;
}

export interface PartialProblemDetails {
  type?: string | undefined;
  title?: string | undefined;
  status?: number | undefined;
  detail?: string | undefined;
  code?: string | undefined;
  field?: string | null | undefined;
  errors?: readonly PaymosProblemErrorItem[] | null | undefined;
  trace_id?: string | null | undefined;
}

export type PaymosWebhookErrorCode =
  | "method_not_allowed"
  | "unsupported_media_type"
  | "payload_too_large"
  | "request_timeout"
  | "request_aborted"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_skew"
  | "invalid_signature"
  | "environment_mismatch"
  | "invalid_utf8"
  | "invalid_json"
  | "unsafe_json_payload"
  | "validation_error"
  | "event_in_flight"
  | "webhook_overloaded"
  | "webhook_handler_error";

export type PaymosWebhookErrorStage =
  | "request"
  | "signature"
  | "payload"
  | "validation"
  | "handler";

export type PaymosWebhookHttpStatus = 400 | 401 | 403 | 405 | 408 | 413 | 415 | 500 | 503;

const REDACTED = "[REDACTED]";
const MAX_DECODE_PASSES = 6;
const SECRET_TOKEN_RE =
  /(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})/gi;
const AUTH_HEADER_TOKEN_RE = /(HMAC-SHA256\s+)([^\s,"'}\\;]+)/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const PRE_REDACTED_HEADERS = new WeakSet<Headers>();

interface TextSpan {
  start: number;
  end: number;
}

interface MappedDecodeState {
  readonly text: string;
  readonly starts: number[];
  readonly ends: number[];
}

function isHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp: number): boolean {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlCodePoint(cp: number): boolean {
  return (cp >= 0x00 && cp <= 0x1f) || (cp >= 0x7f && cp <= 0x9f);
}

function parseHexSlice(str: string, start: number, len: number): number {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

function isSecretStartBoundary(str: string, idx: number): boolean {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66)
  ) {
    return true;
  }

  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  return false;
}

function isSecretEndBoundary(str: string, endIdx: number): boolean {
  if (endIdx >= str.length) return true;
  const ch = str.charCodeAt(endIdx);
  return !(
    isAsciiWordChar(ch) ||
    ch === 0x2b ||
    ch === 0x2f ||
    ch === 0x3d ||
    ch === 0x2d
  );
}

function decodeOnePass(state: MappedDecodeState): {
  readonly state: MappedDecodeState;
  readonly changed: boolean;
} {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        if (nextCh === 0x2f) {
          outChars.push("/");
          outStarts.push(starts[i]!);
          outEnds.push(ends[j]!);
          changed = true;
          i = j + 1;
          continue;
        }

        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 2]!);
            changed = true;
            i = j + 3;
            continue;
          }
        }

        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 8);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= 6) {
            const cp = parseHexSlice(text, j + 2, hexLen);
            if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
              outChars.push(String.fromCharCode(cp));
              outStarts.push(starts[i]!);
              outEnds.push(ends[closeIdx]!);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }

        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 4]!);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push("\\");
        outStarts.push(starts[k]!);
        outEnds.push(ends[k]!);
      }
      i = j;
      continue;
    }

    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
        outChars.push(String.fromCharCode(cp));
        outStarts.push(starts[i]!);
        outEnds.push(ends[i + 2]!);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]!);
    outStarts.push(starts[i]!);
    outEnds.push(ends[i]!);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(""),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input: string): MappedDecodeState[] {
  const len = input.length;
  const starts = new Array<number>(len);
  const ends = new Array<number>(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }

  const initial: MappedDecodeState = { text: input, starts, ends };
  const states: MappedDecodeState[] = [initial];

  if (!input.includes("\\") && !input.includes("%")) {
    return states;
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function sortUniqueSecrets(secrets: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

function safeEncodeURIComponent(value: string): string | null {
  if (!isWellFormedUtf8String(value)) return null;
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRfc3986EncodeSecret(value: string): string | null {
  const encoded = safeEncodeURIComponent(value);
  if (encoded === null) return null;
  return encoded.replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function collectSubstringSpans(
  haystack: string,
  needle: string,
  caseInsensitive: boolean,
  starts: readonly number[],
  ends: readonly number[],
  spans: TextSpan[],
): void {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx];
      const end = ends[endIdx];
      if (
        typeof start === "number" &&
        typeof end === "number" &&
        Number.isFinite(start) &&
        Number.isFinite(end) &&
        end > start
      ) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(
  state: MappedDecodeState,
  sortedSecrets: readonly string[],
  spans: TextSpan[],
): void {
  const { text, starts, ends } = state;

  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
      if (jsonEscaped.includes("/")) {
        collectSubstringSpans(text, jsonEscaped.split("/").join("\\/"), false, starts, ends, spans);
      }
    }
    if (secret.includes("/")) {
      collectSubstringSpans(text, secret.split("/").join("\\/"), false, starts, ends, spans);
    }
    const urlEncoded = safeEncodeURIComponent(secret);
    if (urlEncoded !== null && urlEncoded !== secret) {
      collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
    }
    const rfc3986 = safeRfc3986EncodeSecret(secret);
    if (rfc3986 !== null && rfc3986 !== urlEncoded && rfc3986 !== secret) {
      collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
    }
  }

  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const prefixLen = match[1]!.length;
    const tokenLen = match[2]!.length;
    if (tokenLen > 0) {
      const tokenStart = match.index + prefixLen;
      const tokenEnd = tokenStart + tokenLen - 1;
      spans.push({ start: starts[tokenStart]!, end: ends[tokenEnd]! });
    }
  }

  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    const matchEndExclusive = matchStart + match[0].length;
    if (isSecretStartBoundary(text, matchStart) && isSecretEndBoundary(text, matchEndExclusive)) {
      spans.push({ start: starts[matchStart]!, end: ends[matchEndExclusive - 1]! });
    }
  }
}

function mergeSpans(spans: TextSpan[]): TextSpan[] {
  const valid: TextSpan[] = [];
  for (const s of spans) {
    if (
      typeof s.start === "number" &&
      typeof s.end === "number" &&
      Number.isFinite(s.start) &&
      Number.isFinite(s.end) &&
      s.start >= 0 &&
      s.end > s.start
    ) {
      valid.push({ start: s.start, end: s.end });
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged: TextSpan[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (current.start <= last.end) {
      if (current.end > last.end) {
        last.end = current.end;
      }
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Scrubs C0, DEL, C1 control characters and Unicode line/paragraph separators (`\u2028`, `\u2029`).
 */
export function scrubControlChars(input: string): string {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }
  return input.replace(CONTROL_AND_LINE_SEP_RE, " ").trim();
}

/**
 * Linear O(N) secret redaction across verbatim, JSON-escaped, `\uXXXX`, `\u{...}`, `\xXX`,
 * `\/`, and URL/percent-encoded forms for explicit secrets and Paymos credential prefixes.
 */
export function redactSecrets(input: string, secrets: readonly string[] = []): string {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }

  const sortedSecrets = sortUniqueSecrets(secrets);
  const states = buildDecodedStates(input);
  const spans: TextSpan[] = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }

  if (spans.length === 0) {
    return input;
  }

  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return input;
  }

  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      out += input.slice(cursor, span.start);
    }
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) {
    out += input.slice(cursor);
  }
  return out;
}

/**
 * Produces a sanitized copy of HTTP headers with credential and signature headers redacted.
 */
export function sanitizeHeaders(headers: Headers, secrets: readonly string[] = []): Headers {
  const safe = new Headers();
  headers.forEach((value, key) => {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe.set(key, REDACTED);
    } else {
      safe.set(key, scrubControlChars(redactSecrets(value, secrets)));
    }
  });
  return safe;
}

/**
 * Wraps an arbitrary error cause so raw credential strings or unserializable objects cannot leak.
 */
export function sanitizeErrorCause(
  cause: unknown,
  secrets: readonly string[] = [],
): Error | undefined {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(scrubControlChars(redactSecrets(cause.message, secrets)));
    safeCause.name = scrubControlChars(redactSecrets(cause.name || "Error", secrets));
    return safeCause;
  }
  let serialized: string;
  try {
    serialized = String(cause);
  } catch {
    serialized = "[Unserializable error cause]";
  }
  return new Error(scrubControlChars(redactSecrets(serialized, secrets)));
}

export function normalizeProblemErrors(
  rawErrors: unknown,
  secrets: readonly string[] = [],
): PaymosProblemErrorItem[] {
  if (!Array.isArray(rawErrors)) return [];
  const valid: PaymosProblemErrorItem[] = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    const code =
      typeof record.code === "string"
        ? scrubControlChars(redactSecrets(record.code, secrets))
        : "";
    const message =
      typeof record.message === "string"
        ? scrubControlChars(redactSecrets(record.message, secrets))
        : "";
    const field =
      typeof record.field === "string"
        ? scrubControlChars(redactSecrets(record.field, secrets))
        : record.field === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function redactProblemDetails(
  problem: PartialProblemDetails | null,
  secrets: readonly string[] = [],
): PartialProblemDetails | null {
  if (problem === null || typeof problem !== "object" || Array.isArray(problem)) {
    return null;
  }
  const cloned: PartialProblemDetails = {};
  if (typeof problem.type === "string") {
    cloned.type = scrubControlChars(redactSecrets(problem.type, secrets));
  }
  if (typeof problem.title === "string") {
    cloned.title = scrubControlChars(redactSecrets(problem.title, secrets));
  }
  if (typeof problem.status === "number" && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === "string") {
    cloned.detail = scrubControlChars(redactSecrets(problem.detail, secrets));
  }
  if (typeof problem.code === "string") {
    cloned.code = scrubControlChars(redactSecrets(problem.code, secrets));
  }
  if (typeof problem.field === "string") {
    cloned.field = scrubControlChars(redactSecrets(problem.field, secrets));
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === "string") {
    cloned.trace_id = scrubControlChars(redactSecrets(problem.trace_id, secrets));
  } else if (problem.trace_id === null) {
    cloned.trace_id = null;
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  } else if (problem.errors === null) {
    cloned.errors = null;
  }
  return cloned;
}

export function parseProblemDetails(
  rawBody: string,
  secrets: readonly string[] = [],
): PartialProblemDetails | null {
  if (typeof rawBody !== "string" || rawBody.trim() === "") return null;
  try {
    assertSafeJsonNestingDepth(rawBody);
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed as PartialProblemDetails, secrets);
  } catch {
    return null;
  }
}

export function parseRetryAfterSecondsUnbounded(
  headerValue: string | null,
  nowMs = Date.now(),
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : null;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.max(0, Math.ceil((dateMs - nowMs) / 1000));
}

export function parseRetryAfterMs(
  headerValue: string | null,
  nowMs = Date.now(),
  maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
): number | null {
  if (!headerValue) return null;
  const effectiveCap =
    Number.isFinite(maxDelayMs) && maxDelayMs >= 0
      ? Math.min(Math.floor(maxDelayMs), MAX_TIMER_DELAY_MS)
      : DEFAULT_MAX_RETRY_DELAY_MS;

  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) return effectiveCap;
    const delayMs = seconds * 1000;
    if (!Number.isFinite(delayMs) || delayMs > effectiveCap) return effectiveCap;
    return delayMs;
  }

  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }

  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, dateMs - nowMs), effectiveCap);
}

export interface PaymosErrorOptions {
  readonly cause?: unknown;
  readonly secrets?: readonly string[] | undefined;
}

export class PaymosError extends Error {
  constructor(message: string, options?: PaymosErrorOptions) {
    const secrets = options?.secrets ?? [];
    const safeMessage = scrubControlChars(redactSecrets(message, secrets));
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    const base: Record<string, unknown> = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosError(this: PaymosError): Record<string, unknown> {
    return this.toJSON();
  },
  configurable: true,
  writable: true,
});

export class PaymosConfigurationError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly type: string | undefined;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly field: string | null | undefined;
  readonly errors: readonly PaymosProblemErrorItem[];
  readonly traceId: string | null | undefined;
  readonly problem: PartialProblemDetails | null;
  readonly headers: Headers;
  readonly rawBody: string;

  constructor(
    status: number,
    message: string,
    problem: PartialProblemDetails | null,
    headers: Headers,
    rawBody: string,
    secrets: readonly string[] = [],
  ) {
    const isPreRedacted = PRE_REDACTED_HEADERS.delete(headers);
    super(message, { secrets });
    const safeProblem = isPreRedacted ? problem : redactProblemDetails(problem, secrets);
    this.status = status;
    this.problem = safeProblem;
    this.type = safeProblem?.type;
    this.code = safeProblem?.code;
    this.title = safeProblem?.title;
    this.detail = safeProblem?.detail;
    this.field = safeProblem?.field;
    this.errors = safeProblem?.errors ?? [];
    this.traceId = safeProblem?.trace_id;
    this.headers = isPreRedacted ? headers : sanitizeHeaders(headers, secrets);
    this.rawBody = isPreRedacted ? rawBody : redactSecrets(rawBody, secrets);
  }

  get retryAfterSeconds(): number | null {
    return parseRetryAfterSecondsUnbounded(this.headers.get("retry-after"));
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      type: this.type,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      message: this.message,
    };
  }
}

export function buildApiError(
  status: number,
  rawBody: string,
  headers: Headers,
  secrets: readonly string[] = [],
): PaymosApiError {
  const problem = parseProblemDetails(rawBody, secrets);
  const safeBody = redactSecrets(rawBody, secrets);
  const safeHeaders = sanitizeHeaders(headers, secrets);
  PRE_REDACTED_HEADERS.add(safeHeaders);
  if (problem) {
    const normalizedErrors = problem.errors ?? [];
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
        : "";
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status})`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, safeHeaders, safeBody, secrets);
  }
  return new PaymosApiError(
    status,
    `Paymos API returned HTTP ${status}.`,
    null,
    safeHeaders,
    safeBody,
    secrets,
  );
}

interface WebhookProblemSpec {
  readonly status: PaymosWebhookHttpStatus;
  readonly title: string;
  readonly code: PaymosWebhookErrorCode;
  readonly detail: string;
  readonly stage: PaymosWebhookErrorStage;
}

const WEBHOOK_PROBLEM_SPECS: Readonly<Record<PaymosWebhookErrorCode, WebhookProblemSpec>> = {
  method_not_allowed: {
    status: 405,
    title: "Method Not Allowed",
    code: "method_not_allowed",
    detail: "Paymos webhook endpoint only accepts POST requests.",
    stage: "request",
  },
  unsupported_media_type: {
    status: 415,
    title: "Unsupported Media Type",
    code: "unsupported_media_type",
    detail: "Webhook requests must use a JSON Content-Type (application/json).",
    stage: "request",
  },
  payload_too_large: {
    status: 413,
    title: "Payload Too Large",
    code: "payload_too_large",
    detail: "Webhook payload exceeds the maximum allowed size.",
    stage: "payload",
  },
  request_timeout: {
    status: 408,
    title: "Request Timeout",
    code: "request_timeout",
    detail: "Timed out while reading the webhook request body.",
    stage: "payload",
  },
  request_aborted: {
    status: 400,
    title: "Bad Request",
    code: "request_aborted",
    detail: "Webhook request body could not be read.",
    stage: "payload",
  },
  missing_signature: {
    status: 401,
    title: "Unauthorized",
    code: "missing_signature",
    detail: "Missing webhook signature header.",
    stage: "signature",
  },
  malformed_header: {
    status: 401,
    title: "Unauthorized",
    code: "malformed_header",
    detail: "Malformed webhook signature header.",
    stage: "signature",
  },
  timestamp_skew: {
    status: 401,
    title: "Unauthorized",
    code: "timestamp_skew",
    detail: "Webhook timestamp is outside the allowed replay window.",
    stage: "signature",
  },
  invalid_signature: {
    status: 401,
    title: "Unauthorized",
    code: "invalid_signature",
    detail: "Webhook signature verification failed.",
    stage: "signature",
  },
  environment_mismatch: {
    status: 403,
    title: "Forbidden",
    code: "environment_mismatch",
    detail: "Webhook event environment does not match the signing secret environment.",
    stage: "validation",
  },
  invalid_utf8: {
    status: 400,
    title: "Bad Request",
    code: "invalid_utf8",
    detail: "Webhook body is not valid UTF-8.",
    stage: "payload",
  },
  invalid_json: {
    status: 400,
    title: "Bad Request",
    code: "invalid_json",
    detail: "Webhook body is not valid JSON.",
    stage: "payload",
  },
  unsafe_json_payload: {
    status: 400,
    title: "Bad Request",
    code: "unsafe_json_payload",
    detail: "Webhook JSON payload contains forbidden object keys.",
    stage: "payload",
  },
  validation_error: {
    status: 400,
    title: "Bad Request",
    code: "validation_error",
    detail: "Webhook payload failed validation.",
    stage: "validation",
  },
  event_in_flight: {
    status: 503,
    title: "Service Unavailable",
    code: "event_in_flight",
    detail: "Webhook event is already being processed; retry shortly.",
    stage: "handler",
  },
  webhook_overloaded: {
    status: 503,
    title: "Service Unavailable",
    code: "webhook_overloaded",
    detail: "Webhook processor is temporarily at capacity; retry shortly.",
    stage: "handler",
  },
  webhook_handler_error: {
    status: 500,
    title: "Internal Server Error",
    code: "webhook_handler_error",
    detail: "Webhook handler failed.",
    stage: "handler",
  },
};

export interface PaymosWebhookErrorOptions extends PaymosErrorOptions {
  readonly validationErrors?: readonly PaymosProblemErrorItem[] | null | undefined;
}

export class PaymosWebhookError extends PaymosError {
  readonly code: PaymosWebhookErrorCode;
  readonly status: PaymosWebhookHttpStatus;
  readonly stage: PaymosWebhookErrorStage;
  readonly validationErrors: readonly PaymosProblemErrorItem[] | undefined;

  constructor(
    code: PaymosWebhookErrorCode,
    message?: string,
    options?: PaymosWebhookErrorOptions,
  ) {
    const spec = WEBHOOK_PROBLEM_SPECS[code];
    super(message ?? spec.detail, options);
    this.code = spec.code;
    this.status = spec.status;
    this.stage = spec.stage;
    this.validationErrors =
      options?.validationErrors && options.validationErrors.length > 0
        ? options.validationErrors
        : undefined;
  }

  toProblemDetails(traceId?: string): PaymosProblemDetails {
    const spec = WEBHOOK_PROBLEM_SPECS[this.code];
    const safeTraceId =
      typeof traceId === "string" && traceId.trim() !== ""
        ? scrubControlChars(redactSecrets(traceId))
        : undefined;

    return {
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${spec.code}`,
      title: spec.title,
      status: spec.status,
      detail: spec.detail,
      code: spec.code,
      ...(this.validationErrors ? { errors: this.validationErrors } : {}),
      ...(safeTraceId !== undefined ? { trace_id: safeTraceId } : {}),
    };
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      stage: this.stage,
      message: this.message,
      problem: this.toProblemDetails(),
    };
  }
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly type?: string | undefined;
  readonly field?: string | null | undefined;
  readonly errors?: readonly PaymosProblemErrorItem[] | null | undefined;
  readonly traceId?: string | undefined;
  readonly secrets?: readonly string[] | undefined;
}

/**
 * Constructs a client-safe, secret-redacted RFC 9457 `PaymosProblemDetails` object.
 */
export function createProblemDetails(input: CreateProblemDetailsInput): PaymosProblemDetails {
  const secrets = input.secrets ?? [];
  const safeCode = scrubControlChars(redactSecrets(input.code, secrets)) || "internal_error";
  const safeType =
    typeof input.type === "string" && input.type.trim() !== ""
      ? scrubControlChars(redactSecrets(input.type, secrets))
      : `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`;
  const safeTitle = scrubControlChars(redactSecrets(input.title, secrets)) || "Error";
  const safeDetail = scrubControlChars(redactSecrets(input.detail, secrets)) || safeTitle;
  const safeStatus =
    Number.isSafeInteger(input.status) && input.status >= 400 && input.status <= 599
      ? input.status
      : 500;
  const safeField =
    typeof input.field === "string"
      ? scrubControlChars(redactSecrets(input.field, secrets))
      : input.field === null
        ? null
        : undefined;
  const safeTraceId =
    typeof input.traceId === "string" && input.traceId.trim() !== ""
      ? scrubControlChars(redactSecrets(input.traceId, secrets))
      : undefined;
  const safeErrors = Array.isArray(input.errors)
    ? normalizeProblemErrors(input.errors, secrets)
    : undefined;

  return {
    type: safeType,
    title: safeTitle,
    status: safeStatus,
    detail: safeDetail,
    code: safeCode,
    ...(safeField !== undefined ? { field: safeField } : {}),
    ...(safeErrors && safeErrors.length > 0 ? { errors: safeErrors } : {}),
    ...(safeTraceId !== undefined ? { trace_id: safeTraceId } : {}),
  };
}

export interface ToProblemDetailsOptions {
  readonly traceId?: string | undefined;
  readonly secrets?: readonly string[] | undefined;
}

/**
 * Converts any error into a client-safe RFC 9457 `PaymosProblemDetails` object.
 * Never leaks raw exception messages, stack traces, or secret values.
 */
export function toProblemDetails(
  error: unknown,
  options: ToProblemDetailsOptions = {},
): PaymosProblemDetails {
  const safeTraceId =
    typeof options.traceId === "string" && options.traceId.trim() !== ""
      ? scrubControlChars(redactSecrets(options.traceId, options.secrets))
      : undefined;

  if (error instanceof PaymosWebhookError) {
    return error.toProblemDetails(safeTraceId);
  }

  return {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}webhook_handler_error`,
    title: "Internal Server Error",
    status: 500,
    detail: "An internal error occurred.",
    code: "webhook_handler_error",
    ...(safeTraceId !== undefined ? { trace_id: safeTraceId } : {}),
  };
}

/**
 * Builds a hardened Web Standard `Response` carrying RFC 9457
 * `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`
 * and `Cache-Control: no-store`.
 */
export function createProblemResponse(
  problem: PaymosProblemDetails,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/problem+json; charset=utf-8");
  headers.set("x-content-type-options", "nosniff");
  headers.set("cache-control", "no-store");
  return new Response(JSON.stringify(problem), {
    status: problem.status,
    headers,
  });
}

export function buildWebhookProblemResponse(
  code: PaymosWebhookErrorCode,
  options?: {
    readonly validationErrors?: readonly PaymosProblemErrorItem[] | null | undefined;
    readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
    readonly traceId?: string | undefined;
  },
): Response {
  const problem = new PaymosWebhookError(code, undefined, {
    validationErrors: options?.validationErrors,
  }).toProblemDetails(options?.traceId);
  return createProblemResponse(problem, options?.extraHeaders);
}
