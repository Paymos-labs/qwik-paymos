import type { QwikCityPlan, RequestHandler } from "@builder.io/qwik-city";
import { requestHandler } from "@builder.io/qwik-city/middleware/request-handler";
import { describe, expect, it } from "vitest";
import { PAYMOS_WEBHOOK_SIGNATURE_HEADER } from "../src/catalog.js";
import type { QwikCsrfGuardEventLike, QwikEnvGetter, QwikRequestEventLike } from "../src/types.js";
import {
  InMemoryWebhookDedupStore,
  createPaymosCsrfGuard,
  createPaymosWebhookHandler,
  signPaymosWebhook,
  signPaymosWebhookPayload,
  verifyPaymosWebhookSignature,
} from "../src/webhooks.js";

const SECRET_PRIMARY = "whsec_primary_qwik_test";
const SECRET_PREVIOUS = "whsec_previous_qwik_test";
const NOW = 1_700_000_000;

function makeSampleBody(eventId = "evt_qwik_1", eventType = "invoice.paid"): string {
  return JSON.stringify({
    event_id: eventId,
    event_type: eventType,
    version: 1,
    occurred_at: NOW,
    data: { invoice_id: "inv_qwik_1", status: "paid" },
  });
}

function makeEnv(map: Record<string, string | undefined>): QwikEnvGetter {
  return {
    get(key: string): string | undefined {
      return map[key];
    },
  };
}

async function invokeQwikHandler(
  handler: (ev: QwikRequestEventLike) => Promise<void>,
  request: Request,
  env?: QwikEnvGetter,
): Promise<Response> {
  let captured: Response | undefined;
  const ev: QwikRequestEventLike = {
    request,
    env,
    send: (response: Response) => {
      captured = response;
      return response;
    },
  };
  await handler(ev);
  if (!captured) {
    throw new Error("Expected handler to call ev.send(response)");
  }
  return captured;
}

describe("Qwik City Webhook Handler (onPost: RequestHandler) & Security Invariants", () => {
  it("is directly assignable to @builder.io/qwik-city RequestHandler with zero casts", async () => {
    const events: string[] = [];
    const onPost: RequestHandler = createPaymosWebhookHandler({
      nowSeconds: NOW,
      onEvent: async (event) => {
        events.push(event.event_id);
      },
    });

    const body = makeSampleBody("evt_qwik_assign");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });

    const req = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body,
    });

    const res = await invokeQwikHandler(
      onPost as unknown as (ev: QwikRequestEventLike) => Promise<void>,
      req,
      makeEnv({ PAYMOS_WEBHOOK_SECRET: SECRET_PRIMARY }),
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toEqual({ received: true });
    expect(events).toEqual(["evt_qwik_assign"]);
  });

  it("supports dual-secret rotation via previousSecret and ev.env.get(PAYMOS_WEBHOOK_PREVIOUS_SECRET)", async () => {
    const received: number[] = [];
    const handler = createPaymosWebhookHandler({
      nowSeconds: NOW,
      onEvent: (_event, ctx) => {
        received.push(ctx.verification.matchedSecretIndex);
      },
    });

    const bodyOld = makeSampleBody("evt_rot_old");
    const signedOld = await signPaymosWebhook({
      secret: SECRET_PREVIOUS,
      timestamp: NOW,
      rawBody: bodyOld,
    });

    const env = makeEnv({
      PAYMOS_WEBHOOK_SECRET: SECRET_PRIMARY,
      PAYMOS_WEBHOOK_PREVIOUS_SECRET: SECRET_PREVIOUS,
    });

    const resOld = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signedOld.header,
        },
        body: bodyOld,
      }),
      env,
    );
    expect(resOld.status).toBe(200);
    expect(received).toEqual([1]);

    // Also verify standalone signature verification with previousSecret
    const bodyNew = makeSampleBody("evt_rot_new");
    const signedDual = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      previousSecret: SECRET_PREVIOUS,
      timestamp: NOW,
      rawBody: bodyNew,
    });
    const verified = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      previousSecret: SECRET_PREVIOUS,
      signatureHeader: signedDual.header,
      rawBody: bodyNew,
      nowSeconds: NOW,
    });
    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.signatureCount).toBe(2);
      expect(verified.matchedSecretIndex).toBe(0);
    }
  });

  it("enforces strict X-Webhook-Signature header only and returns hardened RFC 9457 responses", async () => {
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      toleranceSeconds: 300,
      onEvent: () => undefined,
    });

    const body = makeSampleBody("evt_hdr");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });

    // 405 Method Not Allowed
    const res405 = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", { method: "GET" }),
    );
    expect(res405.status).toBe(405);
    expect(res405.headers.get("allow")).toBe("POST");
    expect(res405.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(res405.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res405.headers.get("cache-control")).toBe("no-store");

    // 415 Unsupported Media Type
    const res415 = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "text/plain",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      }),
    );
    expect(res415.status).toBe(415);
    expect((await res415.json()).code).toBe("unsupported_media_type");

    // Rejects non-canonical alternate signature header
    const altHeaderName = `X-${"Paymos"}-Signature`;
    const resAlt = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [altHeaderName]: signed.header,
        },
        body,
      }),
    );
    expect(resAlt.status).toBe(401);
    expect((await resAlt.json()).code).toBe("missing_signature");

    // 401 replay window exceeded (timestamp_skew)
    const staleSigned = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW - 301,
      rawBody: body,
    });
    const resStale = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: staleSigned.header,
        },
        body,
      }),
    );
    expect(resStale.status).toBe(401);
    expect((await resStale.json()).code).toBe("timestamp_skew");

    // 401 malformed header (whitespace around comma / unknown key)
    const resMalformed = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: `t=${NOW}, v1=${signed.signature}`,
        },
        body,
      }),
    );
    expect(resMalformed.status).toBe(401);
    expect((await resMalformed.json()).code).toBe("malformed_header");

    // 400 prototype-polluting payload (__proto__)
    const protoBody =
      '{"event_id":"evt_p","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"polluted":true}}}';
    const protoSigned = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: protoBody,
    });
    const resProto = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: protoSigned.header,
        },
        body: protoBody,
      }),
    );
    expect(resProto.status).toBe(400);
    expect((await resProto.json()).code).toBe("unsafe_json_payload");
  });

  it("enforces bounded streaming body reads against spoofed Content-Length, timeouts, and aborts", async () => {
    const body = makeSampleBody("evt_size");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });

    const smallCapHandler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      maxBodyBytes: 64,
      bodyReadTimeoutMs: 50,
      onEvent: () => undefined,
    });

    // 1. Spoofed small Content-Length with larger streaming payload -> 413
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("a".repeat(40)));
        controller.enqueue(new TextEncoder().encode("b".repeat(40)));
        controller.close();
      },
    });
    const spoofedReq = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": "10",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body: oversizedStream,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    const res413 = await invokeQwikHandler(smallCapHandler, spoofedReq);
    expect(res413.status).toBe(413);
    expect((await res413.json()).code).toBe("payload_too_large");

    // 2. Stalled stream exceeding bodyReadTimeoutMs -> 408 Request Timeout
    const stalledStream = new ReadableStream<Uint8Array>({
      start() {
        // Intentionally never enqueues or closes.
      },
    });
    const stalledReq = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body: stalledStream,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    const res408 = await invokeQwikHandler(smallCapHandler, stalledReq);
    expect(res408.status).toBe(408);
    expect((await res408.json()).code).toBe("request_timeout");

    // 3. Prematurely errored / aborted stream -> 400 request_aborted with zero raw error leak
    const erroredStream = new ReadableStream<Uint8Array>({
      pull() {
        return Promise.reject(new Error("ECONNRESET internal socket secret=whsec_leak"));
      },
    });
    const abortedReq = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body: erroredStream,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    const res400 = await invokeQwikHandler(smallCapHandler, abortedReq);
    expect(res400.status).toBe(400);
    const problem400 = await res400.json();
    expect(problem400.code).toBe("request_aborted");
    expect(JSON.stringify(problem400)).not.toContain("ECONNRESET");
    expect(JSON.stringify(problem400)).not.toContain("whsec_leak");
  });

  it("deduplicates processed events, releases locks on handler throw, and evicts completed before in-flight", async () => {
    const store = new InMemoryWebhookDedupStore({ maxEntries: 2 });
    let shouldThrow = true;
    let invocations = 0;

    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      dedupStore: store,
      onEvent: async () => {
        invocations += 1;
        if (shouldThrow) {
          throw new Error("DB connection failed with secret sk_test_internal_db_pw");
        }
      },
    });

    const body = makeSampleBody("evt_retry_1");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });
    const makeReq = () =>
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      });

    // 1. First attempt throws -> 500 RFC 9457 with ZERO raw err.message leak, lock released
    const resFail = await invokeQwikHandler(handler, makeReq());
    expect(resFail.status).toBe(500);
    const failJson = await resFail.json();
    expect(failJson.code).toBe("webhook_handler_error");
    expect(JSON.stringify(failJson)).not.toContain("DB connection failed");
    expect(JSON.stringify(failJson)).not.toContain("sk_test_internal_db_pw");
    expect(store.inFlightCount).toBe(0);
    expect(store.processedCount).toBe(0);

    // 2. Retry succeeds because lock was released
    shouldThrow = false;
    const resOk = await invokeQwikHandler(handler, makeReq());
    expect(resOk.status).toBe(200);
    expect(await resOk.json()).toEqual({ received: true });
    expect(invocations).toBe(2);
    expect(store.processedCount).toBe(1);

    // 3. Duplicate delivery short-circuits without re-running onEvent
    const resDup = await invokeQwikHandler(handler, makeReq());
    expect(resDup.status).toBe(200);
    expect(await resDup.json()).toEqual({ received: true, duplicate: true });
    expect(invocations).toBe(2);

    // 4. Capacity eviction evicts completed entries before active in-flight locks
    expect(store.tryStart("evt_inflight_1")).toBe("acquired"); // 1 processed + 1 in-flight = 2 (maxEntries)
    expect(store.tryStart("evt_inflight_2")).toBe("acquired"); // evicts completed evt_retry_1, NOT evt_inflight_1!
    expect(store.inFlightCount).toBe(2);
    expect(store.processedCount).toBe(0);
    // All 2 slots are active in-flight -> refuses with "overloaded" rather than evicting in-flight
    expect(store.tryStart("evt_inflight_3")).toBe("overloaded");
    expect(store.tryStart("evt_inflight_1")).toBe("in_flight");
  });

  it("handles 10,000 small chunks in O(1) memory, request.signal abort, and fallback arrayBuffer timeout (HIGH-3)", async () => {
    const prefix = '{"event_id":"evt_chunk_10k","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"pad":"';
    const padLen = 10_000;
    const suffix = '"}}';
    const fullBody = `${prefix}${"a".repeat(padLen)}${suffix}`;
    const bodyBytes = new TextEncoder().encode(fullBody);
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: bodyBytes,
    });

    const delivered: string[] = [];
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      maxBodyBytes: 20_000,
      bodyReadTimeoutMs: 5_000,
      onEvent: (event) => {
        delivered.push(event.event_id);
      },
    });

    // Stream 10,000+ 1-byte chunks
    let offset = 0;
    const manyChunksStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (offset >= bodyBytes.byteLength) {
          controller.close();
          return;
        }
        controller.enqueue(bodyBytes.subarray(offset, offset + 1));
        offset += 1;
      },
    });
    const chunkedReq = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body: manyChunksStream,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    const res10k = await invokeQwikHandler(handler, chunkedReq);
    expect(res10k.status).toBe(200);
    expect(delivered).toEqual(["evt_chunk_10k"]);

    // request.signal abort mid-stream -> 400 request_aborted and cancels reader
    const abortController = new AbortController();
    let streamCancelled = false;
    const stalledAbortStream = new ReadableStream<Uint8Array>({
      start() {
        setTimeout(() => abortController.abort(new Error("client hung up")), 10);
      },
      cancel() {
        streamCancelled = true;
      },
    });
    const abortReq = new Request("https://merchant.example/api/paymos/webhook", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      },
      body: stalledAbortStream,
      signal: abortController.signal,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    const resAborted = await invokeQwikHandler(handler, abortReq);
    expect(resAborted.status).toBe(400);
    expect((await resAborted.json()).code).toBe("request_aborted");
    expect(streamCancelled).toBe(true);

    // Fallback request.arrayBuffer() path timeout -> 408 request_timeout
    const fastTimeoutHandler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      bodyReadTimeoutMs: 25,
      onEvent: () => undefined,
    });
    const fakeNoBodyRequest = {
      method: "POST",
      headers: new Headers({
        "content-type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
      }),
      body: null,
      bodyUsed: false,
      signal: new AbortController().signal,
      arrayBuffer: () => new Promise<ArrayBuffer>(() => undefined),
    } as unknown as Request;
    const resFallbackTimeout = await invokeQwikHandler(fastTimeoutHandler, fakeNoBodyRequest);
    expect(resFallbackTimeout.status).toBe(408);
    expect((await resFallbackTimeout.json()).code).toBe("request_timeout");
  });

  it("enforces positive timestamps, strict Content-Type charset/commas, empty Content-Length, and empty previousSecret (MEDIUM-1, MEDIUM-2, LOW-3)", async () => {
    const body = makeSampleBody("evt_med_checks");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });

    // MEDIUM-1: reject timestamp <= 0, nowSeconds <= 0, leading zeros, future skew
    await expect(signPaymosWebhookPayload(SECRET_PRIMARY, 0, body)).rejects.toThrow(TypeError);
    await expect(signPaymosWebhookPayload(SECRET_PRIMARY, -1, body)).rejects.toThrow(TypeError);

    const zeroTs = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      signatureHeader: `t=0,v1=${signed.signature}`,
      rawBody: body,
      nowSeconds: NOW,
    });
    expect(zeroTs.valid).toBe(false);
    if (!zeroTs.valid) expect(zeroTs.reason).toBe("malformed_header");

    const negTs = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      signatureHeader: `t=-1,v1=${signed.signature}`,
      rawBody: body,
      nowSeconds: NOW,
    });
    expect(negTs.valid).toBe(false);
    if (!negTs.valid) expect(negTs.reason).toBe("malformed_header");

    const leadingZeroTs = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      signatureHeader: `t=0${NOW},v1=${signed.signature}`,
      rawBody: body,
      nowSeconds: NOW,
    });
    expect(leadingZeroTs.valid).toBe(false);
    if (!leadingZeroTs.valid) expect(leadingZeroTs.reason).toBe("malformed_header");

    for (const badNow of [0, -1]) {
      const badNowRes = await verifyPaymosWebhookSignature({
        secret: SECRET_PRIMARY,
        signatureHeader: signed.header,
        rawBody: body,
        nowSeconds: badNow,
      });
      expect(badNowRes.valid).toBe(false);
      if (!badNowRes.valid) expect(badNowRes.reason).toBe("invalid_timestamp");
    }

    const futureSkew = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      signatureHeader: signed.header,
      rawBody: body,
      nowSeconds: NOW - 301,
      toleranceSeconds: 300,
    });
    expect(futureSkew.valid).toBe(false);
    if (!futureSkew.valid) expect(futureSkew.reason).toBe("timestamp_skew");

    // LOW-3: empty previousSecret "" does not invalidate valid primary secret
    const emptyPrevRes = await verifyPaymosWebhookSignature({
      secret: SECRET_PRIMARY,
      previousSecret: "",
      signatureHeader: signed.header,
      rawBody: body,
      nowSeconds: NOW,
    });
    expect(emptyPrevRes.valid).toBe(true);

    // MEDIUM-2: strict Content-Type checks (reject commas, non-UTF-8 charset, duplicate charset)
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      previousSecret: "",
      nowSeconds: NOW,
      dedupStore: false,
      onEvent: () => undefined,
    });

    const invalidContentTypes = [
      "application/json, text/plain",
      "application/json; charset=iso-8859-1",
      "application/json; charset=utf-16",
      "application/json; charset=utf-8; charset=utf-8",
      "application/json; charset=",
      'application/json; charset="latin1"',
    ];
    for (const ct of invalidContentTypes) {
      const res = await invokeQwikHandler(
        handler,
        new Request("https://merchant.example/api/paymos/webhook", {
          method: "POST",
          headers: {
            "content-type": ct,
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
          },
          body,
        }),
      );
      expect(res.status, `Content-Type "${ct}" must fail with 415`).toBe(415);
    }

    for (const validCt of [
      "application/json",
      "application/json; charset=utf-8",
      'application/json; charset="UTF-8"',
      "application/vnd.paymos+json; charset=utf-8",
    ]) {
      const res = await invokeQwikHandler(
        handler,
        new Request("https://merchant.example/api/paymos/webhook", {
          method: "POST",
          headers: {
            "content-type": validCt,
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
          },
          body,
        }),
      );
      expect(res.status, `Content-Type "${validCt}" must succeed`).toBe(200);
    }

    // LOW-3: empty/whitespace Content-Length rejected with 400 validation_error
    const emptyClRes = await invokeQwikHandler(
      handler,
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": "   ",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      }),
    );
    expect(emptyClRes.status).toBe(400);
    expect((await emptyClRes.json()).code).toBe("validation_error");
  });

  it("clears colliding ev.headers before ev.send (MEDIUM-3) and runs end-to-end inside real Qwik City requestHandler + createPaymosCsrfGuard (HIGH-1)", async () => {
    const body = makeSampleBody("evt_qwik_real_rh");
    const signed = await signPaymosWebhook({
      secret: SECRET_PRIMARY,
      timestamp: NOW,
      rawBody: body,
    });

    // Unit test MEDIUM-3 header collision cleanup (preserving unrelated Set-Cookie)
    const preHeaders = new Headers({
      "cache-control": "public, max-age=3600",
      "content-type": "text/html",
      "x-content-type-options": "invalid",
      "set-cookie": "sid=abc; HttpOnly",
    });
    const handler = createPaymosWebhookHandler({
      secret: SECRET_PRIMARY,
      nowSeconds: NOW,
      onEvent: () => undefined,
    });
    let sentResponse: Response | undefined;
    await handler({
      request: new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      }),
      headers: preHeaders,
      send: (res: Response) => {
        sentResponse = res;
        return res;
      },
    });
    expect(sentResponse?.status).toBe(200);
    expect(preHeaders.has("cache-control")).toBe(false);
    expect(preHeaders.has("content-type")).toBe(false);
    expect(preHeaders.has("x-content-type-options")).toBe(false);
    expect(preHeaders.get("set-cookie")).toBe("sid=abc; HttpOnly");

    // Unit test createPaymosCsrfGuard directly (laxProto + strict + exempt webhook path)
    const csrfGuardStrict: RequestHandler = createPaymosCsrfGuard({
      webhookPaths: ["/api/paymos/webhook/"],
    });
    let csrfBlockedRes: Response | undefined;
    await (csrfGuardStrict as unknown as (ev: QwikCsrfGuardEventLike) => void)({
      request: new Request("https://merchant.example/api/checkout", {
        method: "POST",
        headers: { origin: "https://evil.example" },
      }),
      url: new URL("https://merchant.example/api/checkout"),
      method: "POST",
      headers: new Headers({ "cache-control": "public" }),
      send: (r: Response) => {
        csrfBlockedRes = r;
        return r;
      },
    });
    expect(csrfBlockedRes?.status).toBe(403);
    expect((await csrfBlockedRes!.json()).code).toBe("csrf_origin_mismatch");

    const csrfGuardLax = createPaymosCsrfGuard({
      webhookPaths: ["/api/paymos/webhook"],
      laxProto: true,
    });
    let laxBlocked = false;
    await csrfGuardLax({
      request: new Request("https://merchant.example/api/checkout", {
        method: "POST",
        headers: { origin: "http://merchant.example" },
      }),
      url: new URL("https://merchant.example/api/checkout"),
      method: "POST",
      send: () => {
        laxBlocked = true;
      },
    });
    expect(laxBlocked).toBe(false);

    // REAL Qwik City middleware requestHandler() integration test!
    const receivedReal: string[] = [];
    const webhookOnPost: RequestHandler = createPaymosWebhookHandler({
      nowSeconds: NOW,
      onEvent: (event) => {
        receivedReal.push(event.event_id);
      },
    });
    const upstreamCacheMiddleware: RequestHandler = (ev) => {
      ev.headers.set("cache-control", "public, max-age=600");
    };
    const otherOnPost: RequestHandler = (ev) => {
      ev.json(200, { ok: true });
    };

    const qwikCityPlan: QwikCityPlan = {
      serverPlugins: [
        {
          onRequest: createPaymosCsrfGuard({ webhookPaths: ["/api/paymos/webhook"] }),
        },
      ],
      routes: [
        [
          "api/paymos/webhook",
          [
            async () => ({
              onRequest: upstreamCacheMiddleware,
              onPost: webhookOnPost,
            }),
          ],
        ],
        [
          "api/checkout",
          [
            async () => ({
              onPost: otherOnPost,
            }),
          ],
        ],
      ],
      trailingSlash: false,
      basePathname: "/",
    };

    const dummySerializer = {
      _deserializeData: () => undefined,
      _serializeData: async () => "",
      _verifySerializable: () => undefined,
    };

    const runQwikCity = async (
      req: Request,
      checkOrigin: boolean,
    ): Promise<{ status: number; headers: Headers; body: string }> => {
      let resolvedStatus = 0;
      let resolvedHeaders = new Headers();
      const chunks: Uint8Array[] = [];

      const run = await requestHandler(
        {
          mode: "server",
          url: new URL(req.url),
          locale: undefined,
          platform: {},
          request: req,
          env: makeEnv({ PAYMOS_WEBHOOK_SECRET: SECRET_PRIMARY }),
          getClientConn: () => ({}),
          getWritableStream: (status, headers, _cookies, resolve) => {
            resolvedStatus = status;
            resolvedHeaders = new Headers(headers);
            return new WritableStream<Uint8Array>({
              write(chunk) {
                chunks.push(chunk);
              },
              close() {
                resolve(undefined);
              },
            });
          },
        },
        {
          render: async () => ({ html: "", timing: { render: 0, snapshot: 0 }, isStatic: false, prefetchResources: [] }) as never,
          qwikCityPlan,
          checkOrigin,
        },
        dummySerializer as never,
      );
      if (run) {
        await run.completion;
      }
      const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let pos = 0;
      for (const c of chunks) {
        merged.set(c, pos);
        pos += c.byteLength;
      }
      return {
        status: resolvedStatus,
        headers: resolvedHeaders,
        body: new TextDecoder().decode(merged),
      };
    };

    // 1. Default checkOrigin: true blocks Paymos server-to-server webhook with 403 before onPost
    const blockedByDefault = await runQwikCity(
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      }),
      true,
    );
    expect(blockedByDefault.status).toBe(403);
    expect(receivedReal).toEqual([]);

    // 2. checkOrigin: false + createPaymosCsrfGuard allows signed Paymos webhook without Origin
    //    AND clears upstream Cache-Control so response has strictly "no-store" (no duplicate!)
    const okWebhook = await runQwikCity(
      new Request("https://merchant.example/api/paymos/webhook", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        },
        body,
      }),
      false,
    );
    expect(okWebhook.status).toBe(200);
    expect(JSON.parse(okWebhook.body)).toEqual({ received: true });
    expect(okWebhook.headers.get("cache-control")).toBe("no-store");
    expect(okWebhook.headers.get("x-content-type-options")).toBe("nosniff");
    expect(okWebhook.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(receivedReal).toEqual(["evt_qwik_real_rh"]);

    // 3. Cross-site POST to non-webhook route is still blocked with 403 by createPaymosCsrfGuard
    const blockedOther = await runQwikCity(
      new Request("https://merchant.example/api/checkout", {
        method: "POST",
        headers: { origin: "https://attacker.example" },
      }),
      false,
    );
    expect(blockedOther.status).toBe(403);
    expect(JSON.parse(blockedOther.body).code).toBe("csrf_origin_mismatch");

    // 4. Same-origin POST to non-webhook route succeeds
    const allowedOther = await runQwikCity(
      new Request("https://merchant.example/api/checkout", {
        method: "POST",
        headers: { origin: "https://merchant.example" },
      }),
      false,
    );
    expect(allowedOther.status).toBe(200);
    expect(JSON.parse(allowedOther.body)).toEqual({ ok: true });
  });

  it("R10-A5-07: enforces explicit whsec_live_/whsec_test_ matched secret prefix vs strict boolean data.is_test BEFORE dedupStore.tryStart and onEvent", async () => {
    let tryStartCalls = 0;
    let onEventCalls = 0;
    const baseStore = new InMemoryWebhookDedupStore();
    const spyStore = {
      tryStart(eventId: string) {
        tryStartCalls += 1;
        return baseStore.tryStart(eventId);
      },
      markProcessed(eventId: string) {
        return baseStore.markProcessed(eventId);
      },
      release(eventId: string) {
        return baseStore.release(eventId);
      },
    };

    const liveHandler = createPaymosWebhookHandler({
      secret: "whsec_live_qwik_prod",
      nowSeconds: NOW,
      dedupStore: spyStore,
      onEvent: () => {
        onEventCalls += 1;
      },
    });

    const postSigned = async (
      handler: (ev: QwikRequestEventLike) => Promise<void>,
      signingSecret: string,
      data: Record<string, unknown>,
      eventId = "evt_qwik_env",
      env?: QwikEnvGetter,
    ) => {
      const body = JSON.stringify({
        event_id: eventId,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: NOW,
        data,
      });
      const signed = await signPaymosWebhook({ secret: signingSecret, timestamp: NOW, rawBody: body });
      return invokeQwikHandler(
        handler,
        new Request("https://merchant.example/api/paymos/webhook", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
          },
          body,
        }),
        env,
      );
    };

    // 1. whsec_live_* rejects true, missing, null, string, number BEFORE dedupStore.tryStart and onEvent
    for (const badData of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_2" },
      { invoice_id: "inv_3", is_test: null },
      { invoice_id: "inv_4", is_test: "false" },
      { invoice_id: "inv_5", is_test: 0 },
      { invoice_id: "inv_6", is_test: 1 },
    ]) {
      const res = await postSigned(liveHandler, "whsec_live_qwik_prod", badData);
      expect(res.status).toBe(403);
      expect(res.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(await res.json()).toEqual({
        type: "https://paymos.io/docs/errors/codes#environment_mismatch",
        title: "Forbidden",
        status: 403,
        detail: "Webhook event environment does not match the signing secret environment.",
        code: "environment_mismatch",
      });
    }
    expect(tryStartCalls).toBe(0);
    expect(onEventCalls).toBe(0);

    const liveOk = await postSigned(
      liveHandler,
      "whsec_live_qwik_prod",
      { invoice_id: "inv_ok", is_test: false },
      "evt_qwik_live_ok",
    );
    expect(liveOk.status).toBe(200);
    expect(tryStartCalls).toBe(1);
    expect(onEventCalls).toBe(1);

    // 2. Rotated env secrets (PAYMOS_WEBHOOK_SECRET=whsec_live_*, PAYMOS_WEBHOOK_PREVIOUS_SECRET=whsec_test_*)
    //    enforce the EXACT matched secret's prefix before dedup
    let rotTryStarts = 0;
    let rotEvents = 0;
    const rotBase = new InMemoryWebhookDedupStore();
    const rotHandler = createPaymosWebhookHandler({
      nowSeconds: NOW,
      dedupStore: {
        tryStart: (id) => {
          rotTryStarts += 1;
          return rotBase.tryStart(id);
        },
        markProcessed: (id) => rotBase.markProcessed(id),
        release: (id) => rotBase.release(id),
      },
      onEvent: () => {
        rotEvents += 1;
      },
    });

    const rotEnv = makeEnv({
      PAYMOS_WEBHOOK_SECRET: "whsec_live_qwik_new",
      PAYMOS_WEBHOOK_PREVIOUS_SECRET: "whsec_test_qwik_old",
    });

    const rotBad = await postSigned(
      rotHandler,
      "whsec_test_qwik_old",
      { invoice_id: "inv_rot", is_test: false },
      "evt_qwik_rot_bad",
      rotEnv,
    );
    expect(rotBad.status).toBe(403);
    expect(rotTryStarts).toBe(0);
    expect(rotEvents).toBe(0);

    const rotOkPrev = await postSigned(
      rotHandler,
      "whsec_test_qwik_old",
      { invoice_id: "inv_rot", is_test: true },
      "evt_qwik_rot_prev_ok",
      rotEnv,
    );
    expect(rotOkPrev.status).toBe(200);
    const rotOkNew = await postSigned(
      rotHandler,
      "whsec_live_qwik_new",
      { invoice_id: "inv_rot", is_test: false },
      "evt_qwik_rot_new_ok",
      rotEnv,
    );
    expect(rotOkNew.status).toBe(200);
    expect(rotTryStarts).toBe(2);
    expect(rotEvents).toBe(2);

    // 3. Generic unprefixed whsec_* remains backwards compatible without data.is_test
    const genericOk = await postSigned(
      createPaymosWebhookHandler({
        secret: "whsec_generic_qwik",
        nowSeconds: NOW,
        onEvent: () => undefined,
      }),
      "whsec_generic_qwik",
      { invoice_id: "inv_gen" },
      "evt_qwik_gen",
    );
    expect(genericOk.status).toBe(200);
  });
});
