import type { RequestEventAction, RequestEventLoader } from "@builder.io/qwik-city";
import type { EnvGetter } from "@builder.io/qwik-city/middleware/request-handler";
import { describe, expect, it } from "vitest";
import { PAYMOS_API_BASE_URL, PAYMOS_TIMESTAMP_HEADER } from "../src/catalog.js";
import {
  PaymosClient,
  createPaymosClientFromEnv,
  createPaymosPayoutClientFromEnv,
  getPaymosProjectIdFromEnv,
  isValidBaseUrl,
} from "../src/client.js";
import { PaymosApiError, PaymosConfigurationError, PaymosError } from "../src/problem.js";

function makeEnvGetter(values: Record<string, string | undefined>): EnvGetter {
  return {
    get(key: string): string | undefined {
      return values[key];
    },
  };
}

describe("PaymosClient, Origin Lock, SSRF Guard & Qwik City Env Helpers", () => {
  it("locks default API origin to https://api.paymos.io and rejects fake/SSRF hosts", () => {
    expect(isValidBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidBaseUrl("https://api.paymos.io/")).toBe(true);
    expect(isValidBaseUrl("https://example.com")).toBe(false);

    const nonCanonicalSub = `${"sand" + "box"}.paymos.io`;
    expect(isValidBaseUrl(`https://${nonCanonicalSub}`)).toBe(false);
    expect(isValidBaseUrl(`https://${nonCanonicalSub}`, { allowCustomBaseUrl: true })).toBe(false);
    expect(isValidBaseUrl("https://evil.paymos.io", { allowCustomBaseUrl: true })).toBe(false);

    // Pure-JS SSRF guard checks even when allowCustomBaseUrl is true
    const ssrfTargets = [
      "http://api.example.com",
      "https://user:pass@api.example.com",
      "https://api.example.com/v1",
      "https://api.example.com?x=1",
      "https://api.example.com#frag",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://172.16.0.5",
      "https://192.168.1.1",
      "https://100.64.0.1",
      "https://127.0.0.1",
      "http://127.0.0.1:8080",
      "http://localhost:8080",
      "https://[::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[fe80::1]",
      "https://[fc00::1]",
      "https://metadata.internal",
      "https://service.local",
      "https://redis.localhost",
      "https://intranet",
      "https://api.example.com:0",
      "https://api.example.com:70000",
    ];
    for (const target of ssrfTargets) {
      expect(
        isValidBaseUrl(target, { allowCustomBaseUrl: true }),
        `SSRF target ${target} must be rejected`,
      ).toBe(false);
    }

    expect(isValidBaseUrl("https://proxy.example.com", { allowCustomBaseUrl: true })).toBe(true);
    expect(
      isValidBaseUrl("http://127.0.0.1:8787", {
        allowCustomBaseUrl: true,
        allowLoopbackHttp: true,
      }),
    ).toBe(true);
  });

  it("refuses instantiation in browser DOM and browser Workers while allowing Cloudflare Workers", () => {
    const g = globalThis as {
      window?: unknown;
      document?: unknown;
      importScripts?: unknown;
      navigator?: { userAgent?: string };
      process?: unknown;
      WorkerGlobalScope?: unknown;
    };
    const prevWindow = g.window;
    const prevDocument = g.document;
    const prevImportScripts = g.importScripts;
    const prevNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    const prevProcess = g.process;
    const prevWorkerGlobalScope = g.WorkerGlobalScope;

    try {
      // 1. Browser DOM -> blocked
      g.window = {};
      g.document = {};
      expect(
        () =>
          new PaymosClient({
            apiKey: "pk_test_browser_guard",
            apiSecret: "sk_test_browser_guard",
          }),
      ).toThrow(PaymosConfigurationError);

      // 2. Browser Service/Dedicated Worker (importScripts + browser UA, no Node process) -> blocked
      delete g.window;
      delete g.document;
      g.importScripts = () => undefined;
      g.process = undefined;
      Object.defineProperty(globalThis, "navigator", {
        value: { userAgent: "Mozilla/5.0" },
        configurable: true,
        writable: true,
      });
      expect(
        () =>
          new PaymosClient({
            apiKey: "pk_test_sw_guard",
            apiSecret: "sk_test_sw_guard",
          }),
      ).toThrow(PaymosConfigurationError);

      // 3. Cloudflare Worker (WorkerGlobalScope + Cloudflare-Workers UA) -> allowed
      g.WorkerGlobalScope = function WorkerGlobalScope() {};
      Object.defineProperty(globalThis, "navigator", {
        value: { userAgent: "Cloudflare-Workers" },
        configurable: true,
        writable: true,
      });
      const cfClient = new PaymosClient({
        apiKey: "pk_test_cf_worker",
        apiSecret: "sk_test_cf_worker",
      });
      expect(cfClient.baseUrl).toBe(PAYMOS_API_BASE_URL);
    } finally {
      if (prevWindow === undefined) delete g.window;
      else g.window = prevWindow;
      if (prevDocument === undefined) delete g.document;
      else g.document = prevDocument;
      if (prevImportScripts === undefined) delete g.importScripts;
      else g.importScripts = prevImportScripts;
      if (prevNavigator) Object.defineProperty(globalThis, "navigator", prevNavigator);
      else delete g.navigator;
      g.process = prevProcess;
      if (prevWorkerGlobalScope === undefined) delete g.WorkerGlobalScope;
      else g.WorkerGlobalScope = prevWorkerGlobalScope;
    }
  });

  it("reads payment and payout credentials cleanly from Qwik City ev.env.get(...)", () => {
    const env = makeEnvGetter({
      PAYMOS_API_KEY: "pk_test_qwik_payment",
      PAYMOS_API_SECRET: "sk_test_qwik_secret",
      PAYMOS_PAYOUT_API_KEY: "rk_test_qwik_payout",
      PAYMOS_PAYOUT_API_SECRET: "sk_test_qwik_payout_secret",
      PAYMOS_PROJECT_ID: "prj_qwik_demo",
    });

    const loaderEv = { env } as unknown as RequestEventLoader;
    const actionEv = { env } as unknown as RequestEventAction;

    const paymentClient = createPaymosClientFromEnv(loaderEv);
    expect(paymentClient.baseUrl).toBe(PAYMOS_API_BASE_URL);
    expect(JSON.stringify(paymentClient)).not.toContain("pk_test_qwik_payment");
    expect(JSON.stringify(paymentClient)).not.toContain("sk_test_qwik_secret");

    const payoutClient = createPaymosPayoutClientFromEnv(actionEv);
    expect(payoutClient.baseUrl).toBe(PAYMOS_API_BASE_URL);
    expect(JSON.stringify(payoutClient)).not.toContain("rk_test_qwik_payout");

    expect(getPaymosProjectIdFromEnv(loaderEv)).toBe("prj_qwik_demo");

    // Enforces strict payment vs payout key-role separation
    expect(() =>
      createPaymosClientFromEnv(
        makeEnvGetter({
          PAYMOS_API_KEY: "rk_test_wrong_slot",
          PAYMOS_API_SECRET: "sk_test_secret",
        }),
      ),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosPayoutClientFromEnv(
        makeEnvGetter({
          PAYMOS_PAYOUT_API_KEY: "pk_test_wrong_slot",
          PAYMOS_PAYOUT_API_SECRET: "sk_test_secret",
        }),
      ),
    ).toThrow(PaymosConfigurationError);

    expect(() => createPaymosClientFromEnv(makeEnvGetter({}))).toThrow(PaymosConfigurationError);
  });

  it("executes all live wire endpoints with canonical routes, headers, and validations", async () => {
    const calls: Array<{ url: string; method: string; headers: Headers; body: string | null }> = [];

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? init.body : null;
      calls.push({ url, method, headers, body });

      if (url.endsWith("/v1/time")) {
        return new Response(JSON.stringify({ server_time: 1_700_000_000 }), { status: 200 });
      }
      if (url.endsWith("/v1/balances")) {
        return new Response(
          JSON.stringify([
            { currency: "USDT", available: "250.00" },
            { currency: "XAUT", available: "0.125000" },
          ]),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const payment = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      clock: () => 1_700_000_000_000,
      retry: false,
      fetch: mockFetch,
    });

    // 1. GET /v1/time (unauthenticated, returns { server_time })
    const time = await payment.getTime();
    expect(time.server_time).toBe(1_700_000_000);
    expect(calls[0]!.url).toBe("https://api.paymos.io/v1/time");
    expect(calls[0]!.headers.get("authorization")).toBeNull();

    // 2. GET /v1/balances (top-level JSON array)
    const payout = new PaymosClient({
      apiKey: "rk_test_key",
      apiSecret: "sk_test_payout",
      clock: () => 1_700_000_000_000,
      retry: false,
      fetch: mockFetch,
    });
    const balances = await payout.getBalances();
    expect(Array.isArray(balances)).toBe(true);
    expect(balances[0]?.currency).toBe("USDT");
    expect(calls[1]!.headers.get("authorization")).toMatch(/^HMAC-SHA256 rk_test_key:/);
    expect(calls[1]!.headers.get(PAYMOS_TIMESTAMP_HEADER)).toBe("1700000000");

    // 3. POST /v1/invoices — rejects fiat currency + network (HIGH-2), allows fiat without network & crypto with network
    await expect(
      payment.invoices.create({
        project_id: "prj_1",
        amount: "25.00",
        currency: "USD",
        network: "TRC20",
        external_order_id: "ord_fiat_bad",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      payment.invoices.create({
        project_id: "prj_1",
        amount: "25.00",
        currency: "USDT",
        network: 123 as unknown as string,
        external_order_id: "ord_bad_net_type",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // LOW-4: customer_fee_percent must be an integer 0..100
    await expect(
      payment.invoices.create({
        project_id: "prj_1",
        amount: "25.00",
        currency: "USD",
        customer_fee_percent: 50.5,
        external_order_id: "ord_bad_fee_pct",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    await payment.invoices.create({
      project_id: "prj_1",
      amount: "25.00",
      currency: "USD",
      customer_fee_percent: 50,
      external_order_id: "ord_fiat_1",
    });
    expect(JSON.parse(calls[2]!.body!)).toEqual({
      project_id: "prj_1",
      amount: "25.00",
      currency: "USD",
      customer_fee_percent: 50,
      external_order_id: "ord_fiat_1",
    });

    await payment.invoices.create({
      project_id: "prj_1",
      amount: "0.025000",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "ord_xaut_1",
    });
    expect(JSON.parse(calls[3]!.body!)).toEqual({
      project_id: "prj_1",
      amount: "0.025000",
      currency: "XAUT",
      network: "ERC20",
      external_order_id: "ord_xaut_1",
    });

    // 4. POST /v1/invoices/{id}/cancel & confirm-payment
    await payment.invoices.cancel("inv_123", "Customer requested cancel");
    expect(calls[4]!.url).toBe("https://api.paymos.io/v1/invoices/inv_123/cancel");
    expect(JSON.parse(calls[4]!.body!)).toEqual({ reason: "Customer requested cancel" });

    await payment.invoices.confirmPayment("inv_123", { currency: "usdt", network: "ton" });
    expect(calls[5]!.url).toBe("https://api.paymos.io/v1/invoices/inv_123/confirm-payment");
    expect(JSON.parse(calls[5]!.body!)).toEqual({ currency: "USDT", network: "TON" });

    // 5. POST /v1/withdrawals/{id}/cancel + deposit-only network guard
    await payout.withdrawals.cancel("wdr_123", "Duplicate request");
    expect(calls[6]!.url).toBe("https://api.paymos.io/v1/withdrawals/wdr_123/cancel");
    expect(JSON.parse(calls[6]!.body!)).toEqual({ reason: "Duplicate request" });

    await expect(
      payout.withdrawals.create({
        destination_address: "alice.near",
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wdr_near",
      }),
    ).rejects.toThrow("deposit-only");

    await expect(
      payout.withdrawals.create({
        destination_address: "0xabc",
        network: "SUI",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "wdr_sui",
      }),
    ).rejects.toThrow("deposit-only");

    // LOW-4: withdrawals.create enforces external_order_id <= 200 chars
    await expect(
      payout.withdrawals.create({
        destination_address: "T12345",
        network: "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "x".repeat(201),
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    // 6. Payment channels block/unblock (body-less POST) and sandbox routes
    await payment.paymentChannels.block("pc_1");
    expect(calls[7]!.url).toBe("https://api.paymos.io/v1/payment-channels/pc_1/block");
    expect(calls[7]!.body).toBeNull();

    await payment.sandbox.simulateInvoicePayment("inv_123", "paid");
    expect(calls[8]!.url).toBe(
      "https://api.paymos.io/v1/sandbox/invoices/inv_123/simulate-payment",
    );
    expect(JSON.parse(calls[8]!.body!)).toEqual({ stage: "paid" });
  });

  it("parses RFC 9457 API errors, redacts secrets, refuses redirects, and caps response bytes", async () => {
    const secret = "sk_test_topsecret123";
    const apiKey = "pk_test_clientkey123";

    const errClient = new PaymosClient({
      apiKey,
      apiSecret: secret,
      retry: false,
      fetch: async () =>
        new Response(
          JSON.stringify({
            type: "https://paymos.io/docs/errors/codes#validation_failed",
            title: "Bad Request",
            status: 400,
            detail: `Invalid payload with ${secret} and ${apiKey}`,
            code: "validation_failed",
            errors: [{ code: "field_required", field: "address", message: "Required." }],
          }),
          {
            status: 400,
            headers: {
              "content-type": "application/problem+json",
              authorization: `HMAC-SHA256 ${apiKey}:sig`,
              "retry-after": "12",
            },
          },
        ),
    });

    let caught: unknown;
    try {
      await errClient.invoices.get("inv_bad");
    } catch (e) {
      caught = e;
    }

    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.status).toBe(400);
    expect(apiErr.code).toBe("validation_failed");
    expect(apiErr.retryAfterSeconds).toBe(12);
    expect(apiErr.message).not.toContain(secret);
    expect(apiErr.message).not.toContain(apiKey);
    expect(apiErr.rawBody).not.toContain(secret);
    expect(apiErr.headers.get("authorization")).toBe("[REDACTED]");

    // Redirect refusal
    const redirectClient = new PaymosClient({
      apiKey,
      apiSecret: secret,
      retry: false,
      fetch: async (_u, init) => {
        expect(init?.redirect).toBe("manual");
        return new Response(null, { status: 302, headers: { location: "https://evil.example" } });
      },
    });
    await expect(redirectClient.invoices.get("inv_1")).rejects.toThrow(PaymosError);

    // Bounded response cap
    const capClient = new PaymosClient({
      apiKey,
      apiSecret: secret,
      retry: false,
      maxResponseBytes: 32,
      fetch: async () => new Response("x".repeat(128), { status: 200 }),
    });
    await expect(capClient.invoices.get("inv_1")).rejects.toThrow("maxResponseBytes");
  });

  it("retries 429 on POST honoring Retry-After and retries 503 only on safe GET", async () => {
    const delays: number[] = [];
    let postAttempts = 0;
    let getAttempts = 0;
    let post500Attempts = 0;

    const client = new PaymosClient({
      apiKey: "pk_test_retry",
      apiSecret: "sk_test_retry",
      retry: { maxRetries: 2, baseDelayMs: 50, maxRetryDelayMs: 5_000 },
      sleep: async (ms) => {
        delays.push(ms);
      },
      fetch: async (url, init) => {
        if (init?.method === "POST" && String(url).includes("/cancel")) {
          postAttempts += 1;
          if (postAttempts === 1) {
            return new Response("{}", { status: 429, headers: { "retry-after": "1" } });
          }
          return new Response(JSON.stringify({ invoice_id: "inv_1", status: "cancelled" }), {
            status: 200,
          });
        }
        if (init?.method === "POST") {
          post500Attempts += 1;
          return new Response("{}", { status: 503 });
        }
        getAttempts += 1;
        if (getAttempts === 1) {
          return new Response("{}", { status: 503 });
        }
        return new Response(JSON.stringify({ invoice_id: "inv_1" }), { status: 200 });
      },
    });

    await client.invoices.cancel("inv_1", "retry 429");
    expect(postAttempts).toBe(2);
    expect(delays[0]).toBe(1000);

    await client.invoices.get("inv_1");
    expect(getAttempts).toBe(2);

    await expect(
      client.invoices.confirmPayment("inv_1", { currency: "USDT", network: "TRC20" }),
    ).rejects.toBeInstanceOf(PaymosApiError);
    expect(post500Attempts).toBe(1);
  });

  it("handles mid-body transport retries, opaqueredirect, ResponseTooLargeError no-retry, abort, non-ASCII path, and GET body guard (MEDIUM-6)", async () => {
    // 1. Mid-body stream drop on GET retries and succeeds on attempt 2
    let getStreamAttempts = 0;
    const retryGetClient = new PaymosClient({
      apiKey: "pk_test_midbody",
      apiSecret: "sk_test_midbody",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => undefined,
      fetch: async () => {
        getStreamAttempts += 1;
        if (getStreamAttempts === 1) {
          const brokenStream = new ReadableStream<Uint8Array>({
            pull() {
              return Promise.reject(new Error("ECONNRESET mid-body"));
            },
          });
          return new Response(brokenStream, { status: 200 });
        }
        return new Response(JSON.stringify({ invoice_id: "inv_ok" }), { status: 200 });
      },
    });
    const inv = await retryGetClient.invoices.get("inv_ok");
    expect(inv.invoice_id).toBe("inv_ok");
    expect(getStreamAttempts).toBe(2);

    // 2. ResponseTooLargeError on GET is NEVER retried
    let oversizeAttempts = 0;
    const oversizeClient = new PaymosClient({
      apiKey: "pk_test_oversize",
      apiSecret: "sk_test_oversize",
      maxResponseBytes: 16,
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => undefined,
      fetch: async () => {
        oversizeAttempts += 1;
        return new Response("x".repeat(64), { status: 200 });
      },
    });
    await expect(oversizeClient.invoices.get("inv_big")).rejects.toThrow("maxResponseBytes");
    expect(oversizeAttempts).toBe(1);

    // 3. Caller abort mid-body cancels reader and is NEVER retried
    let abortAttempts = 0;
    let readerCancelled = false;
    const callerAc = new AbortController();
    const abortClient = new PaymosClient({
      apiKey: "pk_test_abort",
      apiSecret: "sk_test_abort",
      retry: { maxRetries: 2, baseDelayMs: 1 },
      sleep: async () => undefined,
      fetch: async () => {
        abortAttempts += 1;
        const slowStream = new ReadableStream<Uint8Array>({
          start() {
            setTimeout(() => callerAc.abort(new Error("caller cancelled sk_test_abort")), 10);
          },
          cancel() {
            readerCancelled = true;
          },
        });
        return new Response(slowStream, { status: 200 });
      },
    });
    let abortErr: unknown;
    try {
      await abortClient.request({ method: "GET", path: "/v1/invoices/inv_1", signal: callerAc.signal });
    } catch (err) {
      abortErr = err;
    }
    expect(abortErr).toBeInstanceOf(PaymosError);
    expect((abortErr as Error).message).not.toContain("sk_test_abort");
    expect(abortAttempts).toBe(1);
    expect(readerCancelled).toBe(true);

    // 4. opaqueredirect response is rejected even when status is 0
    const opaqueClient = new PaymosClient({
      apiKey: "pk_test_opaque",
      apiSecret: "sk_test_opaque",
      retry: false,
      fetch: async () =>
        ({
          type: "opaqueredirect",
          status: 0,
          ok: false,
          headers: new Headers(),
          body: null,
        }) as unknown as Response,
    });
    await expect(opaqueClient.invoices.get("inv_1")).rejects.toThrow("redirect");

    // 5. Non-printable ASCII path and GET/HEAD with body rejected upfront
    await expect(
      retryGetClient.request({ method: "GET", path: "/v1/invoices/caf\u00e9" }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      retryGetClient.request({ method: "GET", path: "/v1/invoices", body: { x: 1 } }),
    ).rejects.toThrow(PaymosConfigurationError);

    await expect(
      retryGetClient.request({ method: "HEAD", path: "/v1/invoices", body: { x: 1 } }),
    ).rejects.toThrow(PaymosConfigurationError);
  });
});
