import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { PAYMOS_API_BASE_URL, PAYMOS_TIMESTAMP_HEADER } from "../src/catalog.js";
import { PaymosClient } from "../src/client.js";
import { parseProblemDetails } from "../src/problem.js";
import { buildCanonicalQuery, computeBodyHash, signPaymosRequest } from "../src/signing.js";
import { verifyAndParsePaymosWebhook, verifyPaymosWebhookSignature } from "../src/webhooks.js";

interface ContractFixture {
  readonly base_url: string;
  readonly vectors: {
    readonly post_signing: {
      readonly api_key: string;
      readonly api_secret: string;
      readonly timestamp: string;
      readonly method: string;
      readonly path: string;
      readonly query: string;
      readonly body: string;
      readonly body_sha256: string;
      readonly signature: string;
      readonly authorization: string;
    };
    readonly post_empty_body_signing: {
      readonly api_key: string;
      readonly api_secret: string;
      readonly timestamp: string;
      readonly method: string;
      readonly path: string;
      readonly query: string;
      readonly body: string;
      readonly body_sha256: string;
      readonly signature: string;
      readonly authorization: string;
    };
    readonly get_query_signing: {
      readonly api_key: string;
      readonly api_secret: string;
      readonly timestamp: string;
      readonly method: string;
      readonly path: string;
      readonly query: string;
      readonly body: string;
      readonly signature: string;
    };
    readonly webhook: {
      readonly secret: string;
      readonly timestamp: number;
      readonly now: number;
      readonly tolerance_seconds: number;
      readonly raw_body: string;
      readonly signature: string;
      readonly header: string;
    };
    readonly ton_webhooks: {
      readonly secret: string;
      readonly now: number;
      readonly vectors: ReadonlyArray<{
        readonly name: string;
        readonly event_id: string;
        readonly event_type: string;
        readonly version: number;
        readonly header: string;
        readonly raw_body: string;
        readonly expect: ReadonlyArray<{
          readonly path: readonly string[];
          readonly value: unknown;
        }>;
      }>;
    };
    readonly problem_details: {
      readonly flat: Record<string, unknown>;
      readonly multi: Record<string, unknown>;
    };
    readonly invoices: {
      readonly create_single_product: {
        readonly body: Record<string, unknown>;
        readonly response: Record<string, unknown>;
      };
      readonly create_multi_product: {
        readonly body: Record<string, unknown>;
        readonly response: Record<string, unknown>;
      };
      readonly legacy_without_products: {
        readonly body: Record<string, unknown>;
        readonly response: Record<string, unknown>;
      };
      readonly null_products: {
        readonly body: Record<string, unknown>;
        readonly response: Record<string, unknown>;
      };
    };
    readonly refunds: {
      readonly create: {
        readonly body: Record<string, unknown>;
        readonly rejected_fields: readonly string[];
      };
      readonly overpayment: {
        readonly body: Record<string, unknown>;
      };
    };
  };
}

const contract: ContractFixture = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "fixtures", "contract.json"), "utf8"),
);

function readPath(obj: Record<string, unknown>, path: readonly string[]): unknown {
  let current: unknown = obj;
  for (const key of path) {
    if (current === null || typeof current !== "object") {
      return undefined;
    }
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

describe("Paymos SDK Conformance Vectors (20/20 cryptographic vectors + wire contracts)", () => {
  it("pins canonical base_url to https://api.paymos.io", () => {
    expect(contract.base_url).toBe("https://api.paymos.io");
    expect(PAYMOS_API_BASE_URL).toBe(contract.base_url);
  });

  it("Vector 1/20: post_signing matches exact SHA-256 body hash, HMAC-SHA256 base64 signature, and Authorization header", async () => {
    const vec = contract.vectors.post_signing;
    const bodyHash = await computeBodyHash(vec.body);
    expect(bodyHash).toBe(vec.body_sha256);

    const signed = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(signed.bodyHash).toBe(vec.body_sha256);
    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(signed.signature).toBe(vec.signature);
    expect(signed.authorization).toBe(vec.authorization);
    expect(signed.headers.Authorization).toBe(vec.authorization);
    expect(signed.headers[PAYMOS_TIMESTAMP_HEADER]).toBe(vec.timestamp);
  });

  it("Vector 2/20: post_empty_body_signing uses empty string body_hash (never sha256(''))", async () => {
    const vec = contract.vectors.post_empty_body_signing;
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");
    expect(await computeBodyHash(undefined)).toBe("");

    const signed = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.stringToSign.endsWith("\n")).toBe(true);
    expect(signed.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(signed.signature).toBe(vec.signature);
    expect(signed.authorization).toBe(vec.authorization);
  });

  it("Vector 3/20: get_query_signing builds RFC 3986 sorted query and matches signature", async () => {
    const vec = contract.vectors.get_query_signing;
    const canonicalQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonicalQuery).toBe(vec.query);

    const signed = await signPaymosRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: canonicalQuery,
      body: vec.body,
    });

    expect(signed.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
    expect(signed.signature).toBe(vec.signature);
  });

  it("Vector 4/20: canonical multi-v1 webhook signature verification", async () => {
    const vec = contract.vectors.webhook;
    const verified = await verifyPaymosWebhookSignature({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });

    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.matchedSignature).toBe(
        "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      );
      expect(verified.matchedSignature).toBe(vec.signature);
      expect(verified.matchedIndex).toBe(1);
      expect(verified.signatureCount).toBe(2);
      expect(verified.timestamp).toBe(vec.timestamp);
    }

    const parsed = await verifyAndParsePaymosWebhook({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.event.event_id).toBe("evt_123");
      expect(parsed.event.event_type).toBe("invoice.paid");
    }
  });

  it("Vectors 5-20/20: verifies all 16 TON webhook vectors (raw, friendly, v1, v2)", async () => {
    const { secret, now, vectors } = contract.vectors.ton_webhooks;
    expect(vectors.length).toBe(16);

    for (const vec of vectors) {
      const result = await verifyAndParsePaymosWebhook({
        secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: now,
        toleranceSeconds: 300,
      });

      expect(result.ok, `TON vector ${vec.name} should verify`).toBe(true);
      if (result.ok) {
        expect(result.event.event_id).toBe(vec.event_id);
        expect(result.event.event_type).toBe(vec.event_type);
        expect(result.event.version).toBe(vec.version);
        for (const assertion of vec.expect) {
          expect(
            readPath(result.event.data, assertion.path),
            `${vec.name} data.${assertion.path.join(".")}`,
          ).toEqual(assertion.value);
        }
      }
    }
  });

  it("parses both flat and multi-error RFC 9457 Problem Details fixtures", () => {
    const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
    expect(flat?.status).toBe(409);
    expect(flat?.code).toBe("conflict");
    expect(flat?.field).toBe("client_request_id");

    const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
    expect(multi?.status).toBe(400);
    expect(multi?.code).toBe("validation_failed");
    expect(multi?.errors).toEqual([
      { code: "field_required", field: "address", message: "Required." },
    ]);
  });

  it("sends canonical invoice products wire shapes and rejects forbidden refund fields", async () => {
    const capturedBodies: string[] = [];
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      clock: () => 1_700_000_000_000,
      retry: false,
      fetch: async (_url, init) => {
        capturedBodies.push(String(init?.body ?? ""));
        return new Response(
          JSON.stringify(contract.vectors.invoices.create_single_product.response),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      },
    });

    await client.invoices.create({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      external_order_id: "order-product-single",
      products: [
        {
          title: "Studio Pro",
          description: "One-month access",
          quantity: 2,
          unit_amount: "24.50",
        },
      ],
    });
    expect(JSON.parse(capturedBodies[0]!)).toEqual(
      contract.vectors.invoices.create_single_product.body,
    );

    await client.invoices.create({
      project_id: "prj_1",
      amount: "59.00",
      currency: "USD",
      external_order_id: "order-product-multi",
      products: [
        {
          title: "Studio Pro",
          description: "One-month access",
          quantity: 2,
          unit_amount: "24.50",
        },
        {
          title: "Priority Support",
          description: null,
          quantity: 1,
          unit_amount: "12.00",
        },
      ],
    });
    expect(JSON.parse(capturedBodies[1]!)).toEqual(
      contract.vectors.invoices.create_multi_product.body,
    );

    await client.invoices.create({
      project_id: "prj_1",
      amount: "30.00",
      currency: "USD",
      external_order_id: "order-null-products-1",
      products: null,
    });
    expect(JSON.parse(capturedBodies[2]!)).toEqual(contract.vectors.invoices.null_products.body);

    for (const forbiddenField of contract.vectors.refunds.create.rejected_fields) {
      await expect(
        client.refunds.create({
          invoice_id: "inv_74BPZFhr9qy9Uz2fbRkdJX",
          mode: "full",
          external_order_id: "refund-order-1",
          [forbiddenField]: "invalid",
        } as unknown as Parameters<typeof client.refunds.create>[0]),
      ).rejects.toThrow(forbiddenField);
    }
  });
});
