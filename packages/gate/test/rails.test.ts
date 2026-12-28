import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
  evaluateAction,
  guardStripeAction,
  exportReceipts,
  buildStripeEnvelope,
  PogDeniedError,
  type ActionEnvelope,
} from "../src/index.js";

const receipt = (decision: "ALLOW" | "DENY", breachCodes: string[] = []) => ({
  payload: {
    receiptId: "rcpt_rail",
    tenantId: "t",
    chainId: 0,
    wallet: "acct_123",
    decision,
    actionHash: "00",
    cumulativeSpentUsdc: 0,
    remainingCapUsdc: 10000,
    breachCodes,
    timestampMs: 1,
    engine: "pog-gate-wasm@1.2.0",
  },
  signature: "cd".repeat(64),
  publicKeyHex: "b8ec7199a0c5cd50653c7c43a4324832f9a80b7203b68e5bdd317f28dd29db99",
  algorithm: "Ed25519" as const,
});

type Call = { url: string; init: RequestInit };
let calls: Call[] = [];
const realFetch = globalThis.fetch;

function mockFetch(handler: (url: string, init: RequestInit) => Promise<Response> | Response) {
  globalThis.fetch = (async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init: init ?? {} });
    return handler(url, init ?? {});
  }) as typeof fetch;
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const config = { apiKey: "pog_test_key", baseUrl: "https://cloud.example.test/" };
const payout = {
  accountId: "acct_123",
  actionType: "payout" as const,
  target: "ba_dest_456",
  amountMinor: 25_000,
  currency: "usd",
  idempotencyKey: "idem-1",
};

beforeEach(() => {
  calls = [];
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("guardStripeAction", () => {
  it("ALLOW path executes callback and returns signed receipt", async () => {
    mockFetch(() => json({ allowed: true, decision: "ALLOW", receiptId: "rcpt_rail", receipt: receipt("ALLOW"), rail: "stripe" }));
    let executed = 0;
    const out = await guardStripeAction(config, payout, async (evaluation) => {
      executed++;
      assert.equal(evaluation.decision, "ALLOW");
      return { id: "po_1" };
    });
    assert.equal(executed, 1);
    assert.deepEqual(out.result, { id: "po_1" });
    assert.equal(out.evaluation.decision, "ALLOW");
    assert.equal(out.receipt?.signature, "cd".repeat(64));
    assert.equal(out.evaluation.signature, "cd".repeat(64));

    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.url, "https://cloud.example.test/v1/evaluate");
    const headers = calls[0]!.init.headers as Record<string, string>;
    assert.equal(headers.authorization, "Bearer pog_test_key");
    assert.equal(headers["x-idempotency-key"], "idem-1");
    const body = JSON.parse(String(calls[0]!.init.body));
    assert.deepEqual(body, {
      rail: "stripe",
      accountId: "acct_123",
      actionType: "payout",
      target: "ba_dest_456",
      amountMinor: 25000,
      currency: "USD",
      idempotencyKey: "idem-1",
    });
  });

  it("supports transfers, issuing authorizations, and refunds with default actionType payout", async () => {
    mockFetch(() => json({ allowed: true, decision: "ALLOW", receipt: receipt("ALLOW") }));
    for (const actionType of ["transfer", "issuing_authorization", "refund"] as const) {
      await guardStripeAction(config, { ...payout, actionType }, () => "ok");
    }
    await guardStripeAction(config, { accountId: "a", target: "t", amountMinor: 1, currency: "eur" }, () => "ok");
    const types = calls.map((c) => JSON.parse(String(c.init.body)).actionType);
    assert.deepEqual(types, ["transfer", "issuing_authorization", "refund", "payout"]);
    assert.equal(JSON.parse(String(calls[3]!.init.body)).currency, "EUR");
    assert.equal(buildStripeEnvelope({ ...payout, rail: "card" }).rail, "card");
  });

  it("DENY path throws PogDeniedError preserving breachCodes, receipt, decision and never invokes callback", async () => {
    mockFetch(() =>
      json({ allowed: false, decision: "DENY", receipt: receipt("DENY", ["PER_TX_CAP_EXCEEDED"]), reason_code: "PER_TX_CAP_EXCEEDED" })
    );
    let executed = 0;
    await assert.rejects(
      guardStripeAction(config, payout, () => {
        executed++;
        return "should not run";
      }),
      (err: unknown) => {
        assert.ok(err instanceof PogDeniedError);
        assert.equal(err.decision, "DENY");
        assert.deepEqual(err.breachCodes, ["PER_TX_CAP_EXCEEDED"]);
        assert.equal(err.reasonCode, "PER_TX_CAP_EXCEEDED");
        assert.equal(err.receipt?.payload.decision, "DENY");
        return true;
      }
    );
    assert.equal(executed, 0);
  });

  it("fails closed on network error and never invokes callback", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    let executed = 0;
    await assert.rejects(
      guardStripeAction(config, payout, () => {
        executed++;
      }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
    assert.equal(executed, 0);
  });

  it("fails closed on HTTP 500 and never invokes callback", async () => {
    mockFetch(() => json({ error: "boom" }, 500));
    let executed = 0;
    await assert.rejects(
      guardStripeAction(config, payout, () => {
        executed++;
      }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED" && err.statusCode === 500
    );
    assert.equal(executed, 0);
  });

  it("failClosed: false executes callback on network error with pogFailOpen flag", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    const out = await guardStripeAction({ ...config, failClosed: false }, payout, (e) => e.pogFailOpen);
    assert.equal(out.result, true);
    assert.equal(out.receipt, null);
  });

  it("HTTP 401 always throws and never invokes callback", async () => {
    mockFetch(() => json({ error: "invalid_api_key" }, 401));
    let executed = 0;
    await assert.rejects(
      guardStripeAction({ ...config, failClosed: false }, payout, () => {
        executed++;
      }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_HTTP_401"
    );
    assert.equal(executed, 0);
  });
});

describe("evaluateAction", () => {
  it("evaluates card rail issuing authorizations and returns DENY without throwing", async () => {
    mockFetch(() => json({ allowed: false, decision: "DENY", breachCodes: ["MERCHANT_NOT_ALLOWLISTED"], receipt: receipt("DENY", ["MERCHANT_NOT_ALLOWLISTED"]) }));
    const envelope: ActionEnvelope = {
      rail: "card",
      accountId: "ich_1",
      actionType: "issuing_authorization",
      target: "merchant_abc",
      amountMinor: 4200,
      currency: "cad",
    };
    const res = await evaluateAction(config, envelope);
    assert.equal(res.decision, "DENY");
    assert.equal(res.allowed, false);
    assert.deepEqual(res.breachCodes, ["MERCHANT_NOT_ALLOWLISTED"]);
    assert.equal(res.rail, "card");
    assert.equal(JSON.parse(String(calls[0]!.init.body)).currency, "CAD");
    assert.equal(JSON.parse(String(calls[0]!.init.body)).rail, "card");
  });

  it("evaluates api rail calls and returns ALLOW with receipt", async () => {
    mockFetch(() => json({ allowed: true, decision: "ALLOW", receipt: receipt("ALLOW"), signature: "ef".repeat(64) }));
    const res = await evaluateAction(config, {
      rail: "api",
      accountId: "svc_1",
      actionType: "api_call",
      target: "https://api.example.test/v1/charge",
      amountMinor: 0,
      currency: "USD",
      metadata: { tool: "billing" },
    });
    assert.equal(res.decision, "ALLOW");
    assert.equal(res.signature, "ef".repeat(64));
    assert.equal(res.receiptId, "rcpt_rail");
    assert.deepEqual(res.breachCodes, []);
  });

  it("fails closed on network error and 503 by default", async () => {
    mockFetch(() => {
      throw new Error("ECONNRESET");
    });
    await assert.rejects(
      evaluateAction(config, { rail: "api", accountId: "s", actionType: "api_call", target: "x", amountMinor: 0, currency: "USD" }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
    mockFetch(() => json({}, 503));
    await assert.rejects(
      evaluateAction(config, { rail: "card", accountId: "s", actionType: "issuing_authorization", target: "x", amountMinor: 1, currency: "USD" }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
  });

  it("failClosed: false returns flagged fail-open ALLOW on network error", async () => {
    mockFetch(() => {
      throw new Error("ECONNRESET");
    });
    const res = await evaluateAction({ ...config, failClosed: false }, { rail: "api", accountId: "s", actionType: "api_call", target: "x", amountMinor: 0, currency: "USD" });
    assert.equal(res.decision, "ALLOW");
    assert.equal(res.pogFailOpen, true);
  });

  it("rejects unrecognizable 2xx responses and invalid envelopes (fail-closed)", async () => {
    mockFetch(() => json({ hello: "world" }));
    await assert.rejects(
      evaluateAction(config, { rail: "api", accountId: "s", actionType: "api_call", target: "x", amountMinor: 0, currency: "USD" }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_INVALID_RESPONSE"
    );
    await assert.rejects(
      evaluateAction(config, { rail: "evm" as never, accountId: "s", actionType: "api_call", target: "x", amountMinor: 0, currency: "USD" }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_INVALID_ENVELOPE"
    );
    await assert.rejects(evaluateAction({ apiKey: "" }, { rail: "api", accountId: "s", actionType: "api_call", target: "x", amountMinor: 0, currency: "USD" }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_API_KEY_REQUIRED");
  });
});

describe("exportReceipts", () => {
  it("fetches rail jsonl export", async () => {
    mockFetch(() => new Response('{"receiptId":"r1"}\n{"receiptId":"r2"}\n', { status: 200, headers: { "content-type": "application/x-ndjson" } }));
    const out = await exportReceipts(config, { rail: "stripe", accountId: "acct_123", format: "jsonl" });
    assert.equal(calls[0]!.url, "https://cloud.example.test/v1/receipts/rail/stripe/acct_123/export?format=jsonl");
    assert.equal(calls[0]!.init.method, "GET");
    assert.equal((calls[0]!.init.headers as Record<string, string>).authorization, "Bearer pog_test_key");
    assert.equal(out.format, "jsonl");
    assert.equal(out.body.trim().split("\n").length, 2);
  });

  it("fetches rail csv export", async () => {
    mockFetch(() => new Response("receiptId,decision\nr1,ALLOW\n", { status: 200, headers: { "content-type": "text/csv" } }));
    const out = await exportReceipts(config, { rail: "card", accountId: "ich 1", format: "csv" });
    assert.equal(calls[0]!.url, "https://cloud.example.test/v1/receipts/rail/card/ich%201/export?format=csv");
    assert.equal(out.contentType, "text/csv");
    assert.match(out.body, /^receiptId,decision/);
  });

  it("fetches EVM wallet export by chainId and wallet (default jsonl)", async () => {
    mockFetch(() => new Response("", { status: 200 }));
    await exportReceipts(config, { chainId: 8453, wallet: "0x2222222222222222222222222222222222222222", limit: 100 });
    assert.equal(
      calls[0]!.url,
      "https://cloud.example.test/v1/receipts/8453/0x2222222222222222222222222222222222222222/export?format=jsonl&limit=100"
    );
  });

  it("throws on HTTP errors and invalid params", async () => {
    mockFetch(() => json({ error: "not_found" }, 404));
    await assert.rejects(exportReceipts(config, { rail: "api", accountId: "svc" }), /HTTP 404/);
    await assert.rejects(exportReceipts(config, {}), /requires either/);
    await assert.rejects(exportReceipts(config, { rail: "api", accountId: "svc", format: "xml" as never }), /jsonl/);
  });
});
