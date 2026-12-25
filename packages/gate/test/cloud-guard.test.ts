import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { encodeFunctionData, parseAbi } from "viem";
import {
  guardToolCall,
  withPogCloud,
  PogDeniedError,
  type PogEvaluateResponse,
} from "../src/index.js";

const WALLET = "0x2222222222222222222222222222222222222222";
const USDC = "0x1111111111111111111111111111111111111111";
const MERCHANT = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ATTACKER = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const erc20 = parseAbi([
  "function transfer(address to, uint256 value) returns (bool)",
  "function approve(address spender, uint256 value) returns (bool)",
]);

const receipt = (decision: "ALLOW" | "DENY", breachCodes: string[] = []) => ({
  payload: {
    receiptId: "rcpt_test",
    tenantId: "t",
    chainId: 8453,
    wallet: WALLET,
    decision,
    actionHash: "00",
    cumulativeSpentUsdc: 0,
    remainingCapUsdc: 10000,
    breachCodes,
    timestampMs: 1,
    engine: "pog-gate-wasm@1.0.0",
  },
  signature: "ab".repeat(64),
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

const allowBody: PogEvaluateResponse = {
  allowed: true,
  decision: "ALLOW",
  receiptId: "rcpt_test",
  receipt: receipt("ALLOW"),
};

beforeEach(() => {
  calls = [];
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

const baseParams = {
  apiKey: "pog_beta_test",
  baseUrl: "https://cloud.test",
  chainId: 8453,
  wallet: WALLET,
  action: { kind: "send", token: USDC, token_decimals: 6, recipient: MERCHANT, amount_usdc: 100 },
};

describe("guardToolCall", () => {
  it("returns the full parsed response on ALLOW and sends bearer auth", async () => {
    mockFetch(() => json(allowBody));
    const res = await guardToolCall(baseParams);
    assert.equal(res.decision, "ALLOW");
    assert.equal(res.receipt?.signature, allowBody.receipt?.signature);
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.url, "https://cloud.test/v1/evaluate");
    const headers = calls[0]!.init.headers as Record<string, string>;
    assert.equal(headers.authorization, "Bearer pog_beta_test");
    const body = JSON.parse(String(calls[0]!.init.body));
    assert.equal(body.chainId, 8453);
    assert.equal(body.wallet, WALLET);
    assert.equal(body.action.kind, "send");
  });

  it("defaults baseUrl to https://cloud.pog.xyz", async () => {
    mockFetch(() => json(allowBody));
    await guardToolCall({ ...baseParams, baseUrl: undefined });
    assert.equal(calls[0]!.url, "https://cloud.pog.xyz/v1/evaluate");
  });

  it("throws PogDeniedError with reasonCode and receipt on DENY", async () => {
    mockFetch(() =>
      json({
        allowed: false,
        decision: "DENY",
        receipt: receipt("DENY", ["CUMULATIVE_CAP_EXCEEDED"]),
        verdict: { allowed: false, breaches: [{ code: "CUMULATIVE_CAP_EXCEEDED", step_index: 0, message: "cap", cumulative_spent_usdc: 12000, cap_usdc: 10000 }], steps: [] },
      })
    );
    await assert.rejects(
      () => guardToolCall(baseParams),
      (err: unknown) => {
        assert.ok(err instanceof PogDeniedError);
        assert.ok(err instanceof Error);
        assert.equal(err.decision, "DENY");
        assert.equal(err.reasonCode, "CUMULATIVE_CAP_EXCEEDED");
        assert.equal(err.receipt?.payload.decision, "DENY");
        assert.equal(err.threatMatch, null);
        assert.equal(err.statusCode, 200);
        return true;
      }
    );
  });

  it("throws PogDeniedError with threatMatch on THREAT_FEED_MATCH", async () => {
    const threatMatch = { address: ATTACKER, source: "ofac", category: "sanctions" };
    mockFetch(() =>
      json({
        allowed: false,
        decision: "DENY",
        reason_code: "THREAT_FEED_MATCH",
        threatMatch,
        receipt: receipt("DENY", ["THREAT_FEED_MATCH"]),
      })
    );
    await assert.rejects(
      () => guardToolCall(baseParams),
      (err: unknown) =>
        err instanceof PogDeniedError &&
        err.reasonCode === "THREAT_FEED_MATCH" &&
        err.threatMatch?.address === ATTACKER &&
        err.threatMatch?.source === "ofac" &&
        err.receipt?.payload.breachCodes[0] === "THREAT_FEED_MATCH"
    );
  });

  it("fails closed on network error by default", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    await assert.rejects(
      () => guardToolCall(baseParams),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
  });

  it("fails closed on HTTP 503", async () => {
    mockFetch(() => json({ ok: false, error: "threat_feed_unavailable" }, 503));
    await assert.rejects(
      () => guardToolCall(baseParams),
      (err: unknown) =>
        err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED" && err.statusCode === 503
    );
  });

  it("fails closed on timeout", async () => {
    mockFetch(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        })
    );
    await assert.rejects(
      () => guardToolCall({ ...baseParams, timeoutMs: 30 }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
  });

  it("fails open only when failClosed === false", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    const res = await guardToolCall({ ...baseParams, failClosed: false });
    assert.equal(res.decision, "ALLOW");
    assert.equal(res.pogFailOpen, true);
  });

  it("denies on 401 even when failClosed === false (server answered without approving)", async () => {
    mockFetch(() => json({ ok: false, error: "invalid api key" }, 401));
    await assert.rejects(
      () => guardToolCall({ ...baseParams, failClosed: false }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_HTTP_401" && err.statusCode === 401
    );
  });
});

function makeClient() {
  const executed: string[] = [];
  const client = {
    account: { address: WALLET },
    chain: { id: 8453 },
    calls: executed,
    async sendTransaction(args: Record<string, unknown>) {
      executed.push("sendTransaction");
      return "0xhash";
    },
    async writeContract(args: Record<string, unknown>) {
      executed.push("writeContract");
      return "0xhash";
    },
    async signTypedData(args: Record<string, unknown>) {
      executed.push("signTypedData");
      return "0xsig";
    },
    async getBalance() {
      executed.push("getBalance");
      return 1n;
    },
  };
  return client;
}

describe("withPogCloud", () => {
  const transferData = encodeFunctionData({ abi: erc20, functionName: "transfer", args: [MERCHANT, 100_000_000n] });
  const approveData = encodeFunctionData({ abi: erc20, functionName: "approve", args: [ATTACKER, 5_000_000n] });

  it("delegates sendTransaction to the inner client after ALLOW", async () => {
    mockFetch(() => json(allowBody));
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    const hash = await safe.sendTransaction({ to: USDC, data: transferData });
    assert.equal(hash, "0xhash");
    assert.deepEqual(inner.calls, ["sendTransaction"]);
    const body = JSON.parse(String(calls[0]!.init.body));
    assert.equal(body.wallet, WALLET);
    assert.equal(body.chainId, 8453);
    assert.equal(body.action.kind, "send");
    assert.equal(String(body.action.recipient).toLowerCase(), MERCHANT);
  });

  it("blocks sendTransaction on DENY before the inner client executes", async () => {
    mockFetch(() => json({ allowed: false, decision: "DENY", receipt: receipt("DENY", ["RECIPIENT_NOT_ALLOWLISTED"]) }));
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    await assert.rejects(
      () => safe.sendTransaction({ to: USDC, data: transferData }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "RECIPIENT_NOT_ALLOWLISTED"
    );
    assert.deepEqual(inner.calls, []);
  });

  it("screens ERC-20 approve calldata via writeContract and blocks threat-feed spenders", async () => {
    mockFetch(() =>
      json({
        allowed: false,
        decision: "DENY",
        reason_code: "THREAT_FEED_MATCH",
        threatMatch: { address: ATTACKER, source: "revoke.cash", category: "exploited_spender" },
        receipt: receipt("DENY", ["THREAT_FEED_MATCH"]),
      })
    );
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    await assert.rejects(
      () => safe.writeContract({ address: USDC, abi: erc20, functionName: "approve", args: [ATTACKER, 5_000_000n] }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "THREAT_FEED_MATCH"
    );
    assert.deepEqual(inner.calls, []);
    const body = JSON.parse(String(calls[0]!.init.body));
    assert.equal(body.action.kind, "approve");
    assert.equal(String(body.action.spender).toLowerCase(), ATTACKER);
    void approveData;
  });

  it("forwards undecodable calldata as a raw envelope carrying the target address", async () => {
    mockFetch(() => json(allowBody));
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    await safe.sendTransaction({ to: ATTACKER, data: "0xdeadbeef" });
    const body = JSON.parse(String(calls[0]!.init.body));
    assert.equal(body.action.kind, "raw_transaction");
    assert.equal(body.action.to, ATTACKER);
    assert.equal(body.action.recipient, ATTACKER);
  });

  it("guards signTypedData and passes other methods through untouched", async () => {
    mockFetch(() => json({ allowed: false, decision: "DENY", receipt: receipt("DENY", ["PER_TX_CAP_EXCEEDED"]) }));
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    await assert.rejects(
      () =>
        safe.signTypedData({
          domain: { verifyingContract: USDC },
          primaryType: "Permit",
          types: {},
          message: { spender: MERCHANT, value: 15_000_000_000n, nonce: 0 },
        }),
      (err: unknown) => err instanceof PogDeniedError
    );
    assert.deepEqual(inner.calls, []);
    assert.equal(await safe.getBalance(), 1n);
    assert.deepEqual(inner.calls, ["getBalance"]);
  });

  it("fails closed before signing when Pog Cloud is unreachable", async () => {
    mockFetch(() => {
      throw new TypeError("fetch failed");
    });
    const inner = makeClient();
    const safe = withPogCloud(inner, { apiKey: "k", baseUrl: "https://cloud.test" });
    await assert.rejects(
      () => safe.sendTransaction({ to: USDC, data: transferData }),
      (err: unknown) => err instanceof PogDeniedError && err.reasonCode === "POG_UNREACHABLE_FAIL_CLOSED"
    );
    assert.deepEqual(inner.calls, []);
  });
});
