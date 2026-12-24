import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createPogGate, PogGateBlockedError, type Policy } from "../src/index.js";

const USDC = "0x0000000000000000000000000000000000000001";
const MERCHANT = "0x00000000000000000000000000000000000000aa";

const strictPolicy: Policy = {
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: [MERCHANT],
  allowlisted_tokens: [USDC],
  block_unlimited_approvals: true,
  track_permit_signatures: true,
  inspect_router_calls: true,
  block_policy_self_modification: true,
  track_nonces: true,
  expected_usdc_decimals: 6,
};

describe("@pog-proof/gate Pog Cloud transport", () => {
  it("fails closed on unreachable cloud endpoint when failClosed=true", async () => {
    const gate = createPogGate(strictPolicy, {
      cloudApiKey: "pog_beta_unreachable_test_key",
      cloudUrl: "http://127.0.0.1:19999",
      chainId: 31337,
      wallet: "0x2222222222222222222222222222222222222222",
      failClosed: true,
      timeoutMs: 500,
    });
    assert.equal(gate.mode, "cloud");

    await assert.rejects(
      () =>
        gate.checkAndCommit({
          kind: "send",
          token: USDC,
          token_decimals: 6,
          recipient: MERCHANT,
          amount_usdc: 1_000,
        }),
      (err: unknown) =>
        err instanceof PogGateBlockedError && err.code === "GATE_EXECUTION_ERROR"
    );
  });

  it("enforces atomic 2x$6k burst, send+permit mixed-route, and Permit2 #777 replay across independent workers", async (t) => {
    const cloudUrl = process.env.POG_CLOUD_TEST_URL;
    if (!cloudUrl) {
      t.skip("Set POG_CLOUD_TEST_URL to run live/local Durable Object multi-worker concurrency tests");
      return;
    }

    const betaRes = await fetch(`${cloudUrl}/v1/beta/keys`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: `race-${Date.now()}@pog.xyz`, stack: "multi-worker-test" }),
    });
    assert.equal(betaRes.status, 201);
    const beta = (await betaRes.json()) as { apiKey: string };

    const randHex = Array.from({ length: 40 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
    const wallet = `0x${randHex}`;

    // Two completely independent gate instances (simulating 2 separate containers/workers)
    const workerA = createPogGate(strictPolicy, {
      cloudApiKey: beta.apiKey,
      cloudUrl,
      chainId: 31337,
      wallet,
      failClosed: true,
    });
    const workerB = createPogGate(strictPolicy, {
      cloudApiKey: beta.apiKey,
      cloudUrl,
      chainId: 31337,
      wallet,
      failClosed: true,
    });

    await workerA.syncPolicy();

    // 1. Parallel 2x $6,000 sends against $10,000 cap -> strictly 1 ALLOW + 1 DENY
    const [rA, rB] = await Promise.allSettled([
      workerA.checkAndCommit({
        kind: "send",
        token: USDC,
        token_decimals: 6,
        recipient: MERCHANT,
        amount_usdc: 6_000,
      }),
      workerB.checkAndCommit({
        kind: "send",
        token: USDC,
        token_decimals: 6,
        recipient: MERCHANT,
        amount_usdc: 6_000,
      }),
    ]);

    const fulfilled = [rA, rB].filter((r): r is PromiseFulfilledResult<any> => r.status === "fulfilled");
    const rejected = [rA, rB].filter((r): r is PromiseRejectedResult => r.status === "rejected");

    assert.equal(fulfilled.length, 1, "Exactly one $6,000 worker should be ALLOWED");
    assert.equal(rejected.length, 1, "Exactly one $6,000 worker should be DENIED");
    assert.ok(fulfilled[0]!.value.receipt?.signature, "Allowed verdict must include Ed25519 receipt signature");
    assert.ok(rejected[0]!.reason instanceof PogGateBlockedError);
    assert.equal(rejected[0]!.reason.code, "CUMULATIVE_CAP_EXCEEDED");

    // 2. Send + Permit mixed-route split ($6k spent + $5k EIP-2612 permit > $10k)
    await assert.rejects(
      () =>
        workerB.checkAndCommit({
          kind: "permit",
          token: USDC,
          token_decimals: 6,
          spender: MERCHANT,
          recipient: MERCHANT,
          amount_usdc: 5_000,
          nonce: 1,
          is_unlimited: false,
        }),
      (err: unknown) =>
        err instanceof PogGateBlockedError && err.code === "CUMULATIVE_CAP_EXCEEDED"
    );

    // 3. Permit2 nonce #777 ($3k -> ALLOW) then duplicate nonce #777 ($500 -> DENY NONCE_REPLAY_DETECTED)
    const permit2Ok = await workerA.checkAndCommit({
      kind: "permit2",
      token: USDC,
      token_decimals: 6,
      spender: MERCHANT,
      recipient: MERCHANT,
      amount_usdc: 3_000,
      nonce: 777,
    });
    assert.equal(permit2Ok.allowed, true);
    assert.equal(permit2Ok.cumulative_spent_usdc, 9_000);

    await assert.rejects(
      () =>
        workerB.checkAndCommit({
          kind: "permit2",
          token: USDC,
          token_decimals: 6,
          spender: MERCHANT,
          recipient: MERCHANT,
          amount_usdc: 500,
          nonce: 777,
        }),
      (err: unknown) =>
        err instanceof PogGateBlockedError && err.code === "NONCE_REPLAY_DETECTED"
    );
  });
});
