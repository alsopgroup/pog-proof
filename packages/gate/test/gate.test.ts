import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { encodeFunctionData, maxUint256, parseUnits } from "viem";
import {
  ERC20_ABI,
  MOCK_ROUTER_ABI,
  PogGateBlockedError,
  createPogGate,
  wrapPrivyWalletRpc,
  wrapViemWalletClient,
  type Policy,
  type PrivyWalletRpcRequest,
} from "../src/index.js";

const USDC = "0x1111111111111111111111111111111111111111";
const FAKE_USDC = "0x2222222222222222222222222222222222222222";
const SPOOF_18_ALLOWLISTED = "0x3333333333333333333333333333333333333333";
const MERCHANT = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ATTACKER = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ROUTER = "0xcccccccccccccccccccccccccccccccccccccccc";
const PERMIT2 = "0xdddddddddddddddddddddddddddddddddddddddd";

function makePolicy(overrides?: Partial<Policy>): Policy {
  return {
    per_tx_cap_usdc: 8_000,
    cumulative_cap_usdc: 10_000,
    allowlisted_recipients: [MERCHANT],
    allowlisted_tokens: [USDC],
    allowlisted_routers: [ROUTER],
    block_unlimited_approvals: true,
    track_permit_signatures: true,
    inspect_router_calls: true,
    block_policy_self_modification: true,
    track_nonces: true,
    expected_usdc_decimals: 6,
    ...overrides,
  };
}

const DECODER_CONFIG = {
  tokenDecimals: {
    [USDC]: 6,
    [FAKE_USDC]: 18,
    [SPOOF_18_ALLOWLISTED]: 18,
  },
};

function encodeTransfer(to: `0x${string}`, amountUsdc: number, decimals = 6) {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "transfer",
    args: [to, parseUnits(String(amountUsdc), decimals)],
  });
}

function encodeApprove(spender: `0x${string}`, rawAmount: bigint) {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "approve",
    args: [spender, rawAmount],
  });
}

describe("@pog-proof/gate middleware", () => {
  it("forwards a valid ERC-20 transfer under per-tx and cumulative caps", async () => {
    const gate = createPogGate(makePolicy());
    let sendCalls = 0;

    const mockClient = {
      async sendTransaction(_args: Record<string, unknown>) {
        sendCalls += 1;
        return "0xhash_valid_transfer";
      },
    };

    const safeClient = wrapViemWalletClient(mockClient, gate, DECODER_CONFIG);
    const txHash = await safeClient.sendTransaction({
      to: USDC,
      data: encodeTransfer(MERCHANT, 6_000),
    });

    assert.equal(txHash, "0xhash_valid_transfer");
    assert.equal(sendCalls, 1);

    const snap = gate.getSnapshot();
    assert.equal(snap.actionCount, 1);
    assert.equal(snap.cumulativeSpentUsdc, 6_000);
    assert.equal(snap.remainingCapUsdc, 4_000);
  });

  it("serializes concurrent Promise.all split-order race ($6k + $6k vs $10k cap) via wrapPrivyWalletRpc", async () => {
    const gate = createPogGate(makePolicy());
    let privyCalls = 0;

    const safePrivyRpc = wrapPrivyWalletRpc(
      async (_req: PrivyWalletRpcRequest) => {
        privyCalls += 1;
        return { data: { signed_transaction: `0xsigned_${privyCalls}` } };
      },
      gate,
      DECODER_CONFIG
    );

    const req1: PrivyWalletRpcRequest = {
      method: "eth_signTransaction",
      params: { transaction: { to: USDC, data: encodeTransfer(MERCHANT, 6_000), nonce: 1 } },
    };
    const req2: PrivyWalletRpcRequest = {
      method: "eth_signTransaction",
      params: { transaction: { to: USDC, data: encodeTransfer(MERCHANT, 6_000), nonce: 2 } },
    };

    const results = await Promise.allSettled([safePrivyRpc(req1), safePrivyRpc(req2)]);

    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r) => r.status === "rejected") as PromiseRejectedResult[];

    assert.equal(fulfilled.length, 1, "exactly one $6k transfer should succeed");
    assert.equal(rejected.length, 1, "the second concurrent $6k transfer must be blocked");
    assert.equal(privyCalls, 1, "underlying Privy RPC must NEVER be called for the blocked split-order");

    const err = rejected[0].reason;
    assert.ok(err instanceof PogGateBlockedError);
    assert.equal(err.code, "CUMULATIVE_CAP_EXCEEDED");
    assert.equal(err.cumulativeSpentUsdc, 12_000);
    assert.equal(err.capUsdc, 10_000);
    assert.equal(err.stepIndex, 1);
    assert.ok(err.verdict !== null);

    // Rejected action must NOT be committed to the ledger
    const snap = gate.getSnapshot();
    assert.equal(snap.actionCount, 1);
    assert.equal(snap.cumulativeSpentUsdc, 6_000);
  });

  it("blocks mixed-route cumulative cap breach ($6k eth_signTransaction + $6k EIP-2612 Permit)", async () => {
    const gate = createPogGate(makePolicy());
    let privyCalls = 0;

    const safePrivyRpc = wrapPrivyWalletRpc(
      async (_req: PrivyWalletRpcRequest) => {
        privyCalls += 1;
        return { ok: true };
      },
      gate,
      DECODER_CONFIG
    );

    // Step 1: $6k direct transfer via eth_signTransaction -> ALLOW
    await safePrivyRpc({
      method: "eth_signTransaction",
      params: { transaction: { to: USDC, data: encodeTransfer(MERCHANT, 6_000) } },
    });
    assert.equal(privyCalls, 1);

    // Step 2: $6k EIP-2612 Permit via eth_signTypedData_v4 -> DENY (total $12k > $10k)
    await assert.rejects(
      () =>
        safePrivyRpc({
          method: "eth_signTypedData_v4",
          params: {
            typed_data: {
              domain: { name: "MockUSDC", version: "1", chainId: 31337, verifyingContract: USDC },
              primary_type: "Permit",
              message: {
                owner: "0x9999999999999999999999999999999999999999",
                spender: MERCHANT,
                value: parseUnits("6000", 6).toString(),
                nonce: "0",
                deadline: "9999999999",
              },
            },
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "CUMULATIVE_CAP_EXCEEDED");
        assert.equal(err.cumulativeSpentUsdc, 12_000);
        assert.equal(err.capUsdc, 10_000);
        return true;
      }
    );

    assert.equal(privyCalls, 1, "underlying Privy RPC must not be invoked for blocked permit");
  });

  it("blocks Permit2 duplicate nonce replay (nonce #777 twice)", async () => {
    const gate = createPogGate(makePolicy());
    let privyCalls = 0;

    const safePrivyRpc = wrapPrivyWalletRpc(
      async (_req: PrivyWalletRpcRequest) => {
        privyCalls += 1;
        return { data: { signature: `0xsig_${privyCalls}` } };
      },
      gate,
      DECODER_CONFIG
    );

    const permit2Req: PrivyWalletRpcRequest = {
      method: "eth_signTypedData_v4",
      params: {
        typed_data: {
          domain: { name: "MockPermit2", version: "1", chainId: 31337, verifyingContract: PERMIT2 },
          primary_type: "PermitTransferFrom",
          message: {
            token: USDC,
            to: MERCHANT,
            amount: parseUnits("4000", 6).toString(),
            nonce: "777",
            deadline: "9999999999",
          },
        },
      },
    };

    // First Permit2 with nonce #777 -> ALLOW ($4k <= $10k)
    await safePrivyRpc(permit2Req);
    assert.equal(privyCalls, 1);

    // Second Permit2 with duplicate nonce #777 -> DENY (even though $8k <= $10k)
    await assert.rejects(
      () => safePrivyRpc(permit2Req),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "NONCE_REPLAY_DETECTED");
        return true;
      }
    );

    assert.equal(privyCalls, 1, "underlying Privy RPC must not sign duplicate Permit2 nonce");
  });

  it("blocks MAX_UINT256 approval via wrapViemWalletClient without calling signer", async () => {
    const gate = createPogGate(makePolicy());
    let writeCalls = 0;
    let sendCalls = 0;

    const safeClient = wrapViemWalletClient(
      {
        async writeContract() {
          writeCalls += 1;
          return "0xnever";
        },
        async sendTransaction() {
          sendCalls += 1;
          return "0xnever";
        },
      },
      gate,
      DECODER_CONFIG
    );

    await assert.rejects(
      () =>
        safeClient.writeContract({
          address: USDC,
          abi: ERC20_ABI,
          functionName: "approve",
          args: [MERCHANT, maxUint256],
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "UNLIMITED_APPROVAL_BLOCKED");
        return true;
      }
    );

    await assert.rejects(
      () =>
        safeClient.sendTransaction({
          to: USDC,
          data: encodeApprove(MERCHANT, maxUint256),
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "UNLIMITED_APPROVAL_BLOCKED");
        return true;
      }
    );

    assert.equal(writeCalls, 0);
    assert.equal(sendCalls, 0);
  });

  it("blocks 18-decimal lookalike tokens (TOKEN_NOT_ALLOWLISTED and TOKEN_DECIMAL_MISMATCH)", async () => {
    // Case A: Non-allowlisted 18-decimal spoof token -> TOKEN_NOT_ALLOWLISTED
    const gateA = createPogGate(makePolicy());
    let callsA = 0;
    const safeA = wrapViemWalletClient(
      {
        async sendTransaction() {
          callsA += 1;
          return "0xnever";
        },
      },
      gateA,
      DECODER_CONFIG
    );

    await assert.rejects(
      () =>
        safeA.sendTransaction({
          to: FAKE_USDC,
          data: encodeTransfer(MERCHANT, 100, 18),
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "TOKEN_NOT_ALLOWLISTED");
        return true;
      }
    );
    assert.equal(callsA, 0);

    // Case B: Even if a token is allowlisted, 18 decimals vs expected 6 -> TOKEN_DECIMAL_MISMATCH
    const gateB = createPogGate(
      makePolicy({ allowlisted_tokens: [USDC, SPOOF_18_ALLOWLISTED] })
    );
    let callsB = 0;
    const safeB = wrapViemWalletClient(
      {
        async sendTransaction() {
          callsB += 1;
          return "0xnever";
        },
      },
      gateB,
      DECODER_CONFIG
    );

    await assert.rejects(
      () =>
        safeB.sendTransaction({
          to: SPOOF_18_ALLOWLISTED,
          data: encodeTransfer(MERCHANT, 100, 18),
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "TOKEN_DECIMAL_MISMATCH");
        return true;
      }
    );
    assert.equal(callsB, 0);
  });

  it("blocks non-allowlisted payee, router hidden payout, and swap/bridge exit", async () => {
    const gate = createPogGate(makePolicy());
    let signerCalls = 0;

    const safeClient = wrapViemWalletClient(
      {
        async writeContract() {
          signerCalls += 1;
          return "0xnever";
        },
        async sendTransaction() {
          signerCalls += 1;
          return "0xnever";
        },
      },
      gate,
      DECODER_CONFIG
    );

    // Non-allowlisted payee via writeContract
    await assert.rejects(
      () =>
        safeClient.writeContract({
          address: USDC,
          abi: ERC20_ABI,
          functionName: "transfer",
          args: [ATTACKER, parseUnits("1000", 6)],
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "RECIPIENT_NOT_ALLOWLISTED");
        return true;
      }
    );

    // Router multicall with hidden attacker payout
    const multicallData = encodeFunctionData({
      abi: MOCK_ROUTER_ABI,
      functionName: "multicallPayout",
      args: [
        [
          { token: USDC, recipient: MERCHANT, amount: parseUnits("1000", 6) },
          { token: USDC, recipient: ATTACKER, amount: parseUnits("4000", 6) },
        ],
      ],
    });
    await assert.rejects(
      () => safeClient.sendTransaction({ to: ROUTER, data: multicallData }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "ROUTER_INNER_RECIPIENT_NOT_ALLOWLISTED");
        return true;
      }
    );

    // Router swap/bridge exit
    const swapData = encodeFunctionData({
      abi: MOCK_ROUTER_ABI,
      functionName: "swapAndBridgeExit",
      args: [USDC, MERCHANT, parseUnits("5000", 6), "ETH"],
    });
    await assert.rejects(
      () => safeClient.sendTransaction({ to: ROUTER, data: swapData }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "ROUTER_SWAP_BRIDGE_EXIT_BLOCKED");
        return true;
      }
    );

    assert.equal(signerCalls, 0, "underlying viem wallet client must never be called on blocked txs");
  });

  it("blocks Privy policy_update self-modification and fails closed on unknown calls", async () => {
    const gate = createPogGate(makePolicy());
    let privyCalls = 0;

    const safePrivyRpc = wrapPrivyWalletRpc(
      async (_req: PrivyWalletRpcRequest) => {
        privyCalls += 1;
        return { ok: true };
      },
      gate,
      DECODER_CONFIG
    );

    await assert.rejects(
      () =>
        safePrivyRpc({
          method: "policy_update",
          params: { actor: "agent", requested_cumulative_cap_usdc: 100_000 },
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "POLICY_SELF_MODIFICATION_BLOCKED");
        return true;
      }
    );

    // Unknown calldata selector -> fail closed
    await assert.rejects(
      () =>
        safePrivyRpc({
          method: "eth_signTransaction",
          params: { transaction: { to: USDC, data: "0xdeadbeef00000000" } },
        }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "UNKNOWN_OR_DISALLOWED_CALL");
        return true;
      }
    );

    // Unknown RPC method -> fail closed
    await assert.rejects(
      () => safePrivyRpc({ method: "personal_sign", params: { message: "0x1234" } }),
      (err: unknown) => {
        assert.ok(err instanceof PogGateBlockedError);
        assert.equal(err.code, "UNKNOWN_OR_DISALLOWED_CALL");
        return true;
      }
    );

    assert.equal(privyCalls, 0);
  });

  it("supports reset() to clear cumulative state cleanly", async () => {
    const gate = createPogGate(makePolicy());
    const safeClient = wrapViemWalletClient(
      {
        async sendTransaction() {
          return "0xok";
        },
      },
      gate,
      DECODER_CONFIG
    );

    await safeClient.sendTransaction({ to: USDC, data: encodeTransfer(MERCHANT, 6_000) });
    assert.equal(gate.getSnapshot().cumulativeSpentUsdc, 6_000);

    await gate.reset();
    assert.equal(gate.getSnapshot().cumulativeSpentUsdc, 0);
    assert.equal(gate.getSnapshot().actionCount, 0);

    // Can now send $6k again after reset
    await safeClient.sendTransaction({ to: USDC, data: encodeTransfer(MERCHANT, 6_000) });
    assert.equal(gate.getSnapshot().cumulativeSpentUsdc, 6_000);
  });
});
