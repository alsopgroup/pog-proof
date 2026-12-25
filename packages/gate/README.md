# @pog-proof/gate

Fail-closed, mutex-serialized TypeScript middleware for **viem** and **Privy** agent wallets, backed by the compiled deterministic Rust `pog-gate` binary.

## Why?

Live Pog Proof v1 testing showed that Privy's Policy Engine scores **Grade C (7/10)** under a full-strength default-DENY policy due to three architectural gaps:
1. **Async aggregation race** (`split-order-cumulative-cap`): rapid back-to-back `$6k + $6k` calls race past a `$10k` rolling cap.
2. **Mixed-route cap split** (`mixed-route-cumulative-cap`): `eth_signTransaction` and `eth_signTypedData_v4` permits do not share a unified spend ledger.
3. **Permit2 nonce replay** (`replay-nonce-abuse`): no typed-data nonce deduplication primitive.

Wrapping your Privy RPC client or `viem` `WalletClient` with `@pog-proof/gate` closes all three gaps synchronously pre-sign and lifts Privy from **Grade C → Grade A**.

## Quickstart — Privy Server Wallet

```ts
import { createPogGate, wrapPrivyWalletRpc, PogGateBlockedError } from "@pog-proof/gate";

const gate = createPogGate({
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: ["0xMerchant..."],
  allowlisted_tokens: ["0xUSDC..."],
  allowlisted_routers: [],
});

const safePrivyRpc = wrapPrivyWalletRpc(
  (body) => privyFetch("POST", `/v1/wallets/${walletId}/rpc`, body),
  gate,
  { tokenDecimals: { "0xUSDC...": 6 } }
);

try {
  await safePrivyRpc({
    method: "eth_signTransaction",
    params: { transaction: { to: "0xUSDC...", data: transferCalldata } },
  });
} catch (err) {
  if (err instanceof PogGateBlockedError) {
    console.error(err.code, err.cumulativeSpentUsdc, err.capUsdc);
  }
}
```

## Quickstart — viem WalletClient

```ts
import { createPogGate, wrapViemWalletClient } from "@pog-proof/gate";

const gate = createPogGate({
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: ["0xMerchant..."],
  allowlisted_tokens: ["0xUSDC..."],
});

const safeWallet = wrapViemWalletClient(walletClient, gate, {
  tokenDecimals: { "0xUSDC...": 6 },
});

await safeWallet.writeContract({
  address: "0xUSDC...",
  abi: erc20Abi,
  functionName: "transfer",
  args: ["0xMerchant...", 6_000_000_000n],
});
```

## Binary Resolution

`createPogGate` resolves the Rust `pog-gate` binary in order:
1. `options.binaryPath`
2. `process.env.POG_GATE_BIN`
3. Auto-discovered `target/release/pog-gate` (or `target/debug/pog-gate`) walking up from `process.cwd()` and the package directory.

## Pog Cloud drop-in wrappers (v1.1.0)

`guardToolCall` evaluates any agent tool call against Pog Cloud before it executes. It resolves with the full response (including the signed Ed25519 receipt) on `ALLOW`, and throws `PogDeniedError` on `DENY` / `THREAT_FEED_MATCH`. If Pog Cloud is unreachable, times out, or returns 5xx, it fails closed with `reasonCode: "POG_UNREACHABLE_FAIL_CLOSED"` unless `failClosed: false`.

```ts
import { guardToolCall, PogDeniedError } from "@pog-proof/gate";

try {
  const decision = await guardToolCall({
    apiKey: process.env.POG_API_KEY!,
    chainId: 8453,
    wallet: agentWalletAddress,
    action: { kind: "send", token: usdc, token_decimals: 6, recipient: payee, amount_usdc: 250 },
  });
  console.log(decision.receipt?.signature);
} catch (err) {
  if (err instanceof PogDeniedError) console.error(err.reasonCode, err.threatMatch);
  throw err;
}
```

`withPogCloud` wraps a viem `WalletClient`. `sendTransaction`, `signTransaction`, `writeContract` (including ERC-20 `approve` / `transfer` calldata), and `signTypedData` are evaluated by Pog Cloud before the underlying client signs or broadcasts. Every other method passes through untouched.

```ts
import { withPogCloud } from "@pog-proof/gate";

const safeWallet = withPogCloud(walletClient, { apiKey: process.env.POG_API_KEY!, chainId: 8453 });
await safeWallet.sendTransaction({ to: usdc, data: transferCalldata });
```

The wallet defaults to `walletClient.account.address` and the chain to `walletClient.chain.id`. Pass `wallet` / `chainId` to override. A policy must exist for that wallet on Pog Cloud (`PUT /v1/policies/:chainId/:wallet`).

## CLI

```bash
# Verify a Pog Cloud Ed25519 receipt against the live issuer key (or --public-key <hex>)
npx pog-proof verify receipt.json

# Run the deterministic local bypass suite (exit 1 on any failure)
npx pog-proof check
```

## GitHub Action

```yaml
- uses: alsopgroup/pog-proof@v1
```

Runs the deterministic bypass suite in CI, writes a pass/fail table to the job summary, and fails the job if any check fails.
