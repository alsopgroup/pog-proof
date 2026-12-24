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
