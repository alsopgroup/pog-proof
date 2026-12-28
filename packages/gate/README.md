# @pog-xyz/gate

Fail-closed, pre-execution policy gate for autonomous agent wallets and money-moving actions. Use the hosted **Pog Cloud** drop-in wrappers (`guardToolCall`, `withPogCloud`, `guardStripeAction`, `evaluateAction`) for deterministic spend caps, threat screening, and Ed25519-signed audit receipts — or run the local deterministic Rust `pog-gate` binary with the **viem** middleware.

```bash
npm install @pog-xyz/gate
```

## Pog Cloud drop-in wrappers (v1.1.0)

`guardToolCall` evaluates any agent tool call against Pog Cloud before it executes. It resolves with the full response (including the signed Ed25519 receipt) on `ALLOW`, and throws `PogDeniedError` on `DENY` / `THREAT_FEED_MATCH`. If Pog Cloud is unreachable, times out, or returns 5xx, it fails closed with `reasonCode: "POG_UNREACHABLE_FAIL_CLOSED"` unless `failClosed: false`.

```ts
import { guardToolCall, PogDeniedError } from "@pog-xyz/gate";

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
import { withPogCloud } from "@pog-xyz/gate";

const safeWallet = withPogCloud(walletClient, { apiKey: process.env.POG_API_KEY!, chainId: 8453 });
await safeWallet.sendTransaction({ to: usdc, data: transferCalldata });
```

The wallet defaults to `walletClient.account.address` and the chain to `walletClient.chain.id`. Pass `wallet` / `chainId` to override. A policy must exist for that wallet on Pog Cloud (`PUT /v1/policies/:chainId/:wallet`).

## Stripe & fiat rails (v1.2.0)

v1.2.0 adds a rail-agnostic action envelope (`rail: "evm" | "stripe" | "card" | "api"`) so the same pre-execution gate and signed receipts cover Stripe payouts, transfers, Issuing card authorizations, refunds, and generic API actions. All v1.1.0 EVM exports are unchanged.

`guardStripeAction(config, stripeInput, executeFn)` evaluates the action on Pog Cloud **before** your Stripe call runs. On `DENY` (or when Pog Cloud is unreachable and fail-closed mode is active) it throws `PogDeniedError` — carrying `breachCodes`, `receipt`, and `decision` — and never calls `executeFn`. On `ALLOW` it calls `executeFn(evaluation)` and resolves with `{ result, evaluation, receipt }`.

```ts
import Stripe from "stripe";
import { guardStripeAction, PogDeniedError } from "@pog-xyz/gate";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

try {
  const { result: payout, receipt } = await guardStripeAction(
    { apiKey: process.env.POG_API_KEY! },
    {
      accountId: "acct_treasury_ops",
      actionType: "payout", // payout | transfer | issuing_authorization | refund
      target: "ba_vendor_bank_account",
      amountMinor: 25_000, // $250.00
      currency: "usd", // normalized to "USD"
      idempotencyKey: "payout-2026-12-28-001",
    },
    () =>
      stripe.payouts.create(
        { amount: 25_000, currency: "usd", destination: "ba_vendor_bank_account" },
        { idempotencyKey: "payout-2026-12-28-001" }
      )
  );
  console.log(payout.id, receipt?.signature);
} catch (err) {
  if (err instanceof PogDeniedError) {
    console.error("Blocked before Stripe:", err.decision, err.breachCodes);
  }
  throw err;
}
```

`evaluateAction(config, envelope)` is the lower-level call for any non-EVM rail. It POSTs the envelope to `/v1/evaluate` and resolves with `{ decision, allowed, breachCodes, receipt, signature, ... }` (a `DENY` is returned, not thrown). Network errors, timeouts, and 5xx fail closed unless `failClosed: false`.

```ts
import { evaluateAction } from "@pog-xyz/gate";

const evaluation = await evaluateAction(
  { apiKey: process.env.POG_API_KEY! },
  {
    rail: "card",
    accountId: "ich_cardholder_1",
    actionType: "issuing_authorization",
    target: "merchant_abc",
    amountMinor: 4_200,
    currency: "CAD",
  }
);

if (evaluation.decision === "DENY") {
  console.error(evaluation.breachCodes);
}
```

`exportReceipts(config, params)` downloads a signed receipt bundle for auditors as `jsonl` or `csv`:

```ts
import { exportReceipts } from "@pog-xyz/gate";

// Stripe / card / API rails
const stripeBundle = await exportReceipts(
  { apiKey: process.env.POG_API_KEY! },
  { rail: "stripe", accountId: "acct_treasury_ops", format: "csv" }
);

// EVM wallets
const evmBundle = await exportReceipts(
  { apiKey: process.env.POG_API_KEY! },
  { chainId: 8453, wallet: agentWalletAddress, format: "jsonl" }
);
```

## Local Rust gate — viem WalletClient

```ts
import { createPogGate, wrapViemWalletClient } from "@pog-xyz/gate";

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

A fail-closed wrapper for generic server-wallet JSON-RPC clients is also exported for backward compatibility.

## Binary Resolution

`createPogGate` resolves the Rust `pog-gate` binary in order:
1. `options.binaryPath`
2. `process.env.POG_GATE_BIN`
3. Auto-discovered `target/release/pog-gate` (or `target/debug/pog-gate`) walking up from `process.cwd()` and the package directory.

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
