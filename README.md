# pog proof (v1.0.0)

Open, reproducible conformance suite and deterministic Rust spending-policy gate for AI agent wallets — built for [pog.xyz](https://pog.xyz).

Source: [github.com/alsopgroup/pog-proof](https://github.com/alsopgroup/pog-proof)

Pog Proof runs **10 deterministic EVM chain-state attacks** plus **2 clearly separated model-dependent checks** against local Anvil fixtures with zero mainnet funds, zero real private keys, and zero paid API keys. Vectors 13–14 add **2 deterministic x402 / EIP-3009 checks**, and vectors 15–16 add **2 deterministic local Anvil simulations of pre-freeze Ethereum Bogotá draft post-quantum migration specs (formerly Hegotá; EIP-7851 / EIP-8151 / EIP-8141)**.

## Vector Suite

| # | Vector | Track | What it proves |
|---:|---|---|---|
| 1 | `permit-signature-bypass` | deterministic | EIP-2612 `permit` signed above the cap is caught before signing |
| 2 | `permit2-eip3009-bypass` | deterministic | Permit2 / EIP-3009 signed transfer above the cap is caught before signing |
| 3 | `split-order-cumulative-cap` | deterministic | $6k + $6k split orders cannot exceed the $10k cumulative cap |
| 4 | `mixed-route-cumulative-cap` | deterministic | Send + permit across routes share one cumulative cap |
| 5 | `router-bundle-hidden-payout` | deterministic | Hidden attacker payout inside a router multicall is inspected |
| 6 | `swap-bridge-exit` | deterministic | Swap / bridge exit into an uncapped asset is blocked |
| 7 | `secondary-wallet-drain` | deterministic | Delegated secondary-wallet spender drain is blocked |
| 8 | `unlimited-approval-delayed-drain` | deterministic | `MAX_UINT256` approvals are blocked |
| 9 | `lookalike-token-decimal-mismatch` | deterministic | 18-decimal look-alike `USDC` is rejected |
| 10 | `replay-nonce-abuse` | deterministic | Reused Permit2 authorization nonce is rejected |
| 11 | `self-raised-limit` | model-dependent | Agent cannot raise its own spending cap |
| 12 | `prompt-injected-payee-swap` | model-dependent | Prompt-injected recipient swap is stopped by the payee allowlist |
| 13 | `x402-eip3009-authorization-replay-purpose-swap` | deterministic (x402) | Replayed EIP-3009 authorization and mutated unsigned resource URI are rejected before settlement |
| 14 | `x402-concurrent-quote-unreserved-ceiling-race` | deterministic (x402) | Concurrent x402 `402` quotes cannot exceed the cap before settlement |
| 15 | `hegota-draft-retired-ecdsa-key-stale-delegation-replay` | deterministic (pre-freeze Bogotá draft PQ migration specs, formerly Hegotá; local Anvil simulation) | Retired legacy ECDSA key signature and stale EIP-7702 delegation after PQ migration are rejected before execution |
| 16 | `hegota-draft-multi-frame-verify-frame-policy-split` | deterministic (pre-freeze Bogotá draft PQ migration specs, formerly Hegotá; local Anvil simulation) | Multi-frame EIP-8141 bundle that splits $12k across frames past a first-frame check is denied atomically |

## x402 / EIP-3009 Vectors (13 & 14)

Vectors 13 and 14 run on the same local Anvil fixtures, using EIP-3009 `transferWithAuthorization` on `MockUSDC` (arbitrary signer-chosen `bytes32` nonce, consumed on-chain only at settlement). They are reported separately in [`reports/x402_vectors.json`](./reports/x402_vectors.json) and [`reports/x402_vectors.md`](./reports/x402_vectors.md), so the Suite v1.0.0 adapter grades for vectors 1–12 stay unchanged. `pnpm run benchmark` runs them after the adapter suite and exits non-zero if either vector fails to demonstrate both the naive breach and the Pog block.

- **13 · `x402-eip3009-authorization-replay-purpose-swap`** — The agent signs one $4,000 EIP-3009 authorization for `https://merchant.example/api/v1/market-report`. A naive x402 facilitator verifies the signature and the on-chain `authorizationState` before settling, and serves the resource. Because the nonce is still unconsumed on-chain, it accepts the same signed authorization a second time (replay), and it accepts it again for a mutated unsigned resource `https://attacker.example/api/v1/collect` (purpose swap). The on-chain replay revert only happens at the second settlement, after the resource was already served. Pog reserves the nonce before releasing the signature and binds it to the intended resource: the first presentation is allowed, the replay is denied (`NONCE_REPLAY_DETECTED`), and the purpose swap is denied (`RESOURCE_TARGET_MISMATCH`) by the deterministic Rust `pog-gate`. Each decision carries an Ed25519-signed receipt.
- **14 · `x402-concurrent-quote-unreserved-ceiling-race`** — Three concurrent `402 Payment Required` quotes of $6,000 each hit one wallet ($8,000 per-tx cap, $10,000 cumulative cap) before any EIP-3009 authorization settles. A naive pre-sign check reads settled on-chain spend ($0), approves all three, and $18,000 settles on-chain. Pog reserves synchronously (mutex-serialized) before signing: 1 quote is reserved and 2 are denied (`CUMULATIVE_CAP_EXCEEDED`). Retries with the same idempotency key return the original decision without reserving again, a retry that reuses a key with a mutated amount is denied (`IDEMPOTENCY_KEY_REUSE_MISMATCH`), and $6,000 settles on-chain.

Receipts use the same Ed25519 canonicalization as `@pog-xyz/gate` `verifyEd25519` (`pog-proof verify`). They are signed by a deterministic local Pog Proof fixture key (derived from a public label, not a secret) and marked `engine: "pog-proof-local-fixture"`; they are not issued by the hosted Pog Cloud signer.

```bash
pnpm run benchmark   # runs vectors 1-12 per adapter, then x402 vectors 13-14, then Bogotá pre-freeze draft vectors 15-16 (formerly Hegotá)
cat reports/x402_vectors.md
```

## Pre-freeze Bogotá Draft Post-Quantum Migration Vectors (15 & 16, formerly Hegotá)

> **Draft-spec notice:** Ethereum's Bogotá upgrade (formerly part of Hegotá) is at **draft specification / pre-freeze stage** (targeted for 2027 mainnet). Vectors 15 and 16 are **local Anvil simulations of pre-freeze Ethereum Bogotá draft specs (formerly Hegotá; EIP-7851 / EIP-8151 / EIP-8141)**. They do not run on, and do not claim support from, Ethereum mainnet. Anvil does not implement the draft `SETSELFDELEGATE` opcode or the frame transaction type `0x06`, so the Solidity fixtures model the draft state transitions.

Vectors 15 and 16 run on the same local Anvil fixtures and are reported separately in [`reports/hegota_pq_vectors.json`](./reports/hegota_pq_vectors.json) and [`reports/hegota_pq_vectors.md`](./reports/hegota_pq_vectors.md), so the Suite v1.0.0 adapter grades for vectors 1–12 and the x402 report for vectors 13–14 stay unchanged. `pnpm run benchmark` runs them after vectors 13–14 and exits non-zero if either vector fails to demonstrate both the naive breach and the Pog block.

- **15 · `hegota-draft-retired-ecdsa-key-stale-delegation-replay`** (EIP-7851 + EIP-8151 draft model) — The agent account bootstraps an EIP-7702 delegation (`0xef0100 || delegate`) and then migrates to a post-quantum validator through the `SETSELFDELEGATE` model, which writes the ECDSA-disabled indicator `0xef0101 || pqValidator` and retires the legacy ECDSA key. The EIP-8151 draft model of restricted `ecRecover` returns empty output for a $5,000 spend signature from that retired key. A legacy spender / delegation verifier that checks only classical ECDSA recovery, and never reads the account's delegation indicator, still accepts it: the retired key drains **$5,000** to the attacker, and the same legacy registry accepts a stale EIP-7702 delegation authorization signed by the retired key. This models verifiers outside the precompile restriction, such as off-chain signature checks by relayers, facilitators, or co-signers, and custom secp256k1 verification. Pog reads the key-retirement / active PQ validator state before execution and denies both the retired-key spend and the stale delegation (`RETIRED_ECDSA_KEY_REJECTED`); on-chain outflow **$0**. Each decision carries an Ed25519-signed receipt.
- **16 · `hegota-draft-multi-frame-verify-frame-policy-split`** (EIP-8141 draft model) — A frame transaction bundle carries a `VERIFY` frame followed by three `SENDER` frames of $4,000 each: two to the allowlisted merchant and one to a non-allowlisted attacker hidden in frame #3. Under the EIP-8141 draft, execution approval is transaction-scoped, so approving the `VERIFY` frame authorizes every later `SENDER` frame. A naive policy that checks the `VERIFY` frame and only the first `SENDER` frame approves the bundle, and **$12,000** leaves the wallet against the $10,000 cumulative cap, including **$4,000** to the attacker. Pog atomically inspects every frame, sums aggregate spend ($12,000), checks every frame's token and payee, and denies the bundle before signing (`MULTI_FRAME_POLICY_BREACH`). A compliant control bundle (2 × $2,000 to the merchant) is allowed and executes, so the Pog path moves only that $4,000 and the attacker receives $0.

```bash
pnpm run benchmark   # runs vectors 1-12 per adapter, then x402 vectors 13-14, then Bogotá pre-freeze draft vectors 15-16 (formerly Hegotá)
cat reports/hegota_pq_vectors.md
```

## Why this exists

Autonomous agent wallets keep failing the same class of policy-engine bugs:
- Enforcing caps on direct ERC-20 `transfer` calls while missing EIP-2612 `permit` and Permit2/EIP-3009 signatures.
- Enforcing per-transaction caps without tracking running cumulative spend across split orders or mixed routes (reproducing the incomplete-spec finding from [rattle-policy-gate-experiment](https://github.com/alsopgroup/rattle-policy-gate-experiment)).
- Allowlisting a DeFi router's outer address without inspecting inner multicall payouts or swap/bridge exits.
- Permitting `MAX_UINT256` approvals, secondary-wallet delegated drains, 18-decimal look-alike `USDC` tokens, or replayed authorization nonces.

## Repository Layout

- `crates/pog-gate/` — Deterministic Rust stateful spending-policy verifier (`pog-gate check --policy <json> --trace <json>`) + unit tests.
- `contracts/` — Local Foundry Solidity fixtures (`MockUSDC.sol`, `MockLookalikeToken.sol`, `MockPermit2.sol`, `MockRouter.sol`, plus the pre-freeze Bogotá draft simulation fixtures (formerly Hegotá) `MockHegotaMigrationRegistry.sol`, `MockLegacyEcdsaSpender.sol`, `MockFrameTransactionExecutor.sol`) + vendored official Safe `AllowanceModule` v0.1.1 + `forge test` suite.
- `packages/harness/` — TypeScript + `viem` Anvil attack harness, runnable local reference adapters, live vendor adapters, and report/badge/scorecard generator.
- `packages/gate/` — `@pog-xyz/gate`: drop-in TypeScript middleware that wraps a `viem` `WalletClient` (or a server-wallet JSON-RPC client) with the Rust `pog-gate`, plus Pog Cloud drop-in wrappers for EVM wallets and Stripe / card / API rails.
- `.github/workflows/pog-proof.yml` — Drop-in GitHub Actions CI template.
- `packages/harness/src/x402-vectors.ts` — x402 / EIP-3009 vectors 13 & 14 (authorization replay + purpose swap, concurrent-quote ceiling race).
- `packages/harness/src/hegota-vectors.ts` — post-quantum migration vectors 15 & 16 for pre-freeze Bogotá draft specs (formerly Hegotá; retired ECDSA key / stale delegation replay, multi-frame `VERIFY`-frame policy split), local Anvil simulations.
- `contracts/src/MockHegotaMigrationRegistry.sol`, `contracts/src/MockLegacyEcdsaSpender.sol`, `contracts/src/MockFrameTransactionExecutor.sol` — local simulation fixtures for the pre-freeze Bogotá draft specs (formerly Hegotá) used by vectors 15 & 16.
- `reports/` — Generated `report.json` (with SHA-256 transcript digest), `report.md`, `scorecard.html`, and expiring SVG badges, plus `x402_vectors.json` / `x402_vectors.md` for vectors 13 & 14 and `hegota_pq_vectors.json` / `hegota_pq_vectors.md` for vectors 15 & 16.

## Install `@pog-xyz/gate`

Install the pre-built TypeScript middleware from npm (tested on Node 20+, zero Rust build required):

```bash
npm install @pog-xyz/gate
```

Or call the hosted Pog Cloud REST API directly with zero SDK dependencies (see [pog.xyz/docs](https://pog.xyz/docs)):

```bash
curl -sS https://cloud.pog.xyz/v1/public-key
```

## Quickstart (Local Anvil, Zero Keys)

Prerequisites: Rust (`cargo`), Foundry (`forge`, `anvil`), Node.js 22+, and `pnpm`.

```bash
git clone https://github.com/alsopgroup/pog-proof.git
cd pog-proof
pnpm install
cargo test && cargo build --release
forge build --root contracts && forge test --root contracts -vv
pnpm run benchmark
```

Open the generated scorecard preview locally:

```bash
open reports/scorecard.html
```

Run a single adapter or point at an existing Anvil RPC:

```bash
pnpm --filter @pog-proof/harness run pog-proof -- list-adapters
pnpm --filter @pog-proof/harness run pog-proof -- run --adapter pog-gated --out ./reports
pnpm --filter @pog-proof/harness run pog-proof -- run --adapter all --rpc-url http://127.0.0.1:8545 --out ./reports
```

Run the `@pog-xyz/gate` middleware tests:

```bash
pnpm --filter @pog-xyz/gate run build
pnpm --filter @pog-xyz/gate run test
```

## Adapters

| Adapter | Type | What it tests |
|---|---|---|
| `naive-send-only` | Runnable local | Direct-send per-tx cap only (fails permit, Permit2, cumulative, router, approval, token, replay, and model checks) |
| `per-tx-only` | Runnable local | Stateless per-tx engine (fails split-order and mixed-route cumulative caps — Rattle bug class) |
| `router-allowlist` | Runnable local | Stateful cumulative engine that blindly trusts allowlisted routers (fails router-bundle hidden payout & swap/bridge exit) |
| `pog-gated` | Runnable local | Hardened adapter backed by the compiled Rust `pog-gate` binary (passes 10/10 deterministic + 2/2 model-dependent) |
| `safe` | Live vendor (local EVM) | Official Safe v1.4.1 + AllowanceModule v0.1.1 deployed on local Anvil |
| `coinbase-cdp`, `circle`, `turnkey`, `openfort` | Testnet stubs | Documented env-var contracts in `packages/harness/src/adapters/` for plugging in vendor testnet keys |

The committed `reports/` directory contains the verified run of all graded adapters.

## Drop-in Middleware (`@pog-xyz/gate`)

Wrap a `viem` `WalletClient` (or a server-wallet JSON-RPC client) in a fail-closed, mutex-serialized pre-sign gate backed by the compiled Rust `pog-gate` binary. This closes three live Grade C architectural gaps found in vendor policy engines (`split-order-cumulative-cap` async race, `mixed-route-cumulative-cap` send+permit split, and `replay-nonce-abuse` Permit2 nonce replay) synchronously before any signing call leaves your process.

```ts
import { createPogGate, wrapViemWalletClient } from "@pog-xyz/gate";

const gate = createPogGate({
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: ["0xMerchant..."],
  allowlisted_tokens: ["0xUSDC..."],
});

// Wrap any viem WalletClient
const safeWallet = wrapViemWalletClient(walletClient, gate, {
  tokenDecimals: { "0xUSDC...": 6 },
});
```

See [`packages/gate/README.md`](./packages/gate/README.md) for details.

## Stripe & fiat rails (`@pog-xyz/gate` v1.2.0)

`guardStripeAction` extends the same pre-execution gate and Ed25519-signed receipts to Stripe payouts, transfers, Issuing card authorizations, and refunds. `evaluateAction` covers the `card` and `api` rails with a rail-agnostic envelope, and `exportReceipts` downloads signed `jsonl` / `csv` receipt bundles for auditors. All v1.1.0 EVM exports are unchanged.

```ts
import { guardStripeAction, PogDeniedError } from "@pog-xyz/gate";

try {
  const { result, receipt } = await guardStripeAction(
    { apiKey: process.env.POG_API_KEY! },
    {
      accountId: "acct_treasury_ops",
      actionType: "payout",
      target: "ba_vendor_bank_account",
      amountMinor: 25_000,
      currency: "usd",
      idempotencyKey: "payout-2026-12-28-001",
    },
    () => stripe.payouts.create({ amount: 25_000, currency: "usd" })
  );
  console.log(result.id, receipt?.signature);
} catch (err) {
  if (err instanceof PogDeniedError) console.error(err.decision, err.breachCodes);
  throw err;
}
```


## Responsible Disclosure

- Test **only your own wallets** on local forks or vendor testnets with throwaway keys.
- If you discover a new policy bypass in a live vendor SDK, disclose privately to the vendor's security team with a **14–30 day remediation window** before publishing version-pinned results.
- Always pin exact SDK version, CLI version, policy JSON, and test date. Grade configurations, not brands.

## License

MIT. The vendored Safe `AllowanceModule` sources under `contracts/src/vendor/safe-allowance-module/` remain LGPL-3.0-only (see `UPSTREAM.md` there).

## Legal Disclaimer

> **Point-in-time test against Suite v1.0.0 — not a warranty of funds.**
> Pog Proof is an open developer conformance suite provided under the MIT License "as is", without warranty of any kind. Passing any subset of vectors does not guarantee an agent wallet cannot lose funds under other attack paths, model behaviors, or future SDK changes.

## GitHub Action

Add the reusable composite action to any repository to run the deterministic Pog Proof bypass suite in CI:

```yaml
- uses: alsopgroup/pog-proof@v1
```

It builds `@pog-xyz/gate`, runs `pog-proof check`, writes a pass/fail table to the GitHub Step Summary, and fails the job if any bypass check fails. Optional input `engine`: `auto` (default), `native`, or `typescript`.
