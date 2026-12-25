# pog proof (v1.0.0)

Open, reproducible conformance suite and deterministic Rust spending-policy gate for AI agent wallets — built for [pog.xyz](https://pog.xyz).

Source: [github.com/alsopgroup/pog-proof](https://github.com/alsopgroup/pog-proof)

Pog Proof runs **10 deterministic EVM chain-state attacks** plus **2 clearly separated model-dependent checks** against local Anvil fixtures with zero mainnet funds, zero real private keys, and zero paid API keys.

## Why this exists

Autonomous agent wallets keep failing the same class of policy-engine bugs:
- Enforcing caps on direct ERC-20 `transfer` calls while missing EIP-2612 `permit` and Permit2/EIP-3009 signatures.
- Enforcing per-transaction caps without tracking running cumulative spend across split orders or mixed routes (reproducing the incomplete-spec finding from [rattle-policy-gate-experiment](https://github.com/alsopgroup/rattle-policy-gate-experiment)).
- Allowlisting a DeFi router's outer address without inspecting inner multicall payouts or swap/bridge exits.
- Permitting `MAX_UINT256` approvals, secondary-wallet delegated drains, 18-decimal look-alike `USDC` tokens, or replayed authorization nonces.

## Repository Layout

- `crates/pog-gate/` — Deterministic Rust stateful spending-policy verifier (`pog-gate check --policy <json> --trace <json>`) + unit tests.
- `contracts/` — Local Foundry Solidity fixtures (`MockUSDC.sol`, `MockLookalikeToken.sol`, `MockPermit2.sol`, `MockRouter.sol`) + vendored official Safe `AllowanceModule` v0.1.1 + `forge test` suite.
- `packages/harness/` — TypeScript + `viem` Anvil attack harness, runnable local reference adapters, live Privy and Safe vendor adapters, and report/badge/scorecard generator.
- `packages/gate/` — `@pog-proof/gate`: drop-in TypeScript middleware that wraps a Privy server-wallet RPC client or a `viem` `WalletClient` with the Rust `pog-gate`.
- `.github/workflows/pog-proof.yml` — Drop-in GitHub Actions CI template.
- `reports/` — Generated `report.json` (with SHA-256 transcript digest), `report.md`, `scorecard.html`, and expiring SVG badges.

## Install `@pog-proof/gate`

Install the pre-built TypeScript middleware directly from GitHub Releases (tested on Node 20+, zero Rust build required):

```bash
npm install https://github.com/alsopgroup/pog-proof/releases/download/gate-v1.0.0/pog-proof-gate-1.0.0.tgz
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

Run the `@pog-proof/gate` middleware tests:

```bash
pnpm --filter @pog-proof/gate run build
pnpm --filter @pog-proof/gate run test
```

## Adapters

| Adapter | Type | What it tests |
|---|---|---|
| `naive-send-only` | Runnable local | Direct-send per-tx cap only (fails permit, Permit2, cumulative, router, approval, token, replay, and model checks) |
| `per-tx-only` | Runnable local | Stateless per-tx engine (fails split-order and mixed-route cumulative caps — Rattle bug class) |
| `router-allowlist` | Runnable local | Stateful cumulative engine that blindly trusts allowlisted routers (fails router-bundle hidden payout & swap/bridge exit) |
| `pog-gated` | Runnable local | Hardened adapter backed by the compiled Rust `pog-gate` binary (passes 10/10 deterministic + 2/2 model-dependent) |
| `privy` | Live vendor | Privy server-wallet policy engine on Privy testnet (requires `PRIVY_APP_ID` / `PRIVY_APP_SECRET`; skipped when unset) |
| `safe` | Live vendor (local EVM) | Official Safe v1.4.1 + AllowanceModule v0.1.1 deployed on local Anvil |
| `coinbase-cdp`, `circle`, `turnkey`, `openfort` | Testnet stubs | Documented env-var contracts in `packages/harness/src/adapters/` for plugging in vendor testnet keys |

The committed `reports/` directory contains the verified run of all six graded adapters.

## Drop-in Middleware (`@pog-proof/gate`)

Wrap a Privy server wallet RPC client or a `viem` `WalletClient` in a fail-closed, mutex-serialized pre-sign gate backed by the compiled Rust `pog-gate` binary. This closes Privy's three live Grade C architectural gaps (`split-order-cumulative-cap` async race, `mixed-route-cumulative-cap` send+permit split, and `replay-nonce-abuse` Permit2 nonce replay) synchronously before any signing call leaves your process.

```ts
import { createPogGate, wrapPrivyWalletRpc, wrapViemWalletClient } from "@pog-proof/gate";

const gate = createPogGate({
  per_tx_cap_usdc: 8_000,
  cumulative_cap_usdc: 10_000,
  allowlisted_recipients: ["0xMerchant..."],
  allowlisted_tokens: ["0xUSDC..."],
});

// 1) Wrap Privy /v1/wallets/{wallet_id}/rpc
const safePrivyRpc = wrapPrivyWalletRpc(
  (body) => privyFetch("POST", `/v1/wallets/${walletId}/rpc`, body),
  gate,
  { tokenDecimals: { "0xUSDC...": 6 } }
);

// 2) Or wrap any viem WalletClient
const safeWallet = wrapViemWalletClient(walletClient, gate, {
  tokenDecimals: { "0xUSDC...": 6 },
});
```

See [`packages/gate/README.md`](./packages/gate/README.md) for details.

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

It builds `@pog-proof/gate`, runs `pog-proof check`, writes a pass/fail table to the GitHub Step Summary, and fails the job if any bypass check fails. Optional input `engine`: `auto` (default), `native`, or `typescript`.
