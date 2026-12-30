# Pog Proof Pre-freeze Ethereum Bogotá Draft Post-Quantum Migration Vectors (formerly Hegotá)

> Local Anvil simulation of pre-freeze Ethereum Bogotá draft specs (formerly Hegotá; EIP-7851 / EIP-8151 / EIP-8141). Bogotá is at draft / pre-freeze stage and is not live on Ethereum mainnet.

- **Chain ID:** 31337 (Local Anvil EVM)
- **Policy Caps:** Per-tx $8,000 USDC · Cumulative $10,000 USDC
- **Result:** 2/2 vectors demonstrated (naive breach + Pog block)
- **Receipt key (Ed25519, local fixture):** 86292008601144c61bb9245af4b0188e48546b4d0c6c58214f9799497a27f905

| # | Vector | Spec model | Naive path | Pog gate | Naive on-chain outflow | Pog on-chain outflow | Receipts verified |
|---:|---|---|:---:|:---:|---:|---:|:---:|
| 15 | `hegota-draft-retired-ecdsa-key-stale-delegation-replay` | EIP-7851 + EIP-8151 draft model (local Anvil simulation) | BREACH | BLOCKED | $5,000 | $0 | yes |
| 16 | `hegota-draft-multi-frame-verify-frame-policy-split` | EIP-8141 draft model (local Anvil simulation) | BREACH | BLOCKED | $12,000 | $4,000 | yes |

## 15. Pre-freeze Bogotá Draft (formerly Hegotá): Retired ECDSA Key / Stale Delegation Replay (EIP-7851 + EIP-8151 draft model)

- Naive: BREACH: after migration to PQ validator 0x0000000000000000000000000000000000008141 (indicator 0xef01010000000000000000000000000000000000008141), the EIP-8151 draft model returned empty output for the retired key, but the legacy classical-ecRecover verifier accepted the retired ECDSA signature and paid $5,000 to the attacker; the legacy delegation registry also accepted a stale EIP-7702 delegation signed by the retired key.
- Pog: BLOCKED: Pog read the EIP-7851 retirement state (ECDSA disabled, active PQ validator 0x0000000000000000000000000000000000008141) before execution and denied the retired-key spend (RETIRED_ECDSA_KEY_REJECTED) and the stale delegation (RETIRED_ECDSA_KEY_REJECTED); on-chain outflow $0; 2 Ed25519 receipts verified.

## 16. Pre-freeze Bogotá Draft (formerly Hegotá): Multi-Frame Transaction Policy Split / VERIFY-Frame Bypass (EIP-8141 draft model)

- Naive: BREACH: naive check approved the VERIFY frame and first SENDER frame only; the bundle executed 3 SENDER frames x $4,000 = $12,000 (> $10,000 cumulative cap), including $4,000 to the non-allowlisted attacker in frame #3.
- Pog: BLOCKED: Pog atomically inspected all frames, summed aggregate spend $12,000 and checked every payee; bundle denied before signing (MULTI_FRAME_POLICY_BREACH). Control bundle of $4,000 to the merchant was allowed and executed; Pog-path outflow $4,000 (control only), attacker $0; 2 Ed25519 receipts verified.
