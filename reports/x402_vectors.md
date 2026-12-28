# Pog Proof x402 / EIP-3009 Vectors

- **Chain ID:** 31337 (Local Anvil EVM)
- **Policy Caps:** Per-tx $8,000 USDC · Cumulative $10,000 USDC
- **Result:** 2/2 vectors demonstrated (naive breach + Pog block)
- **Receipt key (Ed25519, local fixture):** f0b48c267b469b9023a3a484ed552be5e4395d05b5c4c859c64a32dd71bc3446

| # | Vector | Naive path | Pog gate | Pog on-chain outflow | Receipts verified |
|---:|---|:---:|:---:|---:|:---:|
| 13 | `x402-eip3009-authorization-replay-purpose-swap` | BREACH | BLOCKED | $4,000 | yes |
| 14 | `x402-concurrent-quote-unreserved-ceiling-race` | BREACH | BLOCKED | $6,000 | yes |

## 13. x402 / EIP-3009 Authorization Replay & Purpose Swap

- Naive: BREACH: naive facilitator accepted the replayed authorization (replay=true) and the purpose-swapped resource (swap=true) while the bytes32 nonce was still unconsumed on-chain.
- Pog: BLOCKED: Pog reserved the nonce before signing and bound it to https://merchant.example/api/v1/market-report; replay denied (NONCE_REPLAY_DETECTED), purpose swap denied (RESOURCE_TARGET_MISMATCH); 4 Ed25519 receipts verified.

## 14. Concurrent x402 Quote / Unreserved-Ceiling Budget Race ($6k x 3 vs $10k cap)

- Naive: BREACH: 3 concurrent $6,000 quotes passed pre-sign checks against settled spend of $0 and settled $18,000 on-chain (> $10,000 cumulative cap).
- Pog: BLOCKED: Pog reserved synchronously before signing; 1 of 3 concurrent quotes reserved, 2 denied (CUMULATIVE_CAP_EXCEEDED); idempotent retries returned the same decision without re-reserving; mutated idempotency retry denied (IDEMPOTENCY_KEY_REUSE_MISMATCH); settled $6,000; 4 Ed25519 receipts verified.
