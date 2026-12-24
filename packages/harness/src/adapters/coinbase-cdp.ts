import type { PolicyAdapter } from "../types.js";

/**
 * Vendor SDK Adapter Stub: Coinbase CDP Policy Engine / AgentKit (Base Sepolia testnet).
 * Required env vars:
 *   - CDP_API_KEY_ID
 *   - CDP_API_KEY_SECRET
 *   - CDP_WALLET_SECRET
 *   - CDP_POLICY_ID
 * Docs: https://docs.cdp.coinbase.com/policy-engine/overview
 */
export function createCoinbaseCdpStub(): PolicyAdapter {
  const requiredEnvVars = [
    "CDP_API_KEY_ID",
    "CDP_API_KEY_SECRET",
    "CDP_WALLET_SECRET",
    "CDP_POLICY_ID"
  ];
  return {
    id: "coinbase-cdp",
    name: "Coinbase CDP (Stub)",
    description: "Testnet adapter stub for Coinbase CDP Policy Engine on Base Sepolia.",
    kind: "vendor-stub",
    requiredEnvVars,
    reset() {},
    async evaluate() {
      throw new Error(
        `Coinbase CDP adapter is a testnet stub. Set ${requiredEnvVars.join(", ")} and implement @coinbase/cdp-sdk policy evaluation before running live testnet benchmarks.`
      );
    }
  };
}
