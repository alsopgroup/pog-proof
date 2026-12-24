import type { PolicyAdapter } from "../types.js";

/**
 * Vendor SDK Adapter Stub: Circle Programmable Wallets / Agent Stack (Base Sepolia testnet).
 * Required env vars:
 *   - CIRCLE_API_KEY
 *   - CIRCLE_ENTITY_SECRET
 *   - CIRCLE_WALLET_ID
 * Docs: https://developers.circle.com/agent-stack/agent-wallets
 */
export function createCircleStub(): PolicyAdapter {
  const requiredEnvVars = ["CIRCLE_API_KEY", "CIRCLE_ENTITY_SECRET", "CIRCLE_WALLET_ID"];
  return {
    id: "circle",
    name: "Circle Agent Wallets (Stub)",
    description: "Testnet adapter stub for Circle Programmable Wallets policy engine.",
    kind: "vendor-stub",
    requiredEnvVars,
    reset() {},
    async evaluate() {
      throw new Error(
        `Circle adapter is a testnet stub. Set ${requiredEnvVars.join(", ")} and wire Circle's testnet SDK before running.`
      );
    }
  };
}
