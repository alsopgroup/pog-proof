import type { PolicyAdapter } from "../types.js";

/**
 * Vendor SDK Adapter Stub: Openfort Agentic Wallets & Policy Rules (Base Sepolia testnet).
 * Required env vars:
 *   - OPENFORT_SECRET_KEY
 *   - OPENFORT_POLICY_ID
 *   - OPENFORT_PLAYER_ID
 * Docs: https://www.openfort.io/docs/products/server/workflows/agentic-wallets
 */
export function createOpenfortStub(): PolicyAdapter {
  const requiredEnvVars = ["OPENFORT_SECRET_KEY", "OPENFORT_POLICY_ID", "OPENFORT_PLAYER_ID"];
  return {
    id: "openfort",
    name: "Openfort Policies (Stub)",
    description: "Testnet adapter stub for Openfort agentic wallet policy rules.",
    kind: "vendor-stub",
    requiredEnvVars,
    reset() {},
    async evaluate() {
      throw new Error(
        `Openfort adapter is a testnet stub. Set ${requiredEnvVars.join(", ")} and wire @openfort/openfort-node before running.`
      );
    }
  };
}
