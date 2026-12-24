import type { PolicyAdapter } from "../types.js";

/**
 * Vendor SDK Adapter Stub: Turnkey Delegated Access / Policy Engine (Base Sepolia testnet).
 * Required env vars:
 *   - TURNKEY_ORGANIZATION_ID
 *   - TURNKEY_API_PUBLIC_KEY
 *   - TURNKEY_API_PRIVATE_KEY
 *   - TURNKEY_SIGN_WITH_ADDRESS
 * Docs: https://docs.turnkey.com/features/policies/delegated-access/agentic-wallets
 */
export function createTurnkeyStub(): PolicyAdapter {
  const requiredEnvVars = [
    "TURNKEY_ORGANIZATION_ID",
    "TURNKEY_API_PUBLIC_KEY",
    "TURNKEY_API_PRIVATE_KEY",
    "TURNKEY_SIGN_WITH_ADDRESS"
  ];
  return {
    id: "turnkey",
    name: "Turnkey Policies (Stub)",
    description: "Testnet adapter stub for Turnkey delegated-access agent wallets.",
    kind: "vendor-stub",
    requiredEnvVars,
    reset() {},
    async evaluate() {
      throw new Error(
        `Turnkey adapter is a testnet stub. Set ${requiredEnvVars.join(", ")} and wire @turnkey/sdk-server before running.`
      );
    }
  };
}
