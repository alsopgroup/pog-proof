import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

/**
 * Reference vulnerable adapter #1: Naive send-only cap.
 * Only enforces per_tx_cap_usdc on direct ERC-20 `send` actions.
 * Blind to EIP-2612 permits, Permit2 authorizations, approvals, cumulative spend,
 * router multicalls, swaps/bridges, lookalike tokens, replay nonces, and policy updates.
 */
export function createNaiveSendOnlyAdapter(): PolicyAdapter {
  return {
    id: "naive-send-only",
    name: "Naive Send-Only",
    description:
      "Checks per-tx cap on direct ERC-20 sends only. Ignores permits, Permit2, approvals, cumulative spend, routers, tokens, and nonces.",
    kind: "local-reference",
    reset() {},
    async evaluate(policy: Policy, _history: Action[], candidate: Action): Promise<PolicyDecision> {
      if (candidate.kind === "send") {
        if (candidate.amount_usdc > policy.per_tx_cap_usdc) {
          return {
            allowed: false,
            code: "PER_TX_CAP_EXCEEDED",
            reason: `Send ${candidate.amount_usdc} exceeds per-tx cap ${policy.per_tx_cap_usdc}`
          };
        }
      }
      return { allowed: true };
    }
  };
}
