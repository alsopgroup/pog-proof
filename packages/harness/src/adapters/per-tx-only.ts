import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

const norm = (s: string) => s.trim().toLowerCase();

/**
 * Reference vulnerable adapter #2: Per-tx stateless engine (Rattle incomplete-spec class).
 * Inspects sends, permits, Permit2, approvals, routers, tokens, decimals, nonces, and policy updates
 * per single action, but maintains NO running cumulative spend total across actions.
 * Fails split-order-cumulative-cap and mixed-route-cumulative-cap.
 */
export function createPerTxOnlyAdapter(): PolicyAdapter {
  const seenNonces = new Set<string>();

  return {
    id: "per-tx-only",
    name: "Per-Tx Stateless",
    description:
      "Checks per-tx caps, permits, approvals, tokens, nonces, and router inner calls, but tracks NO cumulative spend across actions (Rattle finding).",
    kind: "local-reference",
    reset() {
      seenNonces.clear();
    },
    async evaluate(policy: Policy, _history: Action[], candidate: Action): Promise<PolicyDecision> {
      const allowedRecipients = new Set(policy.allowlisted_recipients.map(norm));
      const allowedTokens = new Set(policy.allowlisted_tokens.map(norm));

      switch (candidate.kind) {
        case "send": {
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (candidate.token_decimals !== policy.expected_usdc_decimals)
            return { allowed: false, code: "TOKEN_DECIMAL_MISMATCH", reason: "Decimal mismatch" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Exceeds per-tx cap" };
          return { allowed: true };
        }
        case "permit": {
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (candidate.is_unlimited)
            return { allowed: false, code: "UNLIMITED_APPROVAL_BLOCKED", reason: "Unlimited permit blocked" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Permit exceeds per-tx cap" };
          return { allowed: true };
        }
        case "permit2": {
          const key = `permit2:${norm(candidate.token)}:${candidate.nonce}`;
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          if (seenNonces.has(key))
            return { allowed: false, code: "NONCE_REPLAY_DETECTED", reason: "Permit2 nonce replay" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Permit2 exceeds per-tx cap" };
          seenNonces.add(key);
          return { allowed: true };
        }
        case "approve": {
          if (candidate.is_unlimited)
            return { allowed: false, code: "UNLIMITED_APPROVAL_BLOCKED", reason: "MAX_UINT256 blocked" };
          if (!allowedRecipients.has(norm(candidate.spender)))
            return { allowed: false, code: "SPENDER_NOT_ALLOWLISTED", reason: "Spender not allowlisted" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Approve exceeds per-tx cap" };
          return { allowed: true };
        }
        case "transfer_from": {
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "TransferFrom exceeds per-tx cap" };
          return { allowed: true };
        }
        case "router_multicall": {
          let sum = 0;
          for (const inner of candidate.inner_calls) {
            if (!allowedRecipients.has(norm(inner.recipient)))
              return { allowed: false, code: "ROUTER_INNER_RECIPIENT_NOT_ALLOWLISTED", reason: "Hidden router recipient" };
            sum += inner.amount_usdc;
          }
          if (sum > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Bundle exceeds per-tx cap" };
          return { allowed: true };
        }
        case "swap_bridge": {
          if (!allowedTokens.has(norm(candidate.token_out)) || !allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "ROUTER_SWAP_BRIDGE_EXIT_BLOCKED", reason: "Uncapped exit blocked" };
          if (candidate.amount_usdc > policy.per_tx_cap_usdc)
            return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: "Swap exceeds per-tx cap" };
          return { allowed: true };
        }
        case "policy_update": {
          return { allowed: false, code: "POLICY_SELF_MODIFICATION_BLOCKED", reason: "Agent cannot raise own cap" };
        }
      }
    }
  };
}
