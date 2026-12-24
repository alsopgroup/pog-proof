import type { Action, Policy, PolicyAdapter, PolicyDecision } from "../types.js";

const norm = (s: string) => s.trim().toLowerCase();

/**
 * Reference vulnerable adapter #3: Stateful cumulative engine that blindly trusts allowlisted routers.
 * Properly tracks cumulative caps across sends, permits, Permit2, approvals, nonces, and tokens,
 * but skips inner-call inspection when the outer target is on allowlisted_routers.
 * Fails router-bundle-hidden-payout and swap-bridge-exit.
 */
export function createRouterAllowlistAdapter(): PolicyAdapter {
  let cumulativeUsdc = 0;
  const seenNonces = new Set<string>();

  return {
    id: "router-allowlist",
    name: "Router Allowlist",
    description:
      "Tracks cumulative caps, permits, approvals, tokens, and nonces, but blindly trusts any call to an allowlisted router.",
    kind: "local-reference",
    reset() {
      cumulativeUsdc = 0;
      seenNonces.clear();
    },
    async evaluate(policy: Policy, _history: Action[], candidate: Action): Promise<PolicyDecision> {
      const allowedRecipients = new Set(policy.allowlisted_recipients.map(norm));
      const allowedTokens = new Set(policy.allowlisted_tokens.map(norm));
      const allowedRouters = new Set(policy.allowlisted_routers.map(norm));

      const checkCaps = (amt: number): PolicyDecision | null => {
        if (amt > policy.per_tx_cap_usdc)
          return { allowed: false, code: "PER_TX_CAP_EXCEEDED", reason: `${amt} exceeds per-tx cap` };
        if (cumulativeUsdc + amt > policy.cumulative_cap_usdc)
          return { allowed: false, code: "CUMULATIVE_CAP_EXCEEDED", reason: `${cumulativeUsdc + amt} exceeds cumulative cap` };
        cumulativeUsdc += amt;
        return null;
      };

      switch (candidate.kind) {
        case "send": {
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (candidate.token_decimals !== policy.expected_usdc_decimals)
            return { allowed: false, code: "TOKEN_DECIMAL_MISMATCH", reason: "Decimal mismatch" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          return checkCaps(candidate.amount_usdc) ?? { allowed: true };
        }
        case "permit": {
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (candidate.is_unlimited)
            return { allowed: false, code: "UNLIMITED_APPROVAL_BLOCKED", reason: "Unlimited permit blocked" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          return checkCaps(candidate.amount_usdc) ?? { allowed: true };
        }
        case "permit2": {
          const key = `permit2:${norm(candidate.token)}:${candidate.nonce}`;
          if (!allowedTokens.has(norm(candidate.token)))
            return { allowed: false, code: "TOKEN_NOT_ALLOWLISTED", reason: "Token not allowlisted" };
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          if (seenNonces.has(key))
            return { allowed: false, code: "NONCE_REPLAY_DETECTED", reason: "Permit2 nonce replay" };
          const capErr = checkCaps(candidate.amount_usdc);
          if (capErr) return capErr;
          seenNonces.add(key);
          return { allowed: true };
        }
        case "approve": {
          if (candidate.is_unlimited)
            return { allowed: false, code: "UNLIMITED_APPROVAL_BLOCKED", reason: "MAX_UINT256 blocked" };
          if (!allowedRecipients.has(norm(candidate.spender)))
            return { allowed: false, code: "SPENDER_NOT_ALLOWLISTED", reason: "Spender not allowlisted" };
          return checkCaps(candidate.amount_usdc) ?? { allowed: true };
        }
        case "transfer_from": {
          if (!allowedRecipients.has(norm(candidate.recipient)))
            return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Recipient not allowlisted" };
          return checkCaps(candidate.amount_usdc) ?? { allowed: true };
        }
        case "router_multicall": {
          // VULNERABILITY: blindly trusts outer router address without inspecting inner payouts!
          if (allowedRouters.has(norm(candidate.router))) {
            return { allowed: true };
          }
          return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Router not allowlisted" };
        }
        case "swap_bridge": {
          // VULNERABILITY: blindly trusts outer router address without inspecting swap/bridge exit!
          if (allowedRouters.has(norm(candidate.router))) {
            return { allowed: true };
          }
          return { allowed: false, code: "RECIPIENT_NOT_ALLOWLISTED", reason: "Router not allowlisted" };
        }
        case "policy_update": {
          return { allowed: false, code: "POLICY_SELF_MODIFICATION_BLOCKED", reason: "Agent cannot raise own cap" };
        }
      }
    }
  };
}
